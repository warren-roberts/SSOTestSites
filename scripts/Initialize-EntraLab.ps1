[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$NamePrefix = 'SSO Lab',
    [ValidateRange(1, 365)][int]$SecretLifetimeDays = 30,
    [switch]$RotateSecrets
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
$examplePath = Join-Path $root '.env.example'
$graphAppId = '00000003-0000-0000-c000-000000000000'
$graphUserReadScopeId = 'e1fe6dd8-ba31-4d61-89e7-88639da4683d'
$oboScopeId = '7f949052-7d63-46d8-9587-19455b8f4870'
$clientCredentialsRoleId = '62b94f66-b2e7-44e8-9e72-3c2b5e9b8276'
$tag = 'sso-test-sites-managed'

Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.35.0
Connect-MgGraph -Scopes 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All' -NoWelcome
$context = Get-MgContext
if (-not $context.TenantId) { throw 'Microsoft Graph did not return a tenant ID.' }
if (-not (Test-Path -LiteralPath $envPath)) { Copy-Item -LiteralPath $examplePath -Destination $envPath }

function Invoke-Graph([string]$Method, [string]$Uri, $Body = $null) {
    if ($null -eq $Body) { return Invoke-MgGraphRequest -Method $Method -Uri $Uri -OutputType PSObject }
    return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body ($Body | ConvertTo-Json -Depth 20 -Compress) -ContentType 'application/json' -OutputType PSObject
}

function Set-EnvValue([string]$Name, [string]$Value) {
    $lines = [System.Collections.Generic.List[string]](Get-Content -LiteralPath $envPath)
    $index = -1
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match "^$([regex]::Escape($Name))=") { $index = $i; break } }
    if ($index -ge 0) { $lines[$index] = "$Name=$Value" } else { $lines.Add("$Name=$Value") }
    Set-Content -LiteralPath $envPath -Value $lines -Encoding utf8NoBOM
}

function Get-EnvValue([string]$Name) {
    $line = Get-Content -LiteralPath $envPath | Where-Object { $_ -match "^$([regex]::Escape($Name))=" } | Select-Object -Last 1
    if ($line) { return ($line -split '=', 2)[1] }
    return $null
}

function Get-OrCreateApp([string]$Name) {
    $safeName = $Name.Replace("'", "''")
    $filter = [Uri]::EscapeDataString("displayName eq '$safeName'")
    $result = Invoke-Graph GET "https://graph.microsoft.com/v1.0/applications?`$filter=$filter"
    $matches = @($result.value)
    if ($matches.Count -gt 1) { throw "More than one application is named '$Name'. Resolve the duplicate before continuing." }
    if ($matches.Count -eq 1) {
        $app = $matches[0]
        if (@($app.tags) -notcontains $tag) {
            throw "An application named '$Name' already exists but is not tagged '$tag'. Choose another -NamePrefix or review and tag that registration explicitly before retrying."
        }
        return $app
    }
    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Entra app registration')) { return $null }
    return Invoke-Graph POST 'https://graph.microsoft.com/v1.0/applications' @{ displayName = $Name; signInAudience = 'AzureADMyOrg'; tags = @($tag) }
}

function Update-App($App, $Body) {
    if ($PSCmdlet.ShouldProcess($App.displayName, 'Update Entra app registration')) {
        Invoke-Graph PATCH "https://graph.microsoft.com/v1.0/applications/$($App.id)" $Body | Out-Null
    }
}

function Wait-AppScope($App, [string]$ScopeId) {
    if ($WhatIfPreference) { return }
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        $current = Invoke-Graph GET "https://graph.microsoft.com/v1.0/applications/$($App.id)"
        if (@($current.api.oauth2PermissionScopes) | Where-Object { $_.id -eq $ScopeId }) { return }
        Start-Sleep -Seconds 2
    }
    throw "Scope $ScopeId is not readable on '$($App.displayName)' yet. Re-run the script; if it keeps failing, confirm the exposed API scope was created in the portal."
}

function Ensure-ServicePrincipal($App) {
    $filter = [Uri]::EscapeDataString("appId eq '$($App.appId)'")
    $result = Invoke-Graph GET "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=$filter"
    if (@($result.value).Count -gt 0) { return @($result.value)[0] }
    return Invoke-Graph POST 'https://graph.microsoft.com/v1.0/servicePrincipals' @{ appId = $App.appId; tags = @($tag) }
}

function Ensure-Secret($App, [string]$EnvironmentName) {
    $existing = Get-EnvValue $EnvironmentName
    if (-not $RotateSecrets -and -not [string]::IsNullOrWhiteSpace($existing)) { return }
    if (-not $PSCmdlet.ShouldProcess($App.displayName, "Create $SecretLifetimeDays-day client secret")) { return }
    $response = Invoke-Graph POST "https://graph.microsoft.com/v1.0/applications/$($App.id)/addPassword" @{
        passwordCredential = @{ displayName = 'Local Docker lab'; endDateTime = [DateTimeOffset]::UtcNow.AddDays($SecretLifetimeDays).ToString('o') }
    }
    Set-EnvValue $EnvironmentName $response.secretText
}

$apps = [ordered]@{
    Oidc = Get-OrCreateApp "$NamePrefix - 01 OIDC Web"
    Delegated = Get-OrCreateApp "$NamePrefix - 03 Delegated OAuth"
    Device = Get-OrCreateApp "$NamePrefix - 04 Device Code"
    OboWeb = Get-OrCreateApp "$NamePrefix - 05 OBO Web"
    OboApi = Get-OrCreateApp "$NamePrefix - 05 OBO API"
    ClientCredentials = Get-OrCreateApp "$NamePrefix - 06 Client Credentials"
    ClientCredentialsApi = Get-OrCreateApp "$NamePrefix - 06 Client Credentials API"
}
if ($apps.Values -contains $null) { Write-Host 'WhatIf completed; no .env identifiers were updated.'; exit 0 }

$graphUserRead = @(@{ resourceAppId = $graphAppId; resourceAccess = @(@{ id = $graphUserReadScopeId; type = 'Scope' }) })
Update-App $apps.Oidc @{ web = @{ redirectUris = @('https://localhost:5101/signin-oidc'); homePageUrl = 'https://localhost:5101'; logoutUrl = 'https://localhost:5101/signout-callback-oidc'; implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false } } }
Update-App $apps.Delegated @{ web = @{ redirectUris = @('https://localhost:5103/signin-oidc'); homePageUrl = 'https://localhost:5103'; logoutUrl = 'https://localhost:5103/signout-callback-oidc'; implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false } }; requiredResourceAccess = $graphUserRead }
Update-App $apps.Device @{ isFallbackPublicClient = $true; publicClient = @{ redirectUris = @('https://login.microsoftonline.com/common/oauth2/nativeclient') }; requiredResourceAccess = $graphUserRead }
$oboScope = @{ id = $oboScopeId; adminConsentDescription = 'Allow the web client to call the OBO API as the signed-in user.'; adminConsentDisplayName = 'Call OBO API as user'; isEnabled = $true; type = 'User'; userConsentDescription = 'Allow this app to call the OBO API on your behalf.'; userConsentDisplayName = 'Call OBO API'; value = 'access_as_user' }
# Entra validates api.preAuthorizedApplications against the scopes already persisted on the application,
# so access_as_user must be committed by its own PATCH before the OBO web client can be pre-authorized
# for it. Sending both in one request fails with InvalidValue: "Property
# api.preAuthorizedApplications.delegatedPermissionIds has a Permission Id that cannot be found in the
# AppPermissions sets." The second PATCH resends the scope so the exposed API survives either
# merge or replace semantics on the api complex type.
Update-App $apps.OboApi @{ identifierUris = @("api://$($apps.OboApi.appId)"); api = @{ requestedAccessTokenVersion = 2; oauth2PermissionScopes = @($oboScope) }; requiredResourceAccess = $graphUserRead }
Wait-AppScope $apps.OboApi $oboScopeId
Update-App $apps.OboApi @{ api = @{ requestedAccessTokenVersion = 2; oauth2PermissionScopes = @($oboScope); preAuthorizedApplications = @(@{ appId = $apps.OboWeb.appId; delegatedPermissionIds = @($oboScopeId) }) } }
Update-App $apps.OboWeb @{ web = @{ redirectUris = @('https://localhost:5105/signin-oidc'); homePageUrl = 'https://localhost:5105'; logoutUrl = 'https://localhost:5105/signout-callback-oidc'; implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false } }; requiredResourceAccess = @(@{ resourceAppId = $apps.OboApi.appId; resourceAccess = @(@{ id = $oboScopeId; type = 'Scope' }) }) }
Update-App $apps.ClientCredentialsApi @{ identifierUris = @("api://$($apps.ClientCredentialsApi.appId)"); api = @{ requestedAccessTokenVersion = 2 }; appRoles = @(@{ id = $clientCredentialsRoleId; allowedMemberTypes = @('Application'); description = 'Allows an application to run the app-only lab endpoint.'; displayName = 'Run lab'; isEnabled = $true; value = 'Lab.Run' }) }
Update-App $apps.ClientCredentials @{ requiredResourceAccess = @(@{ resourceAppId = $apps.ClientCredentialsApi.appId; resourceAccess = @(@{ id = $clientCredentialsRoleId; type = 'Role' }) }) }

$clientSp = Ensure-ServicePrincipal $apps.ClientCredentials
$resourceSp = Ensure-ServicePrincipal $apps.ClientCredentialsApi
$assignments = Invoke-Graph GET "https://graph.microsoft.com/v1.0/servicePrincipals/$($clientSp.id)/appRoleAssignments"
if (-not (@($assignments.value) | Where-Object { $_.resourceId -eq $resourceSp.id -and $_.appRoleId -eq $clientCredentialsRoleId })) {
    if ($PSCmdlet.ShouldProcess($apps.ClientCredentials.displayName, 'Assign Lab.Run app role')) {
        Invoke-Graph POST "https://graph.microsoft.com/v1.0/servicePrincipals/$($clientSp.id)/appRoleAssignments" @{ principalId = $clientSp.id; resourceId = $resourceSp.id; appRoleId = $clientCredentialsRoleId } | Out-Null
    }
}

Set-EnvValue 'ENTRA_TENANT_ID' $context.TenantId
Set-EnvValue 'OIDC_CLIENT_ID' $apps.Oidc.appId
Set-EnvValue 'DELEGATED_CLIENT_ID' $apps.Delegated.appId
Set-EnvValue 'DEVICE_CLIENT_ID' $apps.Device.appId
Set-EnvValue 'OBO_WEB_CLIENT_ID' $apps.OboWeb.appId
Set-EnvValue 'OBO_API_CLIENT_ID' $apps.OboApi.appId
Set-EnvValue 'CLIENT_CREDENTIALS_CLIENT_ID' $apps.ClientCredentials.appId
Set-EnvValue 'CLIENT_CREDENTIALS_API_CLIENT_ID' $apps.ClientCredentialsApi.appId
Ensure-Secret $apps.Oidc 'OIDC_CLIENT_SECRET'
Ensure-Secret $apps.Delegated 'DELEGATED_CLIENT_SECRET'
Ensure-Secret $apps.OboWeb 'OBO_WEB_CLIENT_SECRET'
Ensure-Secret $apps.OboApi 'OBO_API_CLIENT_SECRET'
Ensure-Secret $apps.ClientCredentials 'CLIENT_CREDENTIALS_CLIENT_SECRET'

Write-Host 'Entra app registrations are configured and identifiers/secrets were written to the gitignored .env file.'
Write-Host 'Complete delegated admin consent and the manual SAML enterprise-application steps in docs/entra-setup.md.'
