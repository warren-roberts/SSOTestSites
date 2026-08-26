[CmdletBinding()]
param(
    [switch]$SkipLiveTokenCheck
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
if (-not (Test-Path -LiteralPath $envPath)) { throw '.env does not exist. Run Initialize-EntraLab.ps1 first.' }
Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.35.0
Connect-MgGraph -Scopes 'Application.Read.All' -NoWelcome
$context = Get-MgContext

$values = @{}
foreach ($line in Get-Content -LiteralPath $envPath) {
    if ($line -match '^(?<key>[A-Z0-9_]+)=(?<value>.*)$') { $values[$Matches.key] = $Matches.value }
}
$expected = @(
    @{ Key = 'OIDC_CLIENT_ID'; Redirect = 'https://localhost:5101/signin-oidc' },
    @{ Key = 'DELEGATED_CLIENT_ID'; Redirect = 'https://localhost:5103/signin-oidc' },
    @{ Key = 'DEVICE_CLIENT_ID'; Redirect = 'https://login.microsoftonline.com/common/oauth2/nativeclient' },
    @{ Key = 'OBO_WEB_CLIENT_ID'; Redirect = 'https://localhost:5105/signin-oidc' },
    @{ Key = 'OBO_API_CLIENT_ID'; Redirect = $null },
    @{ Key = 'CLIENT_CREDENTIALS_CLIENT_ID'; Redirect = $null },
    @{ Key = 'CLIENT_CREDENTIALS_API_CLIENT_ID'; Redirect = $null }
)
$failures = 0
$appsByKey = @{}
if ([string]::IsNullOrWhiteSpace($values.ENTRA_TENANT_ID)) {
    Write-Error 'ENTRA_TENANT_ID is empty.' -ErrorAction Continue
    $failures++
} elseif ($values.ENTRA_TENANT_ID -ne $context.TenantId) {
    Write-Error "The connected tenant does not match ENTRA_TENANT_ID ($($values.ENTRA_TENANT_ID))." -ErrorAction Continue
    $failures++
}
foreach ($item in $expected) {
    $clientId = $values[$item.Key]
    if ([string]::IsNullOrWhiteSpace($clientId)) { Write-Error "$($item.Key) is empty." -ErrorAction Continue; $failures++; continue }
    $filter = [Uri]::EscapeDataString("appId eq '$clientId'")
    $response = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/applications?`$filter=$filter" -OutputType PSObject
    $app = @($response.value) | Select-Object -First 1
    if (-not $app) { Write-Error "No app registration has appId $clientId ($($item.Key))." -ErrorAction Continue; $failures++; continue }
    if (@($app.tags) -notcontains 'sso-test-sites-managed') { Write-Error "$($app.displayName) is missing the sso-test-sites-managed tag." -ErrorAction Continue; $failures++; continue }
    $redirects = @($app.web.redirectUris) + @($app.publicClient.redirectUris)
    if ($item.Redirect -and $redirects -notcontains $item.Redirect) { Write-Error "$($app.displayName) is missing redirect URI $($item.Redirect)." -ErrorAction Continue; $failures++; continue }
    $appsByKey[$item.Key] = $app
    Write-Host "OK  $($item.Key) -> $($app.displayName)"
}

# --- Protected-API contract checks -------------------------------------------------------------
# The checks above prove the registrations exist. These prove that what Entra will put in a token
# matches what the containers are configured to accept - the class of mismatch that otherwise only
# surfaces as a 401 after a full browser sign-in.

$composePath = Join-Path $root 'compose.yaml'
$composeText = if (Test-Path -LiteralPath $composePath) { Get-Content -Raw -LiteralPath $composePath } else { $null }

function Get-ComposeServiceEnv([string]$Service, [string]$Key) {
    if ($null -eq $composeText) { return $null }
    $block = [regex]::Match($composeText, '(?ms)^  ' + [regex]::Escape($Service) + ':(.*?)(?=^  \S|\z)')
    if (-not $block.Success) { return $null }
    $entry = [regex]::Match($block.Groups[1].Value, '(?m)^\s*' + [regex]::Escape($Key) + ':\s*(\S+)\s*$')
    if ($entry.Success) { return $entry.Groups[1].Value }
    return $null
}

function Expand-EnvRef([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $out = $Value
    foreach ($name in $values.Keys) { $out = $out.Replace('${' + $name + '}', $values[$name]) }
    return $out
}

# A v2 access token carries the resource's bare client ID as 'aud'; api://{clientId} is the v1 form.
function Get-ExpectedAudience($App) {
    if ($App.api.requestedAccessTokenVersion -eq 2) { return $App.appId }
    return "api://$($App.appId)"
}

foreach ($api in @(
    @{ Key = 'OBO_API_CLIENT_ID'; Service = 'obo-api' },
    @{ Key = 'CLIENT_CREDENTIALS_API_CLIENT_ID'; Service = 'client-credentials-api' })) {
    $app = $appsByKey[$api.Key]
    if (-not $app) { continue }
    $expectedAud = Get-ExpectedAudience $app
    $configured = Expand-EnvRef (Get-ComposeServiceEnv $api.Service 'Entra__Audience')
    $version = if ($null -eq $app.api.requestedAccessTokenVersion) { '1 (unset)' } else { $app.api.requestedAccessTokenVersion }
    if ([string]::IsNullOrWhiteSpace($configured)) {
        Write-Warning "Could not read Entra__Audience for service '$($api.Service)' from compose.yaml; skipping its audience check."
    } elseif ($configured -ne $expectedAud) {
        Write-Error "$($app.displayName) issues access token version $version, so 'aud' will be '$expectedAud', but compose.yaml configures service '$($api.Service)' with Entra__Audience '$configured'. Token validation will fail with IDX10214." -ErrorAction Continue
        $failures++
    } else {
        Write-Host "OK  $($api.Service) audience '$configured' matches token version $version"
    }
}

# The OBO web client can only request access_as_user if the API exposes it and pre-authorizes the
# client. Provisioning must apply the scope before the pre-authorization, so verify both landed.
$oboApi = $appsByKey['OBO_API_CLIENT_ID']
if ($oboApi) {
    $scope = @($oboApi.api.oauth2PermissionScopes) | Where-Object { $_.value -eq 'access_as_user' } | Select-Object -First 1
    if (-not $scope) {
        Write-Error "$($oboApi.displayName) does not expose the access_as_user scope. Re-run Initialize-EntraLab.ps1." -ErrorAction Continue
        $failures++
    } elseif (-not $scope.isEnabled) {
        Write-Error "$($oboApi.displayName) exposes access_as_user but it is disabled." -ErrorAction Continue
        $failures++
    } else {
        $webClientId = $values.OBO_WEB_CLIENT_ID
        $pre = @($oboApi.api.preAuthorizedApplications) | Where-Object { $_.appId -eq $webClientId } | Select-Object -First 1
        if (-not $pre -or @($pre.delegatedPermissionIds) -notcontains $scope.id) {
            Write-Error "$($oboApi.displayName) does not pre-authorize the OBO web client ($webClientId) for access_as_user. Re-run Initialize-EntraLab.ps1." -ErrorAction Continue
            $failures++
        } else {
            Write-Host 'OK  OBO API exposes access_as_user and pre-authorizes the OBO web client'
        }
    }
}

# --- Live app-only token check -----------------------------------------------------------------
# Client credentials is the only lab flow that needs no interactive user, so it can be exercised for
# real here. One request proves audience, app-role assignment and admin consent together.
# The secret is sent only to the Microsoft Entra token endpoint and is never written to output.

if ($SkipLiveTokenCheck) {
    Write-Warning 'Skipping the live app-only token check (-SkipLiveTokenCheck).'
} elseif ([string]::IsNullOrWhiteSpace($values.CLIENT_CREDENTIALS_CLIENT_SECRET)) {
    Write-Warning 'CLIENT_CREDENTIALS_CLIENT_SECRET is empty; skipping the live app-only token check.'
} else {
    try {
        $tokenResponse = Invoke-RestMethod -Method POST -ContentType 'application/x-www-form-urlencoded' `
            -Uri "https://login.microsoftonline.com/$($values.ENTRA_TENANT_ID)/oauth2/v2.0/token" `
            -Body @{
                client_id     = $values.CLIENT_CREDENTIALS_CLIENT_ID
                client_secret = $values.CLIENT_CREDENTIALS_CLIENT_SECRET
                scope         = "api://$($values.CLIENT_CREDENTIALS_API_CLIENT_ID)/.default"
                grant_type    = 'client_credentials'
            }
        $segment = $tokenResponse.access_token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        while ($segment.Length % 4) { $segment += '=' }
        $claims = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($segment)) | ConvertFrom-Json

        $ccApi = $appsByKey['CLIENT_CREDENTIALS_API_CLIENT_ID']
        $expectedAud = if ($ccApi) { Get-ExpectedAudience $ccApi } else { $values.CLIENT_CREDENTIALS_API_CLIENT_ID }
        if ($claims.aud -ne $expectedAud) {
            Write-Error "The app-only token's aud is '$($claims.aud)' but '$expectedAud' was expected." -ErrorAction Continue
            $failures++
        } else {
            Write-Host "OK  app-only token issued with aud '$($claims.aud)' (v$($claims.ver))"
        }
        if (@($claims.roles) -notcontains 'Lab.Run') {
            Write-Error "The app-only token does not carry the Lab.Run app role (roles: $(@($claims.roles) -join ', ')). Confirm the app-role assignment and admin consent." -ErrorAction Continue
            $failures++
        } else {
            Write-Host 'OK  app-only token carries the Lab.Run app role'
        }
    } catch {
        # Surface the Entra error code only; the request body contains the client secret.
        $detail = $_.ErrorDetails.Message
        $code = if ($detail -and $detail -match '"error"\s*:\s*"([^"]+)"') { $Matches[1] } else { $_.Exception.Message }
        Write-Error "Could not acquire an app-only access token ($code). Check the client secret in .env, the app-role assignment, and admin consent." -ErrorAction Continue
        $failures++
    }
}

if ([string]::IsNullOrWhiteSpace($values.SAML_IDP_METADATA_URL)) { Write-Warning 'SAML_IDP_METADATA_URL is empty; complete docs/entra-setup.md.' }
if ($failures -gt 0) { throw "$failures Entra configuration check(s) failed." }
Write-Host 'Entra configuration verification passed.'
