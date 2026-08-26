[CmdletBinding()]
param()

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
    Write-Host "OK  $($item.Key) -> $($app.displayName)"
}
if ([string]::IsNullOrWhiteSpace($values.SAML_IDP_METADATA_URL)) { Write-Warning 'SAML_IDP_METADATA_URL is empty; complete docs/entra-setup.md.' }
if ($failures -gt 0) { throw "$failures Entra configuration check(s) failed." }
Write-Host 'Entra configuration verification passed.'
