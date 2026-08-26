[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $root '.env'
$examplePath = Join-Path $root '.env.example'
$certDirectory = Join-Path $root '.certs'
$certPath = Join-Path $certDirectory 'localhost.pfx'

if (-not (Test-Path -LiteralPath $envPath)) { Copy-Item -LiteralPath $examplePath -Destination $envPath }
New-Item -ItemType Directory -Path $certDirectory -Force | Out-Null

function Get-EnvValue([string]$Name) {
    $line = Get-Content -LiteralPath $envPath | Where-Object { $_ -match "^$([regex]::Escape($Name))=" } | Select-Object -Last 1
    if ($line) { return ($line -split '=', 2)[1] }
    return $null
}

function Set-EnvValue([string]$Name, [string]$Value) {
    $lines = [System.Collections.Generic.List[string]](Get-Content -LiteralPath $envPath)
    $index = -1
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match "^$([regex]::Escape($Name))=") { $index = $i; break } }
    if ($index -ge 0) { $lines[$index] = "$Name=$Value" } else { $lines.Add("$Name=$Value") }
    Set-Content -LiteralPath $envPath -Value $lines -Encoding utf8NoBOM
}

$password = Get-EnvValue 'HTTPS_CERTIFICATE_PASSWORD'
if ([string]::IsNullOrWhiteSpace($password)) {
    $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)).ToLowerInvariant()
    Set-EnvValue 'HTTPS_CERTIFICATE_PASSWORD' $password
}

if ((Test-Path -LiteralPath $certPath) -and -not $Force) {
    Write-Host 'Local HTTPS certificate already exists. Use -Force to replace it.'
    exit 0
}

dotnet dev-certs https --export-path $certPath --password $password --trust
if ($LASTEXITCODE -ne 0) { throw 'dotnet dev-certs failed.' }
Write-Host "Trusted localhost certificate created at $certPath. Its password is stored only in the gitignored .env file."
