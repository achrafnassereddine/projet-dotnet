param(
    [ValidateSet("VerifyAndPrep", "LiveDemo")]
    [string]$Mode = "VerifyAndPrep",
    [string]$BaseUrl = "https://localhost:7263",
    [switch]$RotateExposedKeys,
    [int]$PaceMs = 3500
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$ping = & curl.exe -sk -o NUL -w "%{http_code}" "$($BaseUrl.TrimEnd('/'))/"
if ($ping -ne "200") {
    Write-Host "[FAIL] Server is not reachable at $BaseUrl (HTTP $ping). Start it with: dotnet run --launch-profile https" -ForegroundColor Red
    exit 1
}

$env:DSO_BASE_URL       = $BaseUrl.TrimEnd('/')
$env:DSO_MODE           = if ($Mode -eq "LiveDemo") { "live" } else { "verify" }
$env:DSO_PACE_MS        = "$PaceMs"
$env:DSO_ROTATE_EXPOSED = if ($RotateExposedKeys) { "1" } else { "0" }

Push-Location $scriptDir
try {
    node ".\demo-day.mjs"
    exit $LASTEXITCODE
} finally {
    Pop-Location
}