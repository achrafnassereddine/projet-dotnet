param(
    [string]$BaseUrl    = "https://localhost:7263",
    [string]$ApiKey     = $env:DSO_API_KEY,
    [string]$OwnerEmail = $env:DSO_OWNER_EMAIL,
    [string]$OwnerPass  = $env:DSO_OWNER_PASS,
    [string]$AdminEmail = $env:DSO_ADMIN_EMAIL,
    [string]$AdminPass  = $env:DSO_ADMIN_PASS,
    [string]$DevEmail   = $env:DSO_DEV_EMAIL,
    [string]$DevPass    = $env:DSO_DEV_PASS,
    [string]$SocEmail   = $env:DSO_SOC_EMAIL,
    [string]$SocPass    = $env:DSO_SOC_PASS,
    [switch]$SkipBrowser
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BaseUrl   = $BaseUrl.TrimEnd('/')
$failures  = 0

function Test-Check([string]$Label, [bool]$Ok, [string]$Detail = "") {
    if (-not $Ok) { $script:failures++ }
    $tag   = if ($Ok) { "[PASS]" } else { "[FAIL]" }
    $color = if ($Ok) { "Green" } else { "Red" }
    Write-Host "$tag $Label" -ForegroundColor $color -NoNewline
    if ($Detail) { Write-Host " -> $Detail" -ForegroundColor DarkGray } else { Write-Host "" }
}

function Get-Headers([string]$Url) {
    return (curl.exe -sk -D - -o NUL -X GET $Url | Out-String)
}

function Invoke-Curl([string]$Url, [string]$Method = "GET", [string[]]$ExtraArgs = @()) {
    $raw = & curl.exe -sk -X $Method @ExtraArgs -w "`n__STATUS__:%{http_code}" $Url | Out-String
    $idx = $raw.LastIndexOf("`n__STATUS__:")
    if ($idx -lt 0) { return @{ Status = 0; Body = $raw.Trim() } }
    return @{
        Status = [int]($raw.Substring($idx + 12).Trim())
        Body   = $raw.Substring(0, $idx).Trim()
    }
}

Write-Host "=== Step 1: Server Reachability ===" -ForegroundColor Cyan
$ping = Invoke-Curl "$BaseUrl/"
if ($ping.Status -ne 200) {
    Write-Host "[FAIL] Server not reachable at $BaseUrl (HTTP $($ping.Status)). Start it with: dotnet run --launch-profile https" -ForegroundColor Red
    exit 1
}
Test-Check "GET / returns 200" $true "HTTP 200"

Write-Host "`n=== Step 2: Security Headers, Cache & Swagger ===" -ForegroundColor Cyan
$homeHdr = Get-Headers "$BaseUrl/"
Test-Check "index.html no-store Cache-Control" ($homeHdr -imatch 'cache-control:.*no-store')
Test-Check "X-Content-Type-Options: nosniff" ($homeHdr -imatch 'x-content-type-options:\s*nosniff')
Test-Check "X-Frame-Options: DENY" ($homeHdr -imatch 'x-frame-options:\s*DENY')
Test-Check "Referrer-Policy set" ($homeHdr -imatch 'referrer-policy:\s*strict-origin-when-cross-origin')
Test-Check "Permissions-Policy set" ($homeHdr -imatch 'permissions-policy:')
Test-Check "Content-Security-Policy on SPA" ($homeHdr -imatch 'content-security-policy:')

if ($ping.Body -match '(/assets/[^"''\s>]+\.(?:js|css))') {
    $assetHdr = Get-Headers "$BaseUrl$($Matches[1])"
    Test-Check "Immutable cache on $($Matches[1])" ($assetHdr -imatch 'cache-control:.*immutable' -and $assetHdr -imatch 'max-age=31536000')
} else {
    Test-Check "Located hashed /assets/* file" $false
}

$swUiHdr = Get-Headers "$BaseUrl/swagger/index.html"
Test-Check "Swagger UI 200 & CSP skipped" (($swUiHdr -imatch '^HTTP/\S+\s+200') -and ($swUiHdr -inotmatch 'content-security-policy:'))

Write-Host "`n=== Step 3: API 404 / 401 & Optional BUILD-201 CI/CD Ingestion ===" -ForegroundColor Cyan
$nf = Invoke-Curl "$BaseUrl/api/does-not-exist-test"
Test-Check "Unknown /api/* -> 404 JSON" ($nf.Status -eq 404 -and $nf.Body -match 'message') "HTTP $($nf.Status)"

$u401 = Invoke-Curl "$BaseUrl/api/admin/dashboard"
Test-Check "Unauth GET /api/admin/dashboard -> 401 JSON" ($u401.Status -eq 401 -and $u401.Body -match 'message') "HTTP $($u401.Status)"

$badKeyFile = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($badKeyFile, '{"outil":"Trivy","vulnerabilites":[]}', (New-Object System.Text.UTF8Encoding($false)))
    $bad = Invoke-Curl "$BaseUrl/api/Rapports" "POST" @(
        "-H", "Authorization: Bearer dso_live_invalid_smoke_test",
        "-H", "Content-Type: application/json",
        "--data-binary", "@$badKeyFile"
    )
    Test-Check "Invalid dso_live_ key POST /api/Rapports -> 401" ($bad.Status -eq 401) "HTTP $($bad.Status)"
} finally {
    Remove-Item -LiteralPath $badKeyFile -ErrorAction SilentlyContinue
}

if (-not [string]::IsNullOrWhiteSpace($ApiKey)) {
    $payloadFile = [System.IO.Path]::GetTempFileName()
    try {
        $demoPayload = [ordered]@{
            outil          = "Trivy"
            commitSha      = "9f84c2d1e7b3a40519c8d2e6f4a1b7c9d0e2f3a4"
            branche        = "main"
            numeroBuild    = "BUILD-201"
            vulnerabilites = @(
                [ordered]@{
                    cveId          = "CVE-2024-30105"
                    titre          = "Unbounded recursion in Npgsql SSL/TLS renegotiation"
                    description    = "Improper TLS renegotiation handling in Npgsql allows CPU or stack exhaustion on crafted renegotiation requests."
                    fichier        = "src/Gateway.Api/Gateway.Api.csproj"
                    ligne          = 18
                    package        = "Npgsql"
                    recommandation = "Upgrade Npgsql to 8.0.3 or later"
                    scoreBrut      = 7.5
                    gravite        = "Haute"
                },
                [ordered]@{
                    cveId          = "CVE-2024-29041"
                    titre          = "Information disclosure via improper cookie handling in Netty"
                    description    = "Improper cookie header parsing in io.netty:netty-codec-http can expose session or header metadata under crafted requests."
                    fichier        = "infra/proxy/pom.xml"
                    ligne          = 42
                    package        = "io.netty:netty-codec-http"
                    recommandation = "Upgrade io.netty:netty-codec-http to 4.1.108.Final or later"
                    scoreBrut      = 6.1
                    gravite        = "Moyenne"
                },
                [ordered]@{
                    cveId          = "SECRET-STRIPE-LIVE-001"
                    titre          = "Stripe live secret key exposed in configuration template"
                    description    = "A live Stripe secret API key pattern was detected in a tracked repository configuration file."
                    fichier        = "config/payments.staging.json"
                    ligne          = 12
                    package        = "config/payments.staging.json"
                    recommandation = "Revoke the key in Stripe, move secrets to environment/vault variables, and scrub git history"
                    scoreBrut      = 9.1
                    gravite        = "Critique"
                },
                [ordered]@{
                    cveId          = "CWE-89-SQLI-014"
                    titre          = "SQL injection from untrusted query parameter in ledger search"
                    description    = "Untrusted request input is concatenated into a SQL query string without parameterization."
                    fichier        = "src/Ledger.Service/Repositories/TransactionRepository.cs"
                    ligne          = 87
                    package        = "src/Ledger.Service/Repositories/TransactionRepository.cs"
                    recommandation = "Use parameterized SQL commands or Entity Framework Core LINQ queries"
                    scoreBrut      = 8.6
                    gravite        = "Haute"
                }
            )
        }
        $demoJson = $demoPayload | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText($payloadFile, $demoJson, (New-Object System.Text.UTF8Encoding($false)))
        $ing = Invoke-Curl "$BaseUrl/api/Rapports" "POST" @(
            "-H", "Authorization: Bearer $ApiKey",
            "-H", "Content-Type: application/json",
            "--data-binary", "@$payloadFile"
        )
        Test-Check "CI/CD BUILD-201 ingestion POST /api/Rapports -> 2xx" ($ing.Status -ge 200 -and $ing.Status -lt 300) "HTTP $($ing.Status)"
    } finally {
        Remove-Item -LiteralPath $payloadFile -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "[SKIP] CI/CD BUILD-201 ingestion (pass -ApiKey 'dso_live_...' to test ingestion + Telegram)" -ForegroundColor Yellow
}

if (-not $SkipBrowser) {
    Write-Host "`n=== Step 4: Playwright E2E, RBAC, Mobile Drawer & Viewports ===" -ForegroundColor Cyan
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host "[FAIL] Node.js not found on PATH." -ForegroundColor Red
        exit 1
    }

    $env:DSO_BASE_URL    = $BaseUrl
    $env:DSO_OWNER_EMAIL = $OwnerEmail
    $env:DSO_OWNER_PASS  = $OwnerPass
    $env:DSO_ADMIN_EMAIL = $AdminEmail
    $env:DSO_ADMIN_PASS  = $AdminPass
    $env:DSO_DEV_EMAIL   = $DevEmail
    $env:DSO_DEV_PASS    = $DevPass
    $env:DSO_SOC_EMAIL   = $SocEmail
    $env:DSO_SOC_PASS    = $SocPass

    Push-Location $scriptDir
    try {
        node ".\e2e-suite.mjs"
        if ($LASTEXITCODE -ne 0) { $failures++ }
    } finally {
        Pop-Location
    }
}

Write-Host ""
if ($failures -eq 0) {
    Write-Host "[ALL GREEN] Automated suite completed with 0 failures." -ForegroundColor Green
    exit 0
} else {
    Write-Host "[FAILED] $failures check group(s) failed. See output above." -ForegroundColor Red
    exit 1
}