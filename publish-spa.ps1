$ErrorActionPreference = "Stop"

$solutionRoot = "C:\Users\Achraf\Desktop\DEVSEC_PROJETDOTNET"
$backendRoot  = Join-Path $solutionRoot "DevSecOpsSaaS"
$wwwroot      = Join-Path $backendRoot "wwwroot"
$preferredApp = Join-Path $backendRoot "ClientApp"
$altApp       = Join-Path $solutionRoot "ClientApp"

$clientApp = if (Test-Path -LiteralPath (Join-Path $preferredApp "package.json")) {
    $preferredApp
} elseif (Test-Path -LiteralPath (Join-Path $altApp "package.json")) {
    $altApp
} else {
    throw "ClientApp\package.json not found."
}

Write-Host "Building React SPA in $clientApp..." -ForegroundColor Cyan
Push-Location $clientApp
try {
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed." }
} finally {
    Pop-Location
}

$distDir = Join-Path $clientApp "dist"
if (-not (Test-Path -LiteralPath (Join-Path $distDir "index.html"))) {
    throw "Missing $distDir\index.html after build."
}

New-Item -ItemType Directory -Path $wwwroot -Force | Out-Null
$oldAssets = Join-Path $wwwroot "assets"
$oldIndex  = Join-Path $wwwroot "index.html"
$oldFav    = Join-Path $wwwroot "favicon.svg"
if (Test-Path -LiteralPath $oldAssets) { Remove-Item -LiteralPath $oldAssets -Recurse -Force }
if (Test-Path -LiteralPath $oldIndex)  { Remove-Item -LiteralPath $oldIndex -Force }
if (Test-Path -LiteralPath $oldFav)    { Remove-Item -LiteralPath $oldFav -Force }

Get-ChildItem -LiteralPath $distDir -Force | Copy-Item -Destination $wwwroot -Recurse -Force
Write-Host "[OK] Deployed SPA dist\* -> $wwwroot (hard-refresh browser: Ctrl+Shift+R)." -ForegroundColor Green