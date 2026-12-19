param(
    [string]$SqlServer = "",
    [switch]$NoRun
)

$ErrorActionPreference = "Stop"
$root      =$PSScriptRoot
$appDir    = Join-Path$root "DevSecOpsSaaS"
$bakSource = Join-Path$root "DevSecOpsSaaS.bak"
$metaPath  = Join-Path$root "db-meta.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$dbName = "DevSecOpsSaaS"
$sourceMajorVer = 0
if (Test-Path -LiteralPath $metaPath) {
    $meta = Get-Content -LiteralPath$metaPath -Raw | ConvertFrom-Json
    if ($meta.DatabaseName)    { $dbName =$meta.DatabaseName }
    if ($meta.SqlMajorVersion) { $sourceMajorVer = [int]$meta.SqlMajorVersion }
}

function Test-SqlInstance([string]$serverName, [int]$timeoutSec) {$cs = "Server=$serverName;Database=master;Integrated Security=True;TrustServerCertificate=True;Connection Timeout=$timeoutSec;"
    $conn = New-Object System.Data.SqlClient.SqlConnection $cs
    try {
        $conn.Open()$conn.Close()
        return $true
    } catch {
        return $false
    } finally {
        $conn.Dispose()
    }
}

Write-Host "=== 1/4 Detection de SQL Server ===" -ForegroundColor Cyan
if (-not $SqlServer) {$candidates = @(
        @{ Name = ".\SQLEXPRESS";           Timeout = 3 },
        @{ Name = "localhost";              Timeout = 3 },
        @{ Name = "(localdb)\MSSQLLocalDB"; Timeout = 6 }
    )
    foreach ($c in$candidates) {
        Write-Host "  Test de $($c.Name)..." -ForegroundColor DarkGray
        if (Test-SqlInstance $c.Name $c.Timeout) {
            $SqlServer =$c.Name
            break
        }
    }
}

if (-not $SqlServer) {$SqlServer = (Read-Host "Aucune instance detectee automatiquement. Entrez votre serveur SQL (ex: .\SQLEXPRESS ou (localdb)\MSSQLLocalDB)").Trim()
    if (-not $SqlServer -or -not (Test-SqlInstance$SqlServer 5)) {
        throw "Impossible de se connecter a SQL Server ($SqlServer). Verifiez que SQL Server est installe et demarre."
    }
}
Write-Host "[OK] SQL Server detecte : $SqlServer" -ForegroundColor Green

Write-Host "`n=== 2/4 Restauration de la base '$dbName' ===" -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $bakSource)) {
    throw "Fichier DevSecOpsSaaS.bak introuvable dans $root."
}

$publicDir = "C:\Users\Public\DevSecOpsDB"
New-Item -ItemType Directory -Path $publicDir -Force | Out-Null
& icacls $publicDir /grant "*S-1-1-0:(OI)(CI)F" /Q | Out-Null

$bakTemp = Join-Path $publicDir "DevSecOpsSaaS.bak"
Copy-Item -LiteralPath $bakSource -Destination $bakTemp -Force

$masterCs = "Server=$SqlServer;Database=master;Integrated Security=True;TrustServerCertificate=True;Connection Timeout=15;"
$conn = New-Object System.Data.SqlClient.SqlConnection $masterCs
$conn.Open()
try {
    # Verifier compatibilite de version majeure SQL Server
    $verCmd = $conn.CreateCommand()
    $verCmd.CommandText = "SELECT CAST(SERVERPROPERTY('ProductMajorVersion') AS INT)"
    $targetMajorVer = [int]$verCmd.ExecuteScalar()
    if ($sourceMajorVer -gt 0 -and $targetMajorVer -lt $sourceMajorVer) {
        throw "Version SQL Server trop ancienne (local=$targetMajorVer, backup=$sourceMajorVer). Installez SQL Server Express/LocalDB plus recent."
    }

    # Recuperer les dossiers Data et Log par defaut
    $pathCmd = $conn.CreateCommand()
    $pathCmd.CommandText = "SELECT CAST(SERVERPROPERTY('InstanceDefaultDataPath') AS NVARCHAR(4000)), CAST(SERVERPROPERTY('InstanceDefaultLogPath') AS NVARCHAR(4000))"
    $rdr = $pathCmd.ExecuteReader()
    $dataPath = ""
    $logPath  = ""
    if ($rdr.Read()) {
        if (-not $rdr.IsDBNull(0)) { $dataPath = $rdr.GetString(0) }
        if (-not $rdr.IsDBNull(1)) { $logPath  = $rdr.GetString(1) }
    }
    $rdr.Close()

    if (-not $dataPath) {
        $fbCmd = $conn.CreateCommand()
        $fbCmd.CommandText = "SELECT TOP 1 physical_name FROM sys.master_files WHERE database_id = 1 AND file_id = 1"
        $masterMdf = [string]$fbCmd.ExecuteScalar()
        $dataPath  = Split-Path -Parent $masterMdf
    }
    if (-not $logPath) { $logPath = $dataPath }
    $dataPath = $dataPath.TrimEnd('\')
    $logPath  = $logPath.TrimEnd('\')

    # Lire les noms logiques dans le fichier .bak
    $flCmd = $conn.CreateCommand()
    $flCmd.CommandText = "RESTORE FILELISTONLY FROM DISK = N'$($bakTemp.Replace("'", "''"))'"
    $flRdr = $flCmd.ExecuteReader()
    $moveClauses = New-Object System.Collections.Generic.List[string]
    $idx = 0
    while ($flRdr.Read()) {
        $idx++
        $logicalName = [string]$flRdr["LogicalName"]
        $fileType    = [string]$flRdr["Type"]
        $ext         = if ($fileType -eq "L") { "_log.ldf" } elseif ($idx -eq 1) { ".mdf" } else { "_$idx.ndf" }
        $destDir     = if ($fileType -eq "L") { $logPath } else { $dataPath }
        $destFile    = Join-Path $destDir ($dbName + $ext)
        $moveClauses.Add("MOVE N'$($logicalName.Replace("'", "''"))' TO N'$($destFile.Replace("'", "''"))'")
    }
    $flRdr.Close()

    $safeDb = $dbName.Replace("]", "]]")
    $restoreSql = @"
IF DB_ID(N'$($dbName.Replace("'", "''"))') IS NOT NULL
BEGIN
    ALTER DATABASE [$safeDb] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
END
RESTORE DATABASE [$safeDb]
FROM DISK = N'$($bakTemp.Replace("'", "''"))'
WITH $($moveClauses -join ", "), REPLACE, STATS = 25;
ALTER DATABASE [$safeDb] SET MULTI_USER;
"@

    $resCmd = $conn.CreateCommand()
    $resCmd.CommandTimeout = 180
    $resCmd.CommandText = $restoreSql
    [void]$resCmd.ExecuteNonQuery()
    Write-Host "[OK] Base '$dbName' restauree avec toutes les donnees !" -ForegroundColor Green
} finally {
    $conn.Close()
    $conn.Dispose()
    Remove-Item -LiteralPath $bakTemp -Force -ErrorAction SilentlyContinue
}

Write-Host "`n=== 3/4 Configuration appsettings.json, User Secrets & HTTPS ===" -ForegroundColor Cyan
$newConnStr = "Server=$SqlServer;Database=$dbName;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=True"

foreach ($cfgName in @("appsettings.json", "appsettings.Development.json")) {
    $cfgPath = Join-Path $appDir$cfgName
    if (Test-Path -LiteralPath $cfgPath) {
        $jsonObj = Get-Content -LiteralPath$cfgPath -Raw | ConvertFrom-Json
        if ($jsonObj.ConnectionStrings -and$jsonObj.ConnectionStrings.PSObject.Properties["DefaultConnection"]) {
            $jsonObj.ConnectionStrings.DefaultConnection = $newConnStr$outJson = $jsonObj \vert{} ConvertTo-Json -Depth 20 [System.IO.File]::WriteAllText($cfgPath, $outJson,$utf8NoBom)
            Write-Host "[OK] Chaine de connexion mise a jour dans $cfgName" -ForegroundColor Green
        }
    }
}

$secretsImport = Join-Path$root "USER-SECRETS-A-IMPORTER.json"
if (Test-Path -LiteralPath $secretsImport) {
    Push-Location $appDir
    try {
        Get-Content -LiteralPath $secretsImport -Raw | dotnet user-secrets set | Out-Null
        Write-Host "[OK] User Secrets importes" -ForegroundColor Green
    } finally {
        Pop-Location
    }
}

dotnet dev-certs https --trust | Out-Null
Write-Host "[OK] Certificat HTTPS local approuve" -ForegroundColor Green

Write-Host "`n=== 4/4 Pret ! ===" -ForegroundColor Cyan
Write-Host "URL    : https://localhost:7263" -ForegroundColor Yellow
Write-Host "Owner  : /owner/login -> owner_master_devsecops_2026_secret!" -ForegroundColor DarkGray
Write-Host "Admin  : admin@nexus-sec.ma / Admin@Nexus2026!" -ForegroundColor DarkGray
Write-Host "Dev    : dev@nexus-sec.ma   / Dev@Nexus2026!" -ForegroundColor DarkGray
Write-Host "SOC    : soc@nexus-sec.ma   / Soc@Nexus2026!" -ForegroundColor DarkGray

if (-not $NoRun) {
    Write-Host "`nLancement du serveur ASP.NET Core..." -ForegroundColor Green
    Push-Location $appDir
    try {
        dotnet run --launch-profile https
    } finally {
        Pop-Location
    }
}