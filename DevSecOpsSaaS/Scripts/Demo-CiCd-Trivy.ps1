<#
.SYNOPSIS
    Simule un pipeline CI/CD executant un scan de type Trivy et poussant le rapport vers POST /api/rapports.
.EXAMPLE
    .\Demo-CiCd-Trivy.ps1 -ApiKey "ma_cle_pipeline_en_clair" -BaseUrl "https://localhost:7145"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ApiKey = "dso_live_1002_f7149300d6b6e74b0397e32a5ef104cb20bcef92275cffa8",

    [Parameter(Mandatory = $false)]
    [string]$BaseUrl = "https://localhost:7145",

    [Parameter(Mandatory = $false)]
    [string]$CommitSha = "7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e",

    [Parameter(Mandatory = $false)]
    [string]$Branche = "main",

    [Parameter(Mandatory = $false)]
    [string]$NumeroBuild = "gh-run-2026-11-21-01"
)

$ErrorActionPreference = "Stop"

# Ignorer les certificats auto-signes locaux en developpement (PowerShell 7+)
$skipCertArg = @{}
if ($PSVersionTable.PSVersion.Major -ge 6) {
    $skipCertArg["SkipCertificateCheck"] = $true
} else {
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
}

$endpoint = "$($BaseUrl.TrimEnd('/'))/api/rapports"

# 1. Test 401 : appel sans en-tete Authorization
Write-Host "[1/3] Test d'acces sans cle API (attendu : 401 Unauthorized)..." -ForegroundColor Cyan
try {
    Invoke-RestMethod -Uri $endpoint -Method Post -ContentType "application/json" -Body "{}" @skipCertArg | Out-Null
    Write-Warning "Reponse inattendue : 200/201 sans authentification."
} catch {
    $code = [int]$_.Exception.Response.StatusCode
    Write-Host "  -> Statut obtenu : $code" -ForegroundColor Green
}

if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    Write-Host ""
    Write-Host "Aucune -ApiKey fournie. Pour tester le 400 et le 201, passez -ApiKey '<cle_en_clair>' correspondant au HashCle SHA-256 en base." -ForegroundColor Yellow
    exit 0
}

$headers = @{
    "Authorization" = "Bearer $ApiKey"
    "Content-Type"  = "application/json"
}

# 2. Test 400 : payload invalide (champs obligatoires manquants / score hors plage)
Write-Host "[2/3] Test d'envoi d'un rapport invalide (attendu : 400 Bad Request)..." -ForegroundColor Cyan
$payloadInvalide = @{
    outil = ""
    commitSha = ""
    branche = ""
    numeroBuild = ""
    vulnerabilites = @(
        @{
            cveId = ""
            titre = ""
            description = ""
            package = ""
            scoreBrut = 15.0
            gravite = ""
        }
    )
} | ConvertTo-Json -Depth 5

try {
    Invoke-RestMethod -Uri $endpoint -Method Post -Headers $headers -Body $payloadInvalide @skipCertArg | Out-Null
    Write-Warning "Reponse inattendue : un payload invalide a ete accepte."
} catch {
    $code = [int]$_.Exception.Response.StatusCode
    Write-Host "  -> Statut obtenu : $code" -ForegroundColor Green
}

# 3. Test 201 : rapport type Trivy valide
Write-Host "[3/3] Envoi d'un rapport type Trivy valide (attendu : 201 Created)..." -ForegroundColor Cyan
$rapportTrivy = @{
    outil = "Trivy"
    commitSha = $CommitSha
    branche = $Branche
    numeroBuild = $NumeroBuild
    vulnerabilites = @(
        @{
            cveId = "CVE-2024-3094"
            titre = "XZ Utils malicious upstream code"
            description = "Backdoor detectee dans xz-utils lors de l'analyse d'image/package."
            fichier = "Dockerfile"
            ligne = 14
            package = "xz-utils@5.6.1"
            recommandation = "Mettre a jour xz-utils vers >= 5.6.2 et auditer le build."
            scoreBrut = 9.8
            gravite = "Critique"
        },
        @{
            cveId = "CVE-2023-44487"
            titre = "HTTP/2 Rapid Reset Attack"
            description = "Vulnerabilite HTTP/2 permettant un deni de service par reinitialisation rapide de flux."
            fichier = "appsettings.json"
            ligne = 1
            package = "Microsoft.AspNetCore.Server.Kestrel@8.0.0"
            recommandation = "Mettre a jour vers .NET 10 / Kestrel corrige."
            scoreBrut = 7.5
            gravite = "Haute"
        }
    )
} | ConvertTo-Json -Depth 5

$resultat = Invoke-RestMethod -Uri $endpoint -Method Post -Headers $headers -Body $rapportTrivy @skipCertArg
Write-Host "  -> Rapport ingere avec succes (201 Created) :" -ForegroundColor Green
$resultat | Format-List