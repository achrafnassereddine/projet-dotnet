# DevSecOpsSaaS — Full Project Context


---
## File: `.github\workflows\devsecops-scan.yml`
```
name: DevSecOps Security Scan

on:
  push:
    branches: [ main, master, develop ]
  pull_request:
    branches: [ main, master ]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  multi-scanner-pipeline:
    name: Trivy + Gitleaks + CodeQL Scan & Ingestion
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository (full history for Gitleaks)
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Setup .NET SDK
        uses: actions/setup-dotnet@v4
        with:
          dotnet-version: '10.0.x'

      # ---------------------------------------------------------
      # 1. TRIVY (SCA - NuGet Dependencies)
      # ---------------------------------------------------------
      - name: Restore NuGet dependencies (generates packages.lock.json)
        run: dotnet restore DevSecOpsSaaS/DevSecOpsSaaS.csproj --use-lock-file

      - name: Install Trivy CLI
        run: |
          curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin

      - name: Run Trivy filesystem vulnerability scan
        run: |
          trivy fs --scanners vuln --format json --output trivy-report.json --exit-code 0 .

      # ---------------------------------------------------------
      # 2. GITLEAKS (Secrets Detection)
      # ---------------------------------------------------------
      - name: Install & Run Gitleaks
        run: |
          GITLEAKS_VER="8.21.2"
          curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/gitleaks_${GITLEAKS_VER}_linux_x64.tar.gz" -o gitleaks.tar.gz
          tar -xzf gitleaks.tar.gz gitleaks
          sudo mv gitleaks /usr/local/bin/
          rm -f gitleaks.tar.gz
          gitleaks detect --source . --report-format json --report-path gitleaks-report.json --exit-code 0

      # ---------------------------------------------------------
      # 3. CODEQL (SAST - C# Static Analysis)
      # ---------------------------------------------------------
      - name: Initialize CodeQL (C#)
        uses: github/codeql-action/init@v3
        with:
          languages: csharp
          queries: security-extended

      - name: Build .NET project for CodeQL
        run: dotnet build DevSecOpsSaaS/DevSecOpsSaaS.csproj --no-restore

      - name: Perform CodeQL Analysis (SARIF export)
        uses: github/codeql-action/analyze@v3
        with:
          output: codeql-results
          upload: false

      # ---------------------------------------------------------
      # 4. NORMALIZE ALL 3 REPORTS & INGEST INTO DEVSECOPSSAAS
      # ---------------------------------------------------------
      - name: Normalize Trivy, Gitleaks & CodeQL & Push to DevSecOpsSaaS API
        env:
          DEVSECOPS_API_URL: ${{ secrets.DEVSECOPS_API_URL }}
          DEVSECOPS_API_KEY: ${{ secrets.DEVSECOPS_API_KEY }}
          COMMIT_SHA: ${{ github.sha }}
          BRANCH_NAME: ${{ github.ref_name }}
          BUILD_NUMBER: ${{ github.run_number }}
        run: |
          python3 - << 'EOF'
          import glob
          import json
          import os
          import urllib.request
          import urllib.error

          api_url = os.environ["DEVSECOPS_API_URL"].rstrip("/") + "/api/rapports"
          api_key = os.environ["DEVSECOPS_API_KEY"]
          commit_sha = os.environ["COMMIT_SHA"][:8]
          branch_name = os.environ["BRANCH_NAME"][:150]
          build_num = f"gh-{os.environ['BUILD_NUMBER']}"[:100]

          def post_rapport(outil_name, vulns):
              payload = {
                  "outil": outil_name[:100],
                  "commitSha": commit_sha,
                  "branche": branch_name,
                  "numeroBuild": build_num,
                  "vulnerabilites": vulns
              }
              req = urllib.request.Request(
                  api_url,
                  data=json.dumps(payload).encode("utf-8"),
                  headers={
                      "Authorization": f"Bearer {api_key}",
                      "Content-Type": "application/json",
                      "User-Agent": "DevSecOpsSaaS-GitHubActions/1.0"
                  },
                  method="POST"
              )
              try:
                  with urllib.request.urlopen(req, timeout=30) as resp:
                      print(f"[{outil_name}] Ingestion succeeded ({resp.status}): {len(vulns)} findings sent.")
                      print(resp.read().decode("utf-8"))
              except urllib.error.HTTPError as e:
                  print(f"[{outil_name}] Ingestion failed ({e.code}): {e.read().decode('utf-8')}")
                  raise

          # --- 1. Parse Trivy JSON ---
          severity_map = {
              "CRITICAL": "Critique",
              "HIGH": "Haute",
              "MEDIUM": "Moyenne",
              "LOW": "Faible",
              "UNKNOWN": "Faible"
          }
          trivy_vulns = []
          if os.path.exists("trivy-report.json"):
              with open("trivy-report.json", "r", encoding="utf-8") as f:
                  trivy_data = json.load(f)
              for result in trivy_data.get("Results", []):
                  target = (result.get("Target") or "")[:500]
                  for v in result.get("Vulnerabilities") or []:
                      cvss_score = 5.0
                      for source_data in (v.get("CVSS") or {}).values():
                          if isinstance(source_data, dict) and source_data.get("V3Score") is not None:
                              cvss_score = max(0.0, min(10.0, float(source_data["V3Score"])))
                              break
                      cve_id = (v.get("VulnerabilityID") or "UNKNOWN")[:100]
                      pkg_name = v.get("PkgName") or "unknown"
                      installed_ver = v.get("InstalledVersion") or "unknown"
                      fixed_ver = v.get("FixedVersion")
                      sev = (v.get("Severity") or "MEDIUM").upper()
                      trivy_vulns.append({
                          "cveId": cve_id,
                          "titre": (v.get("Title") or f"{cve_id} in {pkg_name}")[:250],
                          "description": v.get("Description") or f"Detected by Trivy in {target}",
                          "fichier": target if target else None,
                          "package": f"{pkg_name}@{installed_ver}"[:250],
                          "recommandation": f"Mettre a jour {pkg_name} vers {fixed_ver}" if fixed_ver else None,
                          "scoreBrut": cvss_score,
                          "gravite": severity_map.get(sev, "Moyenne")
                      })
          post_rapport("Trivy", trivy_vulns)

          # --- 2. Parse Gitleaks JSON ---
          gitleaks_vulns = []
          if os.path.exists("gitleaks-report.json"):
              with open("gitleaks-report.json", "r", encoding="utf-8") as f:
                  leaks = json.load(f) or []
              for leak in leaks:
                  rule_id = leak.get("RuleID") or "generic-secret"
                  file_path = (leak.get("File") or "unknown")[:500]
                  start_line = leak.get("StartLine")
                  line_val = int(start_line) if isinstance(start_line, int) and start_line >= 1 else None
                  commit_leak = leak.get("Commit") or "working-tree"
                  gitleaks_vulns.append({
                      "cveId": f"SECRET-{rule_id}"[:100],
                      "titre": f"Secret expose ({leak.get('Description') or rule_id}) dans {file_path}"[:250],
                      "description": f"Secret detecte par Gitleaks (regle: {rule_id}, commit: {commit_leak[:12]}). Valeur masquee par securite.",
                      "fichier": file_path,
                      "ligne": line_val,
                      "package": "Git-Secrets"[:250],
                      "recommandation": "Revoquer immediatement le secret expose, purger l'historique Git et utiliser un gestionnaire de secrets.",
                      "scoreBrut": 9.1,
                      "gravite": "Critique"
                  })
          post_rapport("Gitleaks", gitleaks_vulns)

          # --- 3. Parse CodeQL SARIF ---
          codeql_vulns = []
          for sarif_path in glob.glob("codeql-results/*.sarif"):
              with open(sarif_path, "r", encoding="utf-8") as f:
                  sarif = json.load(f)
              for run in sarif.get("runs", []):
                  rules_by_id = {}
                  driver = run.get("tool", {}).get("driver", {})
                  for rule in driver.get("rules", []):
                      rules_by_id[rule.get("id")] = rule
                  for ext in run.get("tool", {}).get("extensions", []):
                      for rule in ext.get("rules", []):
                          rules_by_id[rule.get("id")] = rule

                  for res in run.get("results", []):
                      rule_id = res.get("ruleId") or "codeql-finding"
                      rule_meta = rules_by_id.get(rule_id, {})
                      props = rule_meta.get("properties", {})

                      # Extract CVSS / security-severity score (0.0 - 10.0) from SARIF metadata
                      raw_sev_score = props.get("security-severity")
                      try:
                          score = max(0.0, min(10.0, float(raw_sev_score))) if raw_sev_score is not None else 6.5
                      except ValueError:
                          score = 6.5

                      if score >= 9.0:
                          gravite = "Critique"
                      elif score >= 7.0:
                          gravite = "Haute"
                      elif score >= 4.0:
                          gravite = "Moyenne"
                      else:
                          gravite = "Faible"

                      # Extract CWE tag if present
                      cwe_tags = [t.split("/")[-1].upper() for t in props.get("tags", []) if "cwe-" in t.lower()]
                      identifier = f"{cwe_tags[0]} ({rule_id})" if cwe_tags else rule_id

                      # Extract file path and line number
                      file_path = None
                      line_num = None
                      locations = res.get("locations") or []
                      if locations:
                          phys = locations[0].get("physicalLocation", {})
                          uri = phys.get("artifactLocation", {}).get("uri")
                          if uri:
                              file_path = uri[:500]
                          start_line = phys.get("region", {}).get("startLine")
                          if isinstance(start_line, int) and start_line >= 1:
                              line_num = start_line

                      short_desc = (rule_meta.get("shortDescription", {}).get("text") or rule_id)
                      msg_text = res.get("message", {}).get("text") or short_desc
                      help_text = rule_meta.get("help", {}).get("text")

                      codeql_vulns.append({
                          "cveId": identifier[:100],
                          "titre": f"{short_desc}"[:250],
                          "description": msg_text,
                          "fichier": file_path,
                          "ligne": line_num,
                          "package": "CodeQL-CSharp"[:250],
                          "recommandation": help_text[:1000] if help_text else "Corriger le flux de donnees non valide selon les recommandations CodeQL.",
                          "scoreBrut": score,
                          "gravite": gravite
                      })
          post_rapport("CodeQL", codeql_vulns)
          EOF

```

---
## File: `DevSecOpsSaaS.sln`
```

Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
VisualStudioVersion = 17.0.31903.59
MinimumVisualStudioVersion = 10.0.40219.1
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "DevSecOpsSaaS", "DevSecOpsSaaS\DevSecOpsSaaS.csproj", "{BF084797-3424-4322-B5D5-3C96552B2AA4}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
		Debug|x64 = Debug|x64
		Debug|x86 = Debug|x86
		Release|Any CPU = Release|Any CPU
		Release|x64 = Release|x64
		Release|x86 = Release|x86
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|x64.ActiveCfg = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|x64.Build.0 = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|x86.ActiveCfg = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Debug|x86.Build.0 = Debug|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|Any CPU.Build.0 = Release|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|x64.ActiveCfg = Release|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|x64.Build.0 = Release|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|x86.ActiveCfg = Release|Any CPU
		{BF084797-3424-4322-B5D5-3C96552B2AA4}.Release|x86.Build.0 = Release|Any CPU
	EndGlobalSection
	GlobalSection(SolutionProperties) = preSolution
		HideSolutionNode = FALSE
	EndGlobalSection
EndGlobal


```

---
## File: `DevSecOpsSaaS\appsettings.Development.json`
```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  }
}


```

---
## File: `DevSecOpsSaaS\appsettings.json`
```json
{
    "ConnectionStrings":  {
                              "DefaultConnection":  "Server=localhost;Database=DevSecOpsDB;Trusted_Connection=True;TrustServerCertificate=True;"
                          },
    "Jwt":  {
                "Issuer":  "DevSecOpsSaaS",
                "Audience":  "DevSecOpsSaaS.Users",
                "ExpirationMinutes":  480,
                "CookieName":  "access_token"
            },
    "Telegram":  {
                     "BaseUrl":  "https://api.telegram.org"
                 },
    "Logging":  {
                    "LogLevel":  {
                                     "Default":  "Information",
                                     "Microsoft.AspNetCore":  "Warning",
                                     "Microsoft.EntityFrameworkCore.Database.Command":  "Warning"
                                 }
                },
    "AllowedHosts":  "*"
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\ClesApiController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class ClesApiController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly CleApiService _cleApiService;
    private readonly AuditService _auditService;

    public ClesApiController(
        DevSecOpsContext dbContext,
        CleApiService cleApiService,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _cleApiService = cleApiService;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var cles = await _dbContext.ClePipelines
            .Include(c => c.Projet)
            .OrderByDescending(c => c.DateCreation)
            .Select(c => new CleApiItemViewModel
            {
                ClePipelineId = c.ClePipelineId,
                Nom = c.Nom,
                Prefixe = c.Prefixe,
                ProjetNom = c.Projet.Nom,
                EstRevoquee = c.EstRevoquee,
                DateCreation = c.DateCreation,
                DerniereUtilisation = c.DerniereUtilisation
            })
            .ToListAsync(cancellationToken);

        var projets = await _dbContext.Projets
            .OrderBy(p => p.Nom)
            .Select(p => new SelectListItem
            {
                Value = p.ProjetId.ToString(),
                Text = p.Nom
            })
            .ToListAsync(cancellationToken);

        ViewBag.NouvelleCleForm = new CreerCleApiViewModel { ProjetsDisponibles = projets };
        ViewBag.ProjetsDisponibles = projets;
        return View(cles);
    }

    [HttpPost]
    public async Task<IActionResult> Creer(CreerCleApiViewModel model, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
        {
            TempData["Erreur"] = "Veuillez renseigner un nom de cle et selectionner un projet valide.";
            return RedirectToAction(nameof(Index));
        }

        try
        {
            var resultat = await _cleApiService.GenererCleAsync(model.ProjetId, model.Nom, cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "CLE_API_CREEE",
                $"{resultat.CleEntite.Nom} ({resultat.CleEntite.Prefixe}...)",
                $"Projet ID #{model.ProjetId}",
                projetId: model.ProjetId,
                cancellationToken: cancellationToken);

            TempData["CleGenereeUneFois"] = resultat.CleEnClair;
            TempData["Succes"] = $"Cle '{resultat.CleEntite.Nom}' generee. Copiez-la maintenant : elle ne sera plus affichee en clair.";
            return RedirectToAction(nameof(Index));
        }
        catch (KeyNotFoundException ex)
        {
            TempData["Erreur"] = ex.Message;
            return RedirectToAction(nameof(Index));
        }
    }

    [HttpPost]
    public async Task<IActionResult> Revoquer(int id, CancellationToken cancellationToken)
    {
        var cleInfo = await _dbContext.ClePipelines
            .Include(c => c.Projet)
            .FirstOrDefaultAsync(c => c.ClePipelineId == id, cancellationToken);

        bool revoquee = await _cleApiService.RevoquerCleAsync(id, cancellationToken);
        if (!revoquee || cleInfo is null)
        {
            return NotFound();
        }

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "CLE_API_REVOQUEE",
            $"{cleInfo.Nom} ({cleInfo.Prefixe}...)",
            $"Projet : {cleInfo.Projet.Nom}",
            projetId: cleInfo.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = "Cle de pipeline revoquee. Tout appel CI/CD utilisant cette cle sera rejete (401).";
        return RedirectToAction(nameof(Index));
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\DashboardController.cs`
```csharp
using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class DashboardController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public DashboardController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        DateTime maintenant = DateTime.UtcNow;
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();
        string codeNouvelle = StatutAlerteCode.Nouvelle.ToString();
        string codeCritique = GraviteCode.Critique.ToString();

        var vulns = await _dbContext.Vulnerabilites
            .Include(v => v.StatutVulnerabilite)
            .Include(v => v.Gravite)
            .Include(v => v.Projet)
            .Include(v => v.AnalyseDetectee)
            .ToListAsync(cancellationToken);

        var projets = await _dbContext.Projets
            .Include(p => p.Analyses)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .ToListAsync(cancellationToken);

        var ouvertes = vulns.Where(v => v.StatutVulnerabilite.Code == codeOuverte).ToList();
        var enCours = vulns.Where(v => v.StatutVulnerabilite.Code == codeEnCours).ToList();
        var corrigees = vulns.Where(v => v.StatutVulnerabilite.Code == codeCorrigee).ToList();

        // Calcul MTTR (Mean Time To Remediate) en heures
        var corrigeesAvecDates = corrigees
            .Where(v => v.DateCorrection.HasValue && v.DateCorrection.Value >= v.DatePremiereDetection)
            .ToList();

        double? mttrHeures = corrigeesAvecDates.Count > 0
            ? Math.Round(corrigeesAvecDates.Average(v => (v.DateCorrection!.Value - v.DatePremiereDetection).TotalHours), 1)
            : null;

        // Score de posture de securite (0 a 100)
        int nbCritiquesInternet = ouvertes.Count(v => v.Gravite.Code == codeCritique && v.Projet.ExposeInternet);
        decimal penalite = ouvertes.Sum(v => v.ScoreReel * (v.Projet.ExposeInternet ? 1.5m : 1.0m))
                         + enCours.Sum(v => v.ScoreReel * 0.5m);
        int postureScore = Math.Max(0, Math.Min(100, (int)Math.Round(100m - (penalite / 3m))));

        // Moyennes comparatives ScoreBrut vs ScoreReel
        var actives = ouvertes.Concat(enCours).ToList();
        decimal moyBrut = actives.Count > 0 ? Math.Round(actives.Average(v => v.ScoreBrut), 2) : 0m;
        decimal moyReel = actives.Count > 0 ? Math.Round(actives.Average(v => v.ScoreReel), 2) : 0m;

        var activesInternet = actives.Where(v => v.Projet.ExposeInternet).ToList();
        var activesInterne = actives.Where(v => !v.Projet.ExposeInternet).ToList();
        decimal moyReelInternet = activesInternet.Count > 0 ? Math.Round(activesInternet.Average(v => v.ScoreReel), 2) : 0m;
        decimal moyReelInterne = activesInterne.Count > 0 ? Math.Round(activesInterne.Average(v => v.ScoreReel), 2) : 0m;

        // Repartition par scanner (Trivy, Gitleaks, CodeQL)
        var parOutil = vulns
            .GroupBy(v => string.IsNullOrWhiteSpace(v.AnalyseDetectee?.Outil) ? "Autre" : v.AnalyseDetectee.Outil)
            .OrderByDescending(g => g.Count())
            .ToDictionary(g => g.Key, g => g.Count());

        // Top 5 projets les plus risques
        var topProjets = projets
            .Select(p =>
            {
                var pOuvertes = p.Vulnerabilites
                    .Where(v => v.StatutVulnerabilite.Code == codeOuverte || v.StatutVulnerabilite.Code == codeEnCours)
                    .ToList();

                return new TopProjetRisqueItem
                {
                    ProjetId = p.ProjetId,
                    Nom = p.Nom,
                    ExposeInternet = p.ExposeInternet,
                    NbOuvertes = pOuvertes.Count,
                    ScoreReelMax = pOuvertes.Count > 0 ? pOuvertes.Max(v => v.ScoreReel) : 0m,
                    DernierScan = p.Analyses.OrderByDescending(a => a.DateAnalyse).Select(a => (DateTime?)a.DateAnalyse).FirstOrDefault()
                };
            })
            .OrderByDescending(x => x.ScoreReelMax)
            .ThenByDescending(x => x.NbOuvertes)
            .Take(5)
            .ToList();

        // 8 derniers evenements du journal d'audit
        var derniersEvenements = await _dbContext.JournalAudits
            .OrderByDescending(j => j.DateAction)
            .Take(8)
            .Select(j => new AuditLogItemViewModel
            {
                JournalAuditId = j.JournalAuditId,
                ActeurNom = j.ActeurNom,
                Categorie = j.Categorie,
                Action = j.Action,
                Cible = j.Cible,
                Details = j.Details,
                DateAction = j.DateAction
            })
            .ToListAsync(cancellationToken);

        var vm = new AdminDashboardViewModel
        {
            NbUtilisateursActifs = await _dbContext.Utilisateurs.CountAsync(u => u.EstActif, cancellationToken),
            NbInvitationsEnAttente = await _dbContext.Invitations.CountAsync(i => !i.EstUtilisee && i.DateExpiration > maintenant, cancellationToken),
            NbProjets = projets.Count,
            NbClesActives = await _dbContext.ClePipelines.CountAsync(c => !c.EstRevoquee, cancellationToken),
            NbVulnerabilitesOuvertes = ouvertes.Count,
            NbVulnerabilitesEnCours = enCours.Count,
            NbVulnerabilitesCorrigees = corrigees.Count,
            NbAlertesNouvelles = await _dbContext.Alertes.CountAsync(a => a.StatutAlerte.Code == codeNouvelle, cancellationToken),
            NbAnalysesTotal = await _dbContext.Analyses.CountAsync(cancellationToken),
            ScorePostureSecurite = postureScore,
            MttrHeures = mttrHeures,
            NbCritiquesExposeesInternet = nbCritiquesInternet,
            MoyenneScoreBrut = moyBrut,
            MoyenneScoreReel = moyReel,
            MoyenneScoreReelInternet = moyReelInternet,
            MoyenneScoreReelInterne = moyReelInterne,
            RepartitionParOutil = parOutil,
            TopProjetsRisques = topProjets,
            DerniersEvenements = derniersEvenements
        };

        return View(vm);
    }

    [HttpGet]
    public async Task<IActionResult> ExporterVulnerabilitesCsv(CancellationToken cancellationToken)
    {
        var vulns = await _dbContext.Vulnerabilites
            .Include(v => v.Projet)
            .Include(v => v.Gravite)
            .Include(v => v.StatutVulnerabilite)
            .Include(v => v.AnalyseDetectee)
            .OrderByDescending(v => v.ScoreReel)
            .ToListAsync(cancellationToken);

        var sb = new StringBuilder();
        sb.AppendLine("Projet;ExposeInternet;Outil;CVE;Titre;Package;Gravite;ScoreBrut;ScoreReel;Statut;DateDetection;DateCorrection");

        foreach (var v in vulns)
        {
            string titreClean = v.Titre.Replace(";", ",").Replace("\r", " ").Replace("\n", " ");
            sb.AppendLine($"{v.Projet.Nom};{(v.Projet.ExposeInternet ? "Oui" : "Non")};{v.AnalyseDetectee?.Outil};{v.CveId};{titreClean};{v.Package};{v.Gravite.Libelle};{v.ScoreBrut:0.00};{v.ScoreReel:0.00};{v.StatutVulnerabilite.Libelle};{v.DatePremiereDetection:yyyy-MM-dd HH:mm};{v.DateCorrection?.ToString("yyyy-MM-dd HH:mm") ?? ""}");
        }

        byte[] bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        return File(bytes, "text/csv; charset=utf-8", $"DevSecOps_Vulnerabilites_{DateTime.UtcNow:yyyyMMdd_HHmm}.csv");
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\HistoriqueController.cs`
```csharp
using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class HistoriqueController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public HistoriqueController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(
        string? categorie = null,
        string? recherche = null,
        CancellationToken cancellationToken = default)
    {
        var query = _dbContext.JournalAudits.AsQueryable();

        if (!string.IsNullOrWhiteSpace(categorie))
        {
            query = query.Where(j => j.Categorie == categorie);
        }

        if (!string.IsNullOrWhiteSpace(recherche))
        {
            string terme = recherche.Trim().ToLower();
            query = query.Where(j =>
                j.ActeurNom.ToLower().Contains(terme) ||
                j.Cible.ToLower().Contains(terme) ||
                j.Action.ToLower().Contains(terme) ||
                (j.Details != null && j.Details.ToLower().Contains(terme)));
        }

        var evenements = await query
            .OrderByDescending(j => j.DateAction)
            .Take(250)
            .Select(j => new AuditLogItemViewModel
            {
                JournalAuditId = j.JournalAuditId,
                ActeurNom = j.ActeurNom,
                Categorie = j.Categorie,
                Action = j.Action,
                Cible = j.Cible,
                Details = j.Details,
                DateAction = j.DateAction
            })
            .ToListAsync(cancellationToken);

        var vm = new HistoriqueAuditViewModel
        {
            CategorieFiltre = categorie,
            RechercheFiltre = recherche,
            Evenements = evenements
        };

        return View(vm);
    }

    [HttpGet]
    public async Task<IActionResult> ExporterCsv(CancellationToken cancellationToken)
    {
        var logs = await _dbContext.JournalAudits
            .OrderByDescending(j => j.DateAction)
            .ToListAsync(cancellationToken);

        var sb = new StringBuilder();
        sb.AppendLine("DateUTC;Categorie;Action;Acteur;Cible;Details");

        foreach (var l in logs)
        {
            string cibleClean = l.Cible.Replace(";", ",");
            string detailsClean = (l.Details ?? "").Replace(";", ",").Replace("\r", " ").Replace("\n", " ");
            sb.AppendLine($"{l.DateAction:yyyy-MM-dd HH:mm:ss};{l.Categorie};{l.Action};{l.ActeurNom};{cibleClean};{detailsClean}");
        }

        byte[] bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        return File(bytes, "text/csv; charset=utf-8", $"DevSecOps_JournalAudit_{DateTime.UtcNow:yyyyMMdd_HHmm}.csv");
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\ParametresController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class ParametresController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ScoringService _scoringService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public ParametresController(
        DevSecOpsContext dbContext,
        ScoringService scoringService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _scoringService = scoringService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        ParametreScoring paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        ParametreScoringViewModel vm = MapperVersViewModel(paramsEntite);
        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> Enregistrer(
        ParametreScoringViewModel model,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            return View("Index", model);
        }

        ParametreScoring paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        paramsEntite.FacteurFaible = model.FacteurFaible;
        paramsEntite.FacteurMoyenne = model.FacteurMoyenne;
        paramsEntite.FacteurHaute = model.FacteurHaute;
        paramsEntite.FacteurCritique = model.FacteurCritique;
        paramsEntite.FacteurInternet = model.FacteurInternet;
        paramsEntite.FacteurInterne = model.FacteurInterne;
        paramsEntite.SeuilAlerte = model.SeuilAlerte;
        paramsEntite.TelegramChatId = string.IsNullOrWhiteSpace(model.TelegramChatId)
            ? null
            : model.TelegramChatId.Trim();

        _dbContext.Attach(paramsEntite);
        _dbContext.Entry(paramsEntite).State = EntityState.Modified;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORING_MODIFIE",
            "Parametres de scoring & alertes",
            $"SeuilAlerte={model.SeuilAlerte:0.00} | FacteurCritique={model.FacteurCritique:0.00} | FacteurInternet={model.FacteurInternet:0.00}",
            cancellationToken: cancellationToken);

        TempData["Succes"] = "Parametres de scoring et d'alerte enregistres.";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> Recalculer(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        int nbMisesAJour = await _scoringService.RecalculerScoresOrganisationAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORES_RECALCULES",
            "Toutes les vulnerabilites",
            $"{nbMisesAJour} vulnerabilite(s) recalculee(s)",
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Recalcul termine : {nbMisesAJour} vulnerabilite(s) mise(s) a jour.";
        return RedirectToAction(nameof(Index));
    }

    private static ParametreScoringViewModel MapperVersViewModel(ParametreScoring p) => new()
    {
        FacteurFaible = p.FacteurFaible,
        FacteurMoyenne = p.FacteurMoyenne,
        FacteurHaute = p.FacteurHaute,
        FacteurCritique = p.FacteurCritique,
        FacteurInternet = p.FacteurInternet,
        FacteurInterne = p.FacteurInterne,
        SeuilAlerte = p.SeuilAlerte,
        TelegramChatId = p.TelegramChatId
    };
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\ProjetsController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class ProjetsController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public ProjetsController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Utilisateurs)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new ProjetListeItemViewModel
            {
                ProjetId = p.ProjetId,
                Nom = p.Nom,
                DepotUrl = p.DepotUrl,
                CriticiteCode = p.Criticite.Code,
                CriticiteLibelle = p.Criticite.Libelle,
                ExposeInternet = p.ExposeInternet,
                NbDeveloppeurs = p.Utilisateurs.Count,
                NbVulnerabilitesOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte)
            })
            .ToListAsync(cancellationToken);

        return View(projets);
    }

    [HttpGet]
    public async Task<IActionResult> Creer(CancellationToken cancellationToken)
    {
        var vm = await HydraterFormulaireAsync(new ProjetFormViewModel(), cancellationToken);
        return View("Formulaire", vm);
    }

    [HttpPost]
    public async Task<IActionResult> Creer(ProjetFormViewModel model, CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            var vmInvalide = await HydraterFormulaireAsync(model, cancellationToken);
            return View("Formulaire", vmInvalide);
        }

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(
            model.DeveloppeursSelectionnesIds,
            cancellationToken);

        var projet = new Projet
        {
            Nom = model.Nom.Trim(),
            DepotUrl = model.DepotUrl.Trim(),
            CriticiteId = model.CriticiteId,
            ExposeInternet = model.ExposeInternet,
            DateCreation = DateTime.UtcNow,
            OrganisationId = _contexteOrganisation.OrganisationId.Value
        };

        foreach (var dev in developpeursValides)
        {
            projet.Utilisateurs.Add(dev);
        }

        _dbContext.Projets.Add(projet);
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_CREE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Projet '{projet.Nom}' cree avec succes.";
        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public async Task<IActionResult> Modifier(int id, CancellationToken cancellationToken)
    {
        var projet = await _dbContext.Projets
            .Include(p => p.Utilisateurs)
            .FirstOrDefaultAsync(p => p.ProjetId == id, cancellationToken);

        if (projet is null)
        {
            return NotFound();
        }

        var vm = new ProjetFormViewModel
        {
            ProjetId = projet.ProjetId,
            Nom = projet.Nom,
            DepotUrl = projet.DepotUrl,
            CriticiteId = projet.CriticiteId,
            ExposeInternet = projet.ExposeInternet,
            DeveloppeursSelectionnesIds = projet.Utilisateurs.Select(u => u.UtilisateurId).ToList()
        };

        vm = await HydraterFormulaireAsync(vm, cancellationToken);
        return View("Formulaire", vm);
    }

    [HttpPost]
    public async Task<IActionResult> Modifier(int id, ProjetFormViewModel model, CancellationToken cancellationToken)
    {
        if (id != model.ProjetId && model.ProjetId.HasValue)
        {
            return BadRequest();
        }

        var projet = await _dbContext.Projets
            .Include(p => p.Utilisateurs)
            .FirstOrDefaultAsync(p => p.ProjetId == id, cancellationToken);

        if (projet is null)
        {
            return NotFound();
        }

        model.ProjetId = projet.ProjetId;

        if (!ModelState.IsValid)
        {
            var vmInvalide = await HydraterFormulaireAsync(model, cancellationToken);
            return View("Formulaire", vmInvalide);
        }

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(
            model.DeveloppeursSelectionnesIds,
            cancellationToken);

        projet.Nom = model.Nom.Trim();
        projet.DepotUrl = model.DepotUrl.Trim();
        projet.CriticiteId = model.CriticiteId;
        projet.ExposeInternet = model.ExposeInternet;

        projet.Utilisateurs.Clear();
        foreach (var dev in developpeursValides)
        {
            projet.Utilisateurs.Add(dev);
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_MODIFIE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Projet '{projet.Nom}' mis a jour.";
        return RedirectToAction(nameof(Index));
    }

    private async Task<List<Utilisateur>> ObtenirDeveloppeursOrganisationAsync(
        IEnumerable<int> idsSelectionnes,
        CancellationToken cancellationToken)
    {
        var idsSet = idsSelectionnes?.Distinct().ToHashSet() ?? new HashSet<int>();
        if (idsSet.Count == 0)
        {
            return new List<Utilisateur>();
        }

        string codeDeveloppeur = RoleCode.Developpeur.ToString();

        return await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => idsSet.Contains(u.UtilisateurId)
                        && u.EstActif
                        && u.Role.Code == codeDeveloppeur)
            .ToListAsync(cancellationToken);
    }

    private async Task<ProjetFormViewModel> HydraterFormulaireAsync(
        ProjetFormViewModel vm,
        CancellationToken cancellationToken)
    {
        vm.CriticitesDisponibles = await _dbContext.NiveauCriticites
            .IgnoreQueryFilters()
            .OrderBy(c => c.CriticiteId)
            .Select(c => new SelectListItem
            {
                Value = c.CriticiteId.ToString(),
                Text = c.Libelle
            })
            .ToListAsync(cancellationToken);

        string codeDeveloppeur = RoleCode.Developpeur.ToString();

        vm.DeveloppeursDisponibles = await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => u.EstActif && u.Role.Code == codeDeveloppeur)
            .OrderBy(u => u.Nom)
            .ThenBy(u => u.Prenom)
            .Select(u => new SelectListItem
            {
                Value = u.UtilisateurId.ToString(),
                Text = $"{u.Prenom} {u.Nom} ({u.Email})"
            })
            .ToListAsync(cancellationToken);

        return vm;
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Controllers\UtilisateursController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class UtilisateursController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly InvitationService _invitationService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public UtilisateursController(
        DevSecOpsContext dbContext,
        InvitationService invitationService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _invitationService = invitationService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var vm = await ConstruireViewModelAsync(new CreerInvitationViewModel(), cancellationToken);
        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> Inviter(
        [Bind(Prefix = "NouvelleInvitation")] CreerInvitationViewModel nouvelleInvitation,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue || !_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            var vmInvalide = await ConstruireViewModelAsync(nouvelleInvitation, cancellationToken);
            return View("Index", vmInvalide);
        }

        try
        {
            var invitation = await _invitationService.CreerInvitationAsync(
                _contexteOrganisation.OrganisationId.Value,
                _contexteOrganisation.UtilisateurId.Value,
                nouvelleInvitation.Email,
                nouvelleInvitation.RoleId,
                cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "INVITATION_EMISE",
                invitation.Email,
                $"Role ID #{invitation.RoleId} | Expiration {invitation.DateExpiration:dd/MM/yyyy}",
                cancellationToken: cancellationToken);

            string lienInvitation = Url.Action(
                "AccepterInvitation",
                "Compte",
                new { area = "", jeton = invitation.Jeton },
                Request.Scheme) ?? $"/Compte/AccepterInvitation?jeton={invitation.Jeton}";

            TempData["Succes"] = $"Invitation creee pour {invitation.Email}. Lien d'activation : {lienInvitation}";
            return RedirectToAction(nameof(Index));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            ModelState.AddModelError(string.Empty, ex.Message);
            var vmErreur = await ConstruireViewModelAsync(nouvelleInvitation, cancellationToken);
            return View("Index", vmErreur);
        }
    }

    [HttpPost]
    public async Task<IActionResult> BasculerActif(int utilisateurId, CancellationToken cancellationToken)
    {
        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == utilisateurId, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        if (_contexteOrganisation.UtilisateurId == utilisateur.UtilisateurId && utilisateur.EstActif)
        {
            TempData["Erreur"] = "Vous ne pouvez pas desactiver votre propre compte administrateur.";
            return RedirectToAction(nameof(Index));
        }

        utilisateur.EstActif = !utilisateur.EstActif;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            utilisateur.EstActif ? "COMPTE_ACTIVE" : "COMPTE_DESACTIVE",
            $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
            $"Nouveau statut : {(utilisateur.EstActif ? "Actif" : "Inactif")}",
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Statut de {utilisateur.Email} mis a jour ({(utilisateur.EstActif ? "Actif" : "Inactif")}).";
        return RedirectToAction(nameof(Index));
    }

    private async Task<GestionUtilisateursViewModel> ConstruireViewModelAsync(
        CreerInvitationViewModel formulaireInvitation,
        CancellationToken cancellationToken)
    {
        var roles = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .OrderBy(r => r.RoleId)
            .Select(r => new SelectListItem
            {
                Value = r.RoleId.ToString(),
                Text = r.Libelle
            })
            .ToListAsync(cancellationToken);

        var utilisateurs = await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .OrderBy(u => u.Nom)
            .ThenBy(u => u.Prenom)
            .Select(u => new UtilisateurItemViewModel
            {
                UtilisateurId = u.UtilisateurId,
                NomComplet = $"{u.Prenom} {u.Nom}",
                Email = u.Email,
                Telephone = u.Telephone,
                RoleId = u.RoleId,
                RoleLibelle = u.Role.Libelle,
                EstActif = u.EstActif,
                DateCreation = u.DateCreation
            })
            .ToListAsync(cancellationToken);

        var invitations = await _dbContext.Invitations
            .Include(i => i.Role)
            .OrderByDescending(i => i.InvitationId)
            .Select(i => new InvitationItemViewModel
            {
                InvitationId = i.InvitationId,
                Email = i.Email,
                RoleLibelle = i.Role.Libelle,
                Jeton = i.Jeton,
                DateExpiration = i.DateExpiration,
                EstUtilisee = i.EstUtilisee
            })
            .ToListAsync(cancellationToken);

        return new GestionUtilisateursViewModel
        {
            Utilisateurs = utilisateurs,
            Invitations = invitations,
            NouvelleInvitation = formulaireInvitation,
            RolesDisponibles = roles
        };
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\_ViewImports.cshtml`
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\_ViewStart.cshtml`
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}


```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\ClesApi\Index.cshtml`
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Admin.CleApiItemViewModel>
@{
    ViewData["Title"] = "Cles Pipeline CI/CD";
    var projets = ViewBag.ProjetsDisponibles as List<Microsoft.AspNetCore.Mvc.Rendering.SelectListItem> ?? new();
}

<div class="page-heading">
    <h1>Cles Pipeline CI/CD</h1>
    <p>Generez ou revoquez les jetons d'authentification utilises par vos pipelines sur POST /api/rapports.</p>
</div>

@if (TempData["CleGenereeUneFois"] is string cleClair)
{
    <div class="alert-enterprise-success">
        <div class="fw-semibold mb-1">Cle generee (affichage unique) :</div>
        <code class="text-white user-select-all">@cleClair</code>
    </div>
}
@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="row g-4">
    <div class="col-lg-4">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Nouvelle cle</h2>
            </div>
            <div class="surface-card-body">
                <form asp-action="Creer" method="post">
                    <div class="mb-3">
                        <label class="form-label" for="cleNom">Nom de la cle</label>
                        <input id="cleNom" name="Nom" class="form-control" required placeholder="Ex. GitHub Actions Main" />
                    </div>
                    <div class="mb-4">
                        <label class="form-label" for="cleProjetId">Projet</label>
                        <select id="cleProjetId" name="ProjetId" class="form-select" required>
                            <option value="">-- Selectionner un projet --</option>
                            @foreach (var p in projets)
                            {
                                <option value="@p.Value">@p.Text</option>
                            }
                        </select>
                    </div>
                    <button type="submit" class="btn-primary-enterprise w-100">Generer la cle</button>
                </form>
            </div>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Cles enregistrees</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Nom</th>
                                <th>Projet</th>
                                <th>Prefixe</th>
                                <th>Etat</th>
                                <th>Dernier usage</th>
                                <th class="text-end">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var c in Model)
                            {
                                <tr>
                                    <td class="fw-medium">@c.Nom</td>
                                    <td>@c.ProjetNom</td>
                                    <td><code>@c.Prefixe...</code></td>
                                    <td>@(c.EstRevoquee ? "Revoquee" : "Active")</td>
                                    <td class="text-dim small">@(c.DerniereUtilisation?.ToString("dd/MM/yyyy HH:mm") ?? "Jamais")</td>
                                    <td class="text-end">
                                        @if (!c.EstRevoquee)
                                        {
                                            <form asp-action="Revoquer" asp-route-id="@c.ClePipelineId" method="post" class="d-inline">
                                                <button type="submit" class="btn-ghost-enterprise">Revoquer</button>
                                            </form>
                                        }
                                    </td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Dashboard\Index.cshtml`
```html
@using System.Text.Json
@model DevSecOpsSaaS.ViewModels.Admin.AdminDashboardViewModel
@{
    ViewData["Title"] = "Tableau de Bord Executif";
    var outilLabelsJson = JsonSerializer.Serialize(Model.RepartitionParOutil.Keys);
    var outilValuesJson = JsonSerializer.Serialize(Model.RepartitionParOutil.Values);
}

<div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-3">
    <div>
        <h1>Cockpit Executif &amp; Gouvernance</h1>
        <p>Indicateurs cles de posture securite, amplification contextuelle du risque et activite temps reel.</p>
    </div>
    <div class="d-flex flex-wrap gap-2">
        <a class="btn-ghost-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="ExporterVulnerabilitesCsv">Exporter CSV</a>
        <a class="btn-ghost-enterprise" asp-area="Admin" asp-controller="Historique" asp-action="Index">Journal d'Audit</a>
        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Projets" asp-action="Creer">Nouveau projet</a>
    </div>
</div>

<!-- 4 KPI Executifs principaux -->
<div class="row g-3 mb-4">
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Score Posture Securite</div>
                <div class="d-flex align-items-baseline gap-2 mt-1">
                    <span class="fs-2 fw-bold @(Model.ScorePostureSecurite >= 75 ? "text-success" : Model.ScorePostureSecurite >= 45 ? "text-warning" : "text-danger")">
                        @Model.ScorePostureSecurite
                    </span>
                    <span class="text-subtle small">/ 100</span>
                </div>
                <div class="text-subtle small mt-1">@Model.NbProjets projet(s) &middot; @Model.NbClesActives cle(s) active(s)</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">MTTR Moyen (Remediation)</div>
                <div class="fs-2 fw-bold mt-1">
                    @(Model.MttrHeures.HasValue ? $"{Model.MttrHeures.Value:0.0} h" : "N/A")
                </div>
                <div class="text-subtle small mt-1">@Model.NbVulnerabilitesCorrigees faille(s) corrigee(s)</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Critiques Exposees Internet</div>
                <div class="fs-2 fw-bold text-danger mt-1">@Model.NbCritiquesExposeesInternet</div>
                <div class="text-subtle small mt-1">@Model.NbVulnerabilitesOuvertes ouverte(s) &middot; @Model.NbVulnerabilitesEnCours en cours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes SOC &amp; Scans CI/CD</div>
                <div class="fs-2 fw-bold mt-1">@Model.NbAlertesNouvelles <span class="fs-6 fw-normal text-dim">nouvelle(s)</span></div>
                <div class="text-subtle small mt-1">@Model.NbAnalysesTotal scan(s) ingere(s) &middot; @Model.NbUtilisateursActifs membre(s)</div>
            </div>
        </div>
    </div>
</div>

<!-- Graphiques Chart.js -->
<div class="row g-4 mb-4">
    <div class="col-lg-7">
        <div class="surface-card h-100">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Amplification Contextuelle : CVSS Brut vs Score Reel</h2>
            </div>
            <div class="surface-card-body">
                <canvas id="chartRiskAmplification" height="135"></canvas>
            </div>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="surface-card h-100">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Repartition par Scanner (SAST / SCA / Secrets)</h2>
            </div>
            <div class="surface-card-body d-flex align-items-center justify-content-center">
                @if (Model.RepartitionParOutil.Count == 0)
                {
                    <div class="text-subtle small py-5">Aucune analyse ingeree pour le moment.</div>
                }
                else
                {
                    <div style="max-width: 260px; width: 100%;">
                        <canvas id="chartScanners"></canvas>
                    </div>
                }
            </div>
        </div>
    </div>
</div>

<!-- Top Projets Risques + Flux d'Audit Temps Reel -->
<div class="row g-4">
    <div class="col-lg-6">
        <div class="surface-card h-100">
            <div class="surface-card-header d-flex justify-content-between align-items-center">
                <h2 class="surface-card-title m-0">Projets par Exposition au Risque</h2>
                <a class="small text-dim" asp-area="Admin" asp-controller="Projets" asp-action="Index">Tous les projets &rarr;</a>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Projet</th>
                                <th>Exposition</th>
                                <th>Actives</th>
                                <th>Score Max</th>
                            </tr>
                        </thead>
                        <tbody>
                            @if (Model.TopProjetsRisques.Count == 0)
                            {
                                <tr><td colspan="4" class="text-center text-subtle py-4">Aucun projet configure.</td></tr>
                            }
                            @foreach (var p in Model.TopProjetsRisques)
                            {
                                <tr>
                                    <td>
                                        <div class="fw-medium">@p.Nom</div>
                                        <div class="text-subtle small">Dernier scan : @(p.DernierScan?.ToString("dd/MM HH:mm") ?? "Jamais")</div>
                                    </td>
                                    <td>
                                        <span class="badge @(p.ExposeInternet ? "bg-danger" : "bg-secondary")">
                                            @(p.ExposeInternet ? "Internet" : "Interne")
                                        </span>
                                    </td>
                                    <td>@p.NbOuvertes</td>
                                    <td class="fw-semibold">@p.ScoreReelMax.ToString("0.00")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="surface-card h-100">
            <div class="surface-card-header d-flex justify-content-between align-items-center">
                <h2 class="surface-card-title m-0">Activite Recente (Journal d'Audit)</h2>
                <a class="small text-dim" asp-area="Admin" asp-controller="Historique" asp-action="Index">Tout l'historique &rarr;</a>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Evenement</th>
                                <th>Acteur</th>
                                <th class="text-end">Date</th>
                            </tr>
                        </thead>
                        <tbody>
                            @if (Model.DerniersEvenements.Count == 0)
                            {
                                <tr><td colspan="3" class="text-center text-subtle py-4">Aucun evenement enregistre.</td></tr>
                            }
                            @foreach (var ev in Model.DerniersEvenements)
                            {
                                <tr>
                                    <td>
                                        <div class="fw-medium small">@ev.Action &middot; <span class="text-dim">@ev.Cible</span></div>
                                        @if (!string.IsNullOrWhiteSpace(ev.Details))
                                        {
                                            <div class="text-subtle small">@ev.Details</div>
                                        }
                                    </td>
                                    <td class="small text-dim">@ev.ActeurNom</td>
                                    <td class="text-end small text-subtle">@ev.DateAction.ToString("dd/MM HH:mm")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script>
        (function () {
            const ctxRisk = document.getElementById('chartRiskAmplification');
            if (ctxRisk) {
                new Chart(ctxRisk, {
                    type: 'bar',
                    data: {
                        labels: ['CVSS Brut Moyen', 'Score Reel Global', 'Score Reel (Interne)', 'Score Reel (Internet)'],
                        datasets: [{
                            label: 'Score Moyen',
                            data: [
                                @Model.MoyenneScoreBrut.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReel.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReelInterne.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReelInternet.ToString(System.Globalization.CultureInfo.InvariantCulture)
                            ],
                            backgroundColor: ['#52525b', '#f59e0b', '#3b82f6', '#e30613'],
                            borderRadius: 6
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: { legend: { display: false } },
                        scales: {
                            y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.06)' }, ticks: { color: '#a1a1aa' } },
                            x: { grid: { display: false }, ticks: { color: '#d4d4d8' } }
                        }
                    }
                });
            }

            const ctxScan = document.getElementById('chartScanners');
            if (ctxScan) {
                new Chart(ctxScan, {
                    type: 'doughnut',
                    data: {
                        labels: @Html.Raw(outilLabelsJson),
                        datasets: [{
                            data: @Html.Raw(outilValuesJson),
                            backgroundColor: ['#e30613', '#f59e0b', '#3b82f6', '#10b981', '#8b5cf6'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: {
                            legend: { position: 'bottom', labels: { color: '#d4d4d8', padding: 14 } }
                        }
                    }
                });
            }
        })();
    </script>
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Historique\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Admin.HistoriqueAuditViewModel
@{
    ViewData["Title"] = "Journal d'Audit";
    var categories = new[] { "", "AUTHENTIFICATION", "CI_CD", "VULNERABILITE", "ALERTE_SOC", "ADMIN_SECURITE" };
}

<div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-3">
    <div>
        <h1>Journal d'Audit &amp; Tracabilite</h1>
        <p>Historique horodate des connexions, analyses CI/CD, cycles de vulnerabilites, decisions SOC et actions d'administration.</p>
    </div>
    <a class="btn-ghost-enterprise" asp-action="ExporterCsv">Exporter l'audit (CSV)</a>
</div>

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label">Categorie</label>
                <select name="categorie" class="form-select">
                    <option value="">Toutes les categories</option>
                    @foreach (var cat in categories.Where(c => !string.IsNullOrEmpty(c)))
                    {
                        <option value="@cat" selected="@(Model.CategorieFiltre == cat)">@cat</option>
                    }
                </select>
            </div>
            <div class="col-md-5">
                <label class="form-label">Recherche (acteur, CVE, projet, action)</label>
                <input type="text" name="recherche" value="@Model.RechercheFiltre" class="form-control" placeholder="Ex. CVE-2024, Trivy, Cle..." />
            </div>
            <div class="col-md-3 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a asp-action="Index" class="btn-ghost-enterprise">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Date (UTC)</th>
                        <th>Categorie</th>
                        <th>Action</th>
                        <th>Acteur</th>
                        <th>Cible &amp; Details</th>
                    </tr>
                </thead>
                <tbody>
                    @if (!Model.Evenements.Any())
                    {
                        <tr><td colspan="5" class="text-center text-subtle py-4">Aucun evenement trouve pour ces criteres.</td></tr>
                    }
                    @foreach (var e in Model.Evenements)
                    {
                        string badgeColor = e.Categorie switch
                        {
                            "AUTHENTIFICATION" => "bg-info text-dark",
                            "CI_CD" => "bg-secondary",
                            "VULNERABILITE" => "bg-warning text-dark",
                            "ALERTE_SOC" => "bg-danger",
                            "ADMIN_SECURITE" => "bg-primary",
                            _ => "bg-secondary"
                        };

                        <tr>
                            <td class="small text-dim text-nowrap">@e.DateAction.ToString("dd/MM/yyyy HH:mm:ss")</td>
                            <td><span class="badge @badgeColor">@e.Categorie</span></td>
                            <td class="fw-semibold small">@e.Action</td>
                            <td class="small">@e.ActeurNom</td>
                            <td>
                                <div class="fw-medium small">@e.Cible</div>
                                @if (!string.IsNullOrWhiteSpace(e.Details))
                                {
                                    <div class="text-subtle small">@e.Details</div>
                                }
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Parametres\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Admin.ParametreScoringViewModel
@{
    ViewData["Title"] = "Scoring et Alertes";
}

<div class="page-heading">
    <h1>Parametres de scoring et d'alerte</h1>
    <p>Ajustez les ponderations par gravite, l'exposition reseau, le seuil SOC et le destinataire Telegram.</p>
</div>

@if (TempData["Succes"] is string msg)
{
    <div class="alert-enterprise-success">@msg</div>
}

<div class="surface-card" style="max-width: 780px;">
    <div class="surface-card-body">
        <form asp-action="Enregistrer" method="post">
            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>

            <div class="row g-3 mb-3">
                <div class="col-md-3">
                    <label asp-for="FacteurFaible" class="form-label"></label>
                    <input asp-for="FacteurFaible" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurMoyenne" class="form-label"></label>
                    <input asp-for="FacteurMoyenne" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurHaute" class="form-label"></label>
                    <input asp-for="FacteurHaute" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurCritique" class="form-label"></label>
                    <input asp-for="FacteurCritique" class="form-control" step="0.01" />
                </div>
            </div>

            <div class="row g-3 mb-3">
                <div class="col-md-4">
                    <label asp-for="FacteurInternet" class="form-label"></label>
                    <input asp-for="FacteurInternet" class="form-control" step="0.01" />
                </div>
                <div class="col-md-4">
                    <label asp-for="FacteurInterne" class="form-label"></label>
                    <input asp-for="FacteurInterne" class="form-control" step="0.01" />
                </div>
                <div class="col-md-4">
                    <label asp-for="SeuilAlerte" class="form-label"></label>
                    <input asp-for="SeuilAlerte" class="form-control" step="0.1" />
                </div>
            </div>

            <div class="mb-4">
                <label asp-for="TelegramChatId" class="form-label"></label>
                <input asp-for="TelegramChatId" class="form-control" placeholder="Ex. -100200300400" />
                <span asp-validation-for="TelegramChatId" class="text-danger small"></span>
            </div>

            <div class="d-flex flex-wrap gap-2">
                <button type="submit" class="btn-primary-enterprise">Enregistrer les parametres</button>
            </div>
        </form>

        <hr class="divider-hairline" />

        <form asp-action="Recalculer" method="post" class="d-flex justify-content-between align-items-center">
            <div>
                <div class="fw-medium small">Recalcul global des scores de l'organisation</div>
                <div class="text-subtle small">Applique les facteurs courants aux vulnerabilites enregistrees.</div>
            </div>
            <button type="submit" class="btn-ghost-enterprise">Recalculer</button>
        </form>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Projets\Formulaire.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Admin.ProjetFormViewModel
@{
    bool estEdition = Model.ProjetId.HasValue;
    ViewData["Title"] = estEdition ? "Modifier un projet" : "Nouveau projet";
}

<div style="max-width: 720px;">
    <div class="page-heading">
        <h1>@(estEdition ? "Modifier le projet" : "Creer un projet")</h1>
        <p>Parametres d'evaluation du risque et affectation des developpeurs.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="@(estEdition ? "Modifier" : "Creer")" method="post">
                @if (estEdition)
                {
                    <input type="hidden" asp-for="ProjetId" />
                }
                <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>

                <div class="mb-3">
                    <label asp-for="Nom" class="form-label"></label>
                    <input asp-for="Nom" class="form-control" />
                    <span asp-validation-for="Nom" class="text-danger small"></span>
                </div>

                <div class="mb-3">
                    <label asp-for="DepotUrl" class="form-label"></label>
                    <input asp-for="DepotUrl" class="form-control" />
                    <span asp-validation-for="DepotUrl" class="text-danger small"></span>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label asp-for="CriticiteId" class="form-label"></label>
                        <select asp-for="CriticiteId" asp-items="Model.CriticitesDisponibles" class="form-select">
                            <option value="">-- Selectionner une criticite --</option>
                        </select>
                        <span asp-validation-for="CriticiteId" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6 d-flex align-items-end">
                        <div class="form-check mb-2">
                            <input asp-for="ExposeInternet" class="form-check-input" />
                            <label asp-for="ExposeInternet" class="form-check-label text-dim"></label>
                        </div>
                    </div>
                </div>

                <div class="mb-4">
                    <label asp-for="DeveloppeursSelectionnesIds" class="form-label"></label>
                    <select asp-for="DeveloppeursSelectionnesIds" asp-items="Model.DeveloppeursDisponibles" class="form-select" multiple size="4"></select>
                    <div class="form-text text-subtle">Maintenez Ctrl/Cmd pour selectionner plusieurs developpeurs.</div>
                </div>

                <div class="d-flex justify-content-between">
                    <a asp-action="Index" class="btn-ghost-enterprise">Retour</a>
                    <button type="submit" class="btn-primary-enterprise">Enregistrer</button>
                </div>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Projets\Index.cshtml`
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Admin.ProjetListeItemViewModel>
@{
    ViewData["Title"] = "Projets";
}

<div class="d-flex justify-content-between align-items-center page-heading">
    <div>
        <h1>Projets</h1>
        <p>Configurez les depots, niveaux de criticite, exposition reseau et affectations developpeurs.</p>
    </div>
    <a class="btn-primary-enterprise" asp-action="Creer">Nouveau projet</a>
</div>

@if (TempData["Succes"] is string msg)
{
    <div class="alert-enterprise-success">@msg</div>
}

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Projet</th>
                        <th>Depot</th>
                        <th>Criticite</th>
                        <th>Exposition</th>
                        <th>Devs</th>
                        <th>Failles ouvertes</th>
                        <th class="text-end">Action</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach (var p in Model)
                    {
                        <tr>
                            <td class="fw-medium">@p.Nom</td>
                            <td class="text-dim small">@p.DepotUrl</td>
                            <td>@p.CriticiteLibelle</td>
                            <td>@(p.ExposeInternet ? "Internet" : "Interne")</td>
                            <td>@p.NbDeveloppeurs</td>
                            <td>@p.NbVulnerabilitesOuvertes</td>
                            <td class="text-end">
                                <a class="btn-ghost-enterprise" asp-action="Modifier" asp-route-id="@p.ProjetId">Modifier</a>
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\SaasOwner\ConnexionOwner.cshtml`
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.OwnerLoginViewModel
@{
    ViewData["Title"] = "SaaS Owner â€” Authentification";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Portail Proprietaire SaaS</h1>
        <p>Authentifiez-vous avec votre cle maitre pour provisionner et superviser les organisations clientes.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ConnexionOwner" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-4">
                    <label asp-for="MasterKey" class="form-label"></label>
                    <input asp-for="MasterKey" class="form-control" autocomplete="off" placeholder="â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢" />
                    <span asp-validation-for="MasterKey" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Acceder au provisionnement</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\SaasOwner\Index.cshtml`
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.SaasOwnerDashboardViewModel
@{
    ViewData["Title"] = "SaaS Owner â€” Provisionnement des Organisations";
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex justify-content-between align-items-center page-heading">
        <div>
            <h1>Provisionnement des organisations</h1>
            <p>Creez des environnements clients isoles et delivrez un lien d'activation unique a leur administrateur.</p>
        </div>
        <form asp-action="DeconnexionOwner" method="post" class="m-0">
            <button type="submit" class="btn-ghost-enterprise">Fermer la session Owner</button>
        </form>
    </div>

    @if (TempData["LienActivationTenant"] is string lien)
    {
        <div class="alert-enterprise-success">
            <div class="fw-semibold mb-1">@TempData["Succes"]</div>
            <div class="small text-dim mb-1">Lien d'activation Admin (usage unique, valable 7 jours) :</div>
            <code class="text-white user-select-all d-block">@lien</code>
        </div>
    }

    <div class="row g-4">
        <div class="col-lg-4">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Accorder l'acces a une organisation</h2>
                </div>
                <div class="surface-card-body">
                    <form asp-action="ProvisionnerOrganisation" method="post">
                        @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                        {
                            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                        }

                        <div class="mb-3">
                            <label asp-for="NouveauTenant.NomOrganisation" class="form-label"></label>
                            <input asp-for="NouveauTenant.NomOrganisation" class="form-control" placeholder="Ex. Banque Atlantique Tech" />
                            <span asp-validation-for="NouveauTenant.NomOrganisation" class="text-danger small"></span>
                        </div>

                        <div class="mb-4">
                            <label asp-for="NouveauTenant.EmailAdmin" class="form-label"></label>
                            <input asp-for="NouveauTenant.EmailAdmin" class="form-control" placeholder="rssi@client.ma" />
                            <span asp-validation-for="NouveauTenant.EmailAdmin" class="text-danger small"></span>
                        </div>

                        <button type="submit" class="btn-primary-enterprise w-100">Creer et generer l'acces Admin</button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-lg-8">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Organisations provisionnees (@Model.Organisations.Count)</h2>
                </div>
                <div class="surface-card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-dark table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Organisation</th>
                                    <th>Creation</th>
                                    <th>Membres</th>
                                    <th>Projets</th>
                                    <th>Activation Admin</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach (var org in Model.Organisations)
                                {
                                    <tr>
                                        <td>#@org.OrganisationId</td>
                                        <td class="fw-medium">@org.Nom</td>
                                        <td class="text-dim small">@org.DateCreation.ToString("dd/MM/yyyy")</td>
                                        <td>@org.NbUtilisateurs</td>
                                        <td>@org.NbProjets</td>
                                        <td class="small">
                                            @if (!string.IsNullOrEmpty(org.InvitationAdminEnAttente))
                                            {
                                                <a asp-controller="Compte" asp-action="AccepterInvitation" asp-route-jeton="@org.InvitationAdminEnAttente" class="text-dim">
                                                    Lien en attente
                                                </a>
                                            }
                                            else
                                            {
                                                <span class="text-subtle">Active</span>
                                            }
                                        </td>
                                    </tr>
                                }
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Areas\Admin\Views\Utilisateurs\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Admin.GestionUtilisateursViewModel
@{
    ViewData["Title"] = "Utilisateurs et invitations";
}

<div class="page-heading">
    <h1>Utilisateurs et invitations</h1>
    <p>Administrez les membres de l'organisation et emettez des invitations a usage unique.</p>
</div>

@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="row g-4">
    <div class="col-lg-4">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Nouvelle invitation</h2>
            </div>
            <div class="surface-card-body">
                <form asp-action="Inviter" method="post">
                    @if (!ViewData.ModelState.IsValid)
                    {
                        <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                    }

                    <div class="mb-3">
                        <label asp-for="NouvelleInvitation.Email" class="form-label"></label>
                        <input asp-for="NouvelleInvitation.Email" class="form-control" placeholder="collaborateur@entreprise.com" />
                        <span asp-validation-for="NouvelleInvitation.Email" class="text-danger small"></span>
                    </div>

                    <div class="mb-4">
                        <label asp-for="NouvelleInvitation.RoleId" class="form-label"></label>
                        <select asp-for="NouvelleInvitation.RoleId" asp-items="Model.RolesDisponibles" class="form-select">
                            <option value="">-- Selectionner un role --</option>
                        </select>
                        <span asp-validation-for="NouvelleInvitation.RoleId" class="text-danger small"></span>
                    </div>

                    <button type="submit" class="btn-primary-enterprise w-100">Generer l'invitation</button>
                </form>
            </div>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="surface-card mb-4">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Membres de l'organisation</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Nom</th>
                                <th>Email</th>
                                <th>Role</th>
                                <th>Statut</th>
                                <th class="text-end">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var u in Model.Utilisateurs)
                            {
                                <tr>
                                    <td>@u.NomComplet</td>
                                    <td class="text-dim">@u.Email</td>
                                    <td>@u.RoleLibelle</td>
                                    <td>@(u.EstActif ? "Actif" : "Inactif")</td>
                                    <td class="text-end">
                                        <form asp-action="BasculerActif" method="post" class="d-inline">
                                            <input type="hidden" name="utilisateurId" value="@u.UtilisateurId" />
                                            <button type="submit" class="btn-ghost-enterprise">
                                                @(u.EstActif ? "Desactiver" : "Activer")
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Historique des invitations</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Email</th>
                                <th>Role</th>
                                <th>Jeton</th>
                                <th>Expiration</th>
                                <th>Etat</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var inv in Model.Invitations)
                            {
                                <tr>
                                    <td>@inv.Email</td>
                                    <td>@inv.RoleLibelle</td>
                                    <td><code class="text-dim">@inv.Jeton</code></td>
                                    <td class="text-dim">@inv.DateExpiration.ToString("dd/MM/yyyy")</td>
                                    <td>@(inv.EstUtilisee ? "Utilisee" : "En attente")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Controllers\DashboardController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Dev;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Dev.Controllers;

[Area("Dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
public class DashboardController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public DashboardController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();

        var vm = new DevDashboardViewModel
        {
            NbProjetsAffectes = await _dbContext.Projets
                .CountAsync(cancellationToken),

            NbVulnerabilitesOuvertes = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeOuverte, cancellationToken),

            NbVulnerabilitesEnCours = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeEnCours, cancellationToken),

            NbVulnerabilitesCorrigees = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeCorrigee, cancellationToken)
        };

        return View(vm);
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Controllers\ProjetsController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Dev;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Dev.Controllers;

[Area("Dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
public class ProjetsController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public ProjetsController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Analyses)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new DevProjetItemViewModel
            {
                ProjetId = p.ProjetId,
                Nom = p.Nom,
                DepotUrl = p.DepotUrl,
                CriticiteLibelle = p.Criticite.Libelle,
                ExposeInternet = p.ExposeInternet,
                NbOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte),
                NbEnCours = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeEnCours),
                DerniereAnalyseDate = p.Analyses
                    .OrderByDescending(a => a.DateAnalyse)
                    .Select(a => (DateTime?)a.DateAnalyse)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        return View(projets);
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Controllers\VulnerabilitesController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using DevSecOpsSaaS.ViewModels.Dev;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Dev.Controllers;

[Area("Dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
public class VulnerabilitesController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly AuditService _auditService;

    public VulnerabilitesController(DevSecOpsContext dbContext, AuditService auditService)
    {
        _dbContext = dbContext;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(
        int? projetId = null,
        int? statutId = null,
        CancellationToken cancellationToken = default)
    {
        if (projetId.HasValue)
        {
            bool projetAccessible = await _dbContext.Projets
                .AnyAsync(p => p.ProjetId == projetId.Value, cancellationToken);

            if (!projetAccessible)
            {
                return Forbid();
            }
        }

        var projetsAffectes = await _dbContext.Projets
            .OrderBy(p => p.Nom)
            .Select(p => new SelectListItem
            {
                Value = p.ProjetId.ToString(),
                Text = p.Nom,
                Selected = projetId.HasValue && p.ProjetId == projetId.Value
            })
            .ToListAsync(cancellationToken);

        var statutsDisponibles = await _dbContext.StatutVulnerabilites
            .IgnoreQueryFilters()
            .OrderBy(s => s.StatutVulnerabiliteId)
            .Select(s => new SelectListItem
            {
                Value = s.StatutVulnerabiliteId.ToString(),
                Text = s.Libelle,
                Selected = statutId.HasValue && s.StatutVulnerabiliteId == statutId.Value
            })
            .ToListAsync(cancellationToken);

        var query = _dbContext.Vulnerabilites
            .Include(v => v.Projet)
            .Include(v => v.Gravite)
            .Include(v => v.StatutVulnerabilite)
            .Include(v => v.AnalyseDetectee)
            .AsQueryable();

        if (projetId.HasValue)
        {
            query = query.Where(v => v.ProjetId == projetId.Value);
        }

        if (statutId.HasValue)
        {
            query = query.Where(v => v.StatutVulnerabiliteId == statutId.Value);
        }

        var vulnerabilites = await query
            .OrderByDescending(v => v.ScoreReel)
            .ThenByDescending(v => v.DatePremiereDetection)
            .Select(v => new DevVulnerabiliteItemViewModel
            {
                VulnerabiliteId = v.VulnerabiliteId,
                ProjetId = v.ProjetId,
                ProjetNom = v.Projet.Nom,
                CveId = v.CveId,
                Titre = v.Titre,
                Package = v.Package,
                Fichier = v.Fichier,
                Ligne = v.Ligne,
                ScoreBrut = v.ScoreBrut,
                ScoreReel = v.ScoreReel,
                GraviteCode = v.Gravite.Code,
                GraviteLibelle = v.Gravite.Libelle,
                StatutVulnerabiliteId = v.StatutVulnerabiliteId,
                StatutCode = v.StatutVulnerabilite.Code,
                StatutLibelle = v.StatutVulnerabilite.Libelle,
                DatePremiereDetection = v.DatePremiereDetection,
                Recommandation = v.Recommandation,
                OutilDetection = v.AnalyseDetectee.Outil,
                BrancheDetection = v.AnalyseDetectee.Branche,
                CommitShaDetection = v.AnalyseDetectee.CommitSha
            })
            .ToListAsync(cancellationToken);

        var vulnIds = vulnerabilites.Select(v => v.VulnerabiliteId).ToList();
        var audits = await _dbContext.JournalAudits
            .Where(j => j.VulnerabiliteId.HasValue && vulnIds.Contains(j.VulnerabiliteId.Value))
            .OrderByDescending(j => j.DateAction)
            .ToListAsync(cancellationToken);

        var auditsByVuln = audits.GroupBy(a => a.VulnerabiliteId!.Value)
            .ToDictionary(g => g.Key, g => g.Select(a => new AuditLogItemViewModel
            {
                JournalAuditId = a.JournalAuditId,
                ActeurNom = a.ActeurNom,
                Categorie = a.Categorie,
                Action = a.Action,
                Cible = a.Cible,
                Details = a.Details,
                DateAction = a.DateAction
            }).ToList());

        foreach (var v in vulnerabilites)
        {
            if (auditsByVuln.TryGetValue(v.VulnerabiliteId, out var hist))
            {
                v.Historique = hist;
            }
        }

        var vm = new DevVulnerabilitesListeViewModel
        {
            ProjetIdFiltre = projetId,
            StatutIdFiltre = statutId,
            ProjetsAffectes = projetsAffectes,
            StatutsDisponibles = statutsDisponibles,
            Vulnerabilites = vulnerabilites
        };

        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> PasserEnCours(
        int vulnerabiliteId,
        int? projetIdFiltre = null,
        int? statutIdFiltre = null,
        CancellationToken cancellationToken = default)
    {
        var vuln = await _dbContext.Vulnerabilites
            .Include(v => v.StatutVulnerabilite)
            .Include(v => v.Projet)
            .FirstOrDefaultAsync(v => v.VulnerabiliteId == vulnerabiliteId, cancellationToken);

        if (vuln is null)
        {
            return Forbid();
        }

        if (string.Equals(vuln.StatutVulnerabilite.Code, StatutVulnerabiliteCode.Corrigee.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            TempData["Erreur"] = "Une vulnerabilite deja corrigee ne peut pas repasser en cours de correction.";
            return RedirectToAction(nameof(Index), new { projetId = projetIdFiltre, statutId = statutIdFiltre });
        }

        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        var statutEnCours = await _dbContext.StatutVulnerabilites
            .IgnoreQueryFilters()
            .FirstAsync(s => s.Code == codeEnCours, cancellationToken);

        vuln.StatutVulnerabiliteId = statutEnCours.StatutVulnerabiliteId;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "VULNERABILITE",
            "VULN_PRISE_EN_CHARGE",
            $"{vuln.Projet.Nom} Â· {vuln.CveId}",
            $"Statut : Ouverte -> EnCoursCorrection ({vuln.Package})",
            projetId: vuln.ProjetId,
            vulnerabiliteId: vuln.VulnerabiliteId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Vulnerabilite {vuln.CveId} passee au statut 'En cours de correction'.";
        return RedirectToAction(nameof(Index), new { projetId = projetIdFiltre, statutId = statutIdFiltre });
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Views\_ViewImports.cshtml`
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Views\_ViewStart.cshtml`
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}


```

---
## File: `DevSecOpsSaaS\Areas\Dev\Views\Dashboard\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Dev.DevDashboardViewModel
@{
    ViewData["Title"] = "Espace Developpeur";
}

<div class="page-heading">
    <h1>Vue d'ensemble Ingenierie</h1>
    <p>Suivi des projets affectes et de la remediation des vulnerabilites.</p>
</div>

<div class="row g-3 mb-4">
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Projets affectes</div>
                <div class="fs-3 fw-semibold">@Model.NbProjetsAffectes</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Failles ouvertes</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesOuvertes</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">En cours de correction</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesEnCours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Corrigee(s)</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesCorrigees</div>
            </div>
        </div>
    </div>
</div>

<div class="d-flex gap-2">
    <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Voir les vulnerabilites</a>
    <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Projets" asp-action="Index">Mes projets affectes</a>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Views\Projets\Index.cshtml`
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Dev.DevProjetItemViewModel>
@{
    ViewData["Title"] = "Projets affectes";
}

<div class="app-page-header">
    <div>
        <h1 class="app-page-title">Projets affectes</h1>
        <p class="app-page-subtitle">Perimetre des applications assignees a votre compte developpeur.</p>
    </div>
</div>

<div class="app-table-card">
    <table class="app-table">
        <thead>
            <tr>
                <th>Projet</th>
                <th>Depot</th>
                <th>Criticite</th>
                <th>Exposition</th>
                <th>Ouvertes</th>
                <th>En cours</th>
                <th>Derniere analyse</th>
                <th>Action</th>
            </tr>
        </thead>
        <tbody>
            @if (!Model.Any())
            {
                <tr>
                    <td colspan="8" class="app-empty-cell">Aucun projet affecte a votre compte.</td>
                </tr>
            }
            else
            {
                @foreach (var p in Model)
                {
                    var badgeClass = p.CriticiteLibelle.Contains("Critique", StringComparison.OrdinalIgnoreCase)
                        ? "app-badge app-badge-danger"
                        : "app-badge app-badge-warning";

                    <tr>
                        <td><strong>@p.Nom</strong></td>
                        <td><span class="app-repo-link">@p.DepotUrl</span></td>
                        <td><span class="@badgeClass">@p.CriticiteLibelle</span></td>
                        <td>
                            <span class="app-badge">
                                @(p.ExposeInternet ? "Expose Internet" : "Interne")
                            </span>
                        </td>
                        <td><strong>@p.NbOuvertes</strong></td>
                        <td><strong>@p.NbEnCours</strong></td>
                        <td>@(p.DerniereAnalyseDate.HasValue ? p.DerniereAnalyseDate.Value.ToString("dd/MM/yyyy HH:mm") : "Aucune")</td>
                        <td>
                            <a class="app-btn"
                               asp-area="Dev"
                               asp-controller="Vulnerabilites"
                               asp-action="Index"
                               asp-route-projetId="@p.ProjetId">
                                Voir vulnerabilites
                            </a>
                        </td>
                    </tr>
                }
            }
        </tbody>
    </table>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Dev\Views\Vulnerabilites\Index.cshtml`
```html
@using DevSecOpsSaaS.Models.Enums
@model DevSecOpsSaaS.ViewModels.Dev.DevVulnerabilitesListeViewModel
@{
    ViewData["Title"] = "Vulnerabilites";
    string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
    string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();
}

<div class="d-flex justify-content-between align-items-center page-heading">
    <div>
        <h1>Vulnerabilites &amp; Remediation</h1>
        <p>Suivi des failles detectees par branche/commit, guides de correction et historique de cycle de vie.</p>
    </div>
    <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Projets" asp-action="Index">Retour aux projets</a>
</div>

@if (TempData["Succes"] != null)
{
    <div class="alert-enterprise-success">@TempData["Succes"]</div>
}

@if (TempData["Erreur"] != null)
{
    <div class="alert-enterprise-danger">@TempData["Erreur"]</div>
}

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label">Projet</label>
                <select name="projetId" class="form-select" asp-items="Model.ProjetsAffectes">
                    <option value="">Tous les projets</option>
                </select>
            </div>
            <div class="col-md-4">
                <label class="form-label">Statut</label>
                <select name="statutId" class="form-select" asp-items="Model.StatutsDisponibles">
                    <option value="">Tous les statuts</option>
                </select>
            </div>
            <div class="col-md-4 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>CVE / Titre &amp; Contexte Git</th>
                        <th>Projet</th>
                        <th>Paquet / Emplacement</th>
                        <th>Score (Brut / Reel)</th>
                        <th>Statut</th>
                        <th class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    @if (!Model.Vulnerabilites.Any())
                    {
                        <tr>
                            <td colspan="6" class="text-center text-subtle py-4">Aucune vulnerabilite trouvee dans ce perimetre.</td>
                        </tr>
                    }
                    else
                    {
                        @foreach (var v in Model.Vulnerabilites)
                        {
                            var badgeStatut = string.Equals(v.StatutCode, codeCorrigee, StringComparison.OrdinalIgnoreCase)
                                ? "bg-success"
                                : string.Equals(v.StatutCode, codeOuverte, StringComparison.OrdinalIgnoreCase)
                                    ? "bg-danger"
                                    : "bg-warning text-dark";

                            <tr>
                                <td>
                                    <div class="d-flex align-items-center gap-2">
                                        <span class="fw-semibold text-white">@(string.IsNullOrWhiteSpace(v.CveId) ? "N/A" : v.CveId)</span>
                                        <span class="badge bg-secondary">@v.OutilDetection</span>
                                    </div>
                                    <div class="small text-dim mt-1">@v.Titre</div>
                                    <div class="small text-subtle mt-1">
                                        Branche : <code>@v.BrancheDetection</code> &middot; Commit : <code>@(v.CommitShaDetection?.Length > 8 ? v.CommitShaDetection[..8] : v.CommitShaDetection)</code>
                                    </div>
                                    @if (!string.IsNullOrWhiteSpace(v.Recommandation))
                                    {
                                        <div class="mt-2 p-2 rounded small" style="background: rgba(255,255,255,0.03); border: 1px solid var(--line-hairline);">
                                            <span class="text-dim">Fix :</span> <span class="text-white">@v.Recommandation</span>
                                        </div>
                                    }
                                </td>
                                <td>@v.ProjetNom</td>
                                <td>
                                    @if (!string.IsNullOrWhiteSpace(v.Package))
                                    {
                                        <div><code>@v.Package</code></div>
                                    }
                                    @if (!string.IsNullOrWhiteSpace(v.Fichier))
                                    {
                                        <div class="small text-subtle">@v.Fichier@(v.Ligne.HasValue ? $":{v.Ligne}" : "")</div>
                                    }
                                </td>
                                <td>
                                    <span class="text-dim">@v.ScoreBrut.ToString("0.0")</span>
                                    <span class="text-subtle mx-1">/</span>
                                    <strong class="text-white">@v.ScoreReel.ToString("0.00")</strong>
                                </td>
                                <td><span class="badge @badgeStatut">@v.StatutLibelle</span></td>
                                <td class="text-end">
                                    <div class="d-flex flex-column align-items-end gap-2">
                                        @if (string.Equals(v.StatutCode, codeOuverte, StringComparison.OrdinalIgnoreCase))
                                        {
                                            <form asp-area="Dev" asp-controller="Vulnerabilites" asp-action="PasserEnCours" method="post" class="m-0">
                                                <input type="hidden" name="vulnerabiliteId" value="@v.VulnerabiliteId" />
                                                <input type="hidden" name="projetIdFiltre" value="@Model.ProjetIdFiltre" />
                                                <input type="hidden" name="statutIdFiltre" value="@Model.StatutIdFiltre" />
                                                <button type="submit" class="btn-primary-enterprise">Prendre en charge</button>
                                            </form>
                                        }
                                        <button type="button" class="btn-ghost-enterprise" data-bs-toggle="modal" data-bs-target="#histModal_@v.VulnerabiliteId">
                                            Historique (@v.Historique.Count)
                                        </button>
                                    </div>

                                    <!-- Modal Historique Cycle de Vie -->
                                    <div class="modal fade text-start" id="histModal_@v.VulnerabiliteId" tabindex="-1" aria-hidden="true">
                                        <div class="modal-dialog modal-lg modal-dialog-centered">
                                            <div class="modal-content bg-dark text-white border-secondary">
                                                <div class="modal-header border-secondary">
                                                    <h5 class="modal-title">Cycle de vie &middot; @v.CveId (@v.ProjetNom)</h5>
                                                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Fermer"></button>
                                                </div>
                                                <div class="modal-body">
                                                    @if (v.Historique.Count == 0)
                                                    {
                                                        <p class="text-dim small mb-0">Detectee le @v.DatePremiereDetection.ToString("dd/MM/yyyy HH:mm") (aucun evenement supplementaire).</p>
                                                    }
                                                    else
                                                    {
                                                        <ul class="list-group list-group-flush">
                                                            @foreach (var h in v.Historique)
                                                            {
                                                                <li class="list-group-item bg-transparent text-white border-secondary px-0">
                                                                    <div class="d-flex justify-content-between small">
                                                                        <strong class="text-warning">@h.Action</strong>
                                                                        <span class="text-subtle">@h.DateAction.ToString("dd/MM/yyyy HH:mm:ss") UTC</span>
                                                                    </div>
                                                                    <div class="small text-dim">Par : @h.ActeurNom</div>
                                                                    @if (!string.IsNullOrWhiteSpace(h.Details))
                                                                    {
                                                                        <div class="small text-subtle mt-1">@h.Details</div>
                                                                    }
                                                                </li>
                                                            }
                                                        </ul>
                                                    }
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                </td>
                            </tr>
                        }
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Soc\Controllers\AlertesController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Soc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Soc.Controllers;

[Area("Soc")]
[Authorize(Roles = nameof(RoleCode.AnalysteSOC))]
public class AlertesController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public AlertesController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(
        int? statutAlerteId = null,
        CancellationToken cancellationToken = default)
    {
        var statuts = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .OrderBy(s => s.StatutAlerteId)
            .Select(s => new SelectListItem
            {
                Value = s.StatutAlerteId.ToString(),
                Text = s.Libelle,
                Selected = statutAlerteId.HasValue && s.StatutAlerteId == statutAlerteId.Value
            })
            .ToListAsync(cancellationToken);

        var query = _dbContext.Alertes
            .Include(a => a.StatutAlerte)
            .Include(a => a.PrisEnChargePar)
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Gravite)
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .AsQueryable();

        if (statutAlerteId.HasValue)
        {
            query = query.Where(a => a.StatutAlerteId == statutAlerteId.Value);
        }

        var alertes = await query
            .OrderByDescending(a => a.Vulnerabilite.ScoreReel)
            .ThenByDescending(a => a.DateCreation)
            .Select(a => new SocAlerteItemViewModel
            {
                AlerteId = a.AlerteId,
                StatutAlerteId = a.StatutAlerteId,
                StatutCode = a.StatutAlerte.Code,
                StatutLibelle = a.StatutAlerte.Libelle,
                DateCreation = a.DateCreation,
                DatePriseEnCharge = a.DatePriseEnCharge,
                DateCloture = a.DateCloture,
                Commentaire = a.Commentaire,
                NotificationEnvoyee = a.NotificationEnvoyee,
                AnalysteAssigneNom = a.PrisEnChargePar != null
                    ? $"{a.PrisEnChargePar.Prenom} {a.PrisEnChargePar.Nom}"
                    : null,
                VulnerabiliteId = a.VulnerabiliteId,
                CveId = a.Vulnerabilite.CveId,
                TitreVulnerabilite = a.Vulnerabilite.Titre,
                Package = a.Vulnerabilite.Package,
                ScoreBrut = a.Vulnerabilite.ScoreBrut,
                ScoreReel = a.Vulnerabilite.ScoreReel,
                GraviteCode = a.Vulnerabilite.Gravite.Code,
                ProjetNom = a.Vulnerabilite.Projet.Nom,
                ProjetExposeInternet = a.Vulnerabilite.Projet.ExposeInternet
            })
            .ToListAsync(cancellationToken);

        var vm = new SocAlertesListeViewModel
        {
            StatutAlerteIdFiltre = statutAlerteId,
            StatutsDisponibles = statuts,
            Alertes = alertes
        };

        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> PrendreEnCharge(
        int alerteId,
        string? commentaire = null,
        CancellationToken cancellationToken = default)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var alerte = await _dbContext.Alertes
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .FirstOrDefaultAsync(a => a.AlerteId == alerteId, cancellationToken);

        if (alerte is null)
        {
            return NotFound();
        }

        string codeEnCours = StatutAlerteCode.EnCours.ToString();
        var statutEnCours = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .FirstAsync(s => s.Code == codeEnCours, cancellationToken);

        DateTime maintenant = DateTime.UtcNow;
        alerte.StatutAlerteId = statutEnCours.StatutAlerteId;
        alerte.DatePriseEnCharge ??= maintenant;
        alerte.PrisEnChargeParId = _contexteOrganisation.UtilisateurId.Value;

        if (!string.IsNullOrWhiteSpace(commentaire))
        {
            alerte.Commentaire = commentaire.Trim();
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ALERTE_SOC",
            "ALERTE_PRISE_EN_CHARGE",
            $"Alerte #{alerte.AlerteId} ({alerte.Vulnerabilite.CveId})",
            $"Projet : {alerte.Vulnerabilite.Projet.Nom} | Note : {alerte.Commentaire ?? "Aucune"}",
            projetId: alerte.Vulnerabilite.ProjetId,
            vulnerabiliteId: alerte.VulnerabiliteId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Alerte #{alerte.AlerteId} prise en charge (statut : En cours).";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> Cloturer(
        TraiterAlerteViewModel model,
        CancellationToken cancellationToken = default)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var alerte = await _dbContext.Alertes
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .FirstOrDefaultAsync(a => a.AlerteId == model.AlerteId, cancellationToken);

        if (alerte is null)
        {
            return NotFound();
        }

        var statutCible = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(s => s.StatutAlerteId == model.NouveauStatutAlerteId, cancellationToken);

        if (statutCible is null)
        {
            TempData["Erreur"] = "Statut d'alerte invalide.";
            return RedirectToAction(nameof(Index));
        }

        bool estCloture = string.Equals(statutCible.Code, StatutAlerteCode.Resolue.ToString(), StringComparison.OrdinalIgnoreCase)
                       || string.Equals(statutCible.Code, StatutAlerteCode.FauxPositif.ToString(), StringComparison.OrdinalIgnoreCase);

        if (!estCloture)
        {
            TempData["Erreur"] = "La cloture n'est autorisee que vers les statuts 'Resolue' ou 'FauxPositif'.";
            return RedirectToAction(nameof(Index));
        }

        DateTime maintenant = DateTime.UtcNow;
        alerte.StatutAlerteId = statutCible.StatutAlerteId;
        alerte.DatePriseEnCharge ??= maintenant;
        alerte.DateCloture = maintenant;
        alerte.PrisEnChargeParId = _contexteOrganisation.UtilisateurId.Value;

        if (!string.IsNullOrWhiteSpace(model.Commentaire))
        {
            alerte.Commentaire = model.Commentaire.Trim();
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ALERTE_SOC",
            $"ALERTE_CLOTUREE_{statutCible.Code.ToUpperInvariant()}",
            $"Alerte #{alerte.AlerteId} ({alerte.Vulnerabilite.CveId})",
            $"Disposition : {statutCible.Libelle} | Justification : {alerte.Commentaire ?? "Aucune"}",
            projetId: alerte.Vulnerabilite.ProjetId,
            vulnerabiliteId: alerte.VulnerabiliteId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Alerte #{alerte.AlerteId} cloturee avec le statut '{statutCible.Libelle}'.";
        return RedirectToAction(nameof(Index));
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Soc\Controllers\DashboardController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Soc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Soc.Controllers;

[Area("Soc")]
[Authorize(Roles = nameof(RoleCode.AnalysteSOC))]
public class DashboardController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public DashboardController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeNouvelle = StatutAlerteCode.Nouvelle.ToString();
        string codeEnCours = StatutAlerteCode.EnCours.ToString();
        string codeResolue = StatutAlerteCode.Resolue.ToString();
        string codeFauxPositif = StatutAlerteCode.FauxPositif.ToString();

        var alertes = await _dbContext.Alertes
            .Include(a => a.StatutAlerte)
            .Include(a => a.Vulnerabilite)
            .ToListAsync(cancellationToken);

        decimal scoreMaxActif = alertes
            .Where(a => a.StatutAlerte.Code == codeNouvelle || a.StatutAlerte.Code == codeEnCours)
            .Select(a => (decimal?)a.Vulnerabilite.ScoreReel)
            .Max() ?? 0m;

        var vm = new SocDashboardViewModel
        {
            NbAlertesNouvelles = alertes.Count(a => a.StatutAlerte.Code == codeNouvelle),
            NbAlertesEnCours = alertes.Count(a => a.StatutAlerte.Code == codeEnCours),
            NbAlertesResolues = alertes.Count(a => a.StatutAlerte.Code == codeResolue),
            NbFauxPositifs = alertes.Count(a => a.StatutAlerte.Code == codeFauxPositif),
            ScoreMaxActif = scoreMaxActif
        };

        return View(vm);
    }
}

```

---
## File: `DevSecOpsSaaS\Areas\Soc\Views\_ViewImports.cshtml`
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers

```

---
## File: `DevSecOpsSaaS\Areas\Soc\Views\_ViewStart.cshtml`
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}


```

---
## File: `DevSecOpsSaaS\Areas\Soc\Views\Alertes\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Soc.SocAlertesListeViewModel
@{
    ViewData["Title"] = "Alertes SOC";
    var idResolue = Model.StatutsDisponibles.FirstOrDefault(s => s.Text.Contains("Resolue", StringComparison.OrdinalIgnoreCase))?.Value;
    var idFauxPositif = Model.StatutsDisponibles.FirstOrDefault(s => s.Text.Contains("Faux positif", StringComparison.OrdinalIgnoreCase))?.Value;
}

<div class="page-heading">
    <h1>File des alertes SOC</h1>
    <p>Prenez en charge les alertes critiques et consignez vos decisions de resolution ou de faux positif.</p>
</div>

@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form asp-action="Index" method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label" for="statutAlerteId">Filtrer par statut d'alerte</label>
                <select id="statutAlerteId" name="statutAlerteId" asp-items="Model.StatutsDisponibles" class="form-select">
                    <option value="">Tous les statuts</option>
                </select>
            </div>
            <div class="col-md-3 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a asp-action="Index" class="btn-ghost-enterprise">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Alerte &amp; Faille</th>
                        <th>Projet</th>
                        <th>Score reel</th>
                        <th>Statut</th>
                        <th>Prise en charge / Cloture</th>
                        <th>Traitement</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach (var a in Model.Alertes)
                    {
                        <tr>
                            <td>
                                <div class="fw-medium">#@a.AlerteId &middot; @a.CveId</div>
                                <div class="text-dim small">@a.TitreVulnerabilite (<code>@a.Package</code>)</div>
                                @if (!string.IsNullOrWhiteSpace(a.Commentaire))
                                {
                                    <div class="text-subtle small mt-1">Note : @a.Commentaire</div>
                                }
                            </td>
                            <td>
                                <div>@a.ProjetNom</div>
                                <div class="text-subtle small">@(a.ProjetExposeInternet ? "Expose Internet" : "Interne") &middot; Notif : @(a.NotificationEnvoyee ? "Oui" : "Non")</div>
                            </td>
                            <td class="fw-semibold">@a.ScoreReel.ToString("0.00")</td>
                            <td>@a.StatutLibelle</td>
                            <td class="small text-dim">
                                <div>Creation : @a.DateCreation.ToString("dd/MM HH:mm")</div>
                                @if (a.DatePriseEnCharge.HasValue)
                                {
                                    <div>Prise en charge : @a.DatePriseEnCharge.Value.ToString("dd/MM HH:mm")</div>
                                }
                                @if (a.DateCloture.HasValue)
                                {
                                    <div>Cloture : @a.DateCloture.Value.ToString("dd/MM HH:mm")</div>
                                }
                                @if (!string.IsNullOrWhiteSpace(a.AnalysteAssigneNom))
                                {
                                    <div class="text-subtle">Analyste : @a.AnalysteAssigneNom</div>
                                }
                            </td>
                            <td style="min-width: 260px;">
                                @if (a.StatutCode == "Nouvelle")
                                {
                                    <form asp-action="PrendreEnCharge" method="post" class="d-flex flex-column gap-2">
                                        <input type="hidden" name="alerteId" value="@a.AlerteId" />
                                        <input type="text" name="commentaire" class="form-control form-control-sm" placeholder="Note de prise en charge..." />
                                        <button type="submit" class="btn-primary-enterprise">Prendre en charge</button>
                                    </form>
                                }
                                else if (a.StatutCode == "EnCours")
                                {
                                    <form asp-action="Cloturer" method="post" class="d-flex flex-column gap-2">
                                        <input type="hidden" name="AlerteId" value="@a.AlerteId" />
                                        <select name="NouveauStatutAlerteId" class="form-select form-select-sm" required>
                                            @if (!string.IsNullOrEmpty(idResolue))
                                            {
                                                <option value="@idResolue">Resolue</option>
                                            }
                                            @if (!string.IsNullOrEmpty(idFauxPositif))
                                            {
                                                <option value="@idFauxPositif">Faux positif</option>
                                            }
                                        </select>
                                        <input type="text" name="Commentaire" class="form-control form-control-sm" placeholder="Justification de cloture..." required />
                                        <button type="submit" class="btn-primary-enterprise">Cloturer l'alerte</button>
                                    </form>
                                }
                                else
                                {
                                    <span class="text-subtle small">Cloturee</span>
                                }
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Areas\Soc\Views\Dashboard\Index.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Soc.SocDashboardViewModel
@{
    ViewData["Title"] = "Operations SOC";
}

<div class="page-heading">
    <h1>Vue d'ensemble SOC</h1>
    <p>Supervision des alertes declenchees au-dessus du seuil de risque de l'organisation.</p>
</div>

<div class="row g-3 mb-4">
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes nouvelles</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesNouvelles</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">En cours d'investigation</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesEnCours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes resolues</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesResolues</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Score reel max actif</div>
                <div class="fs-3 fw-semibold">@Model.ScoreMaxActif.ToString("0.00")</div>
            </div>
        </div>
    </div>
</div>

<a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Alertes" asp-action="Index">Ouvrir la file des alertes</a>

```

---
## File: `DevSecOpsSaaS\Controllers\CompteController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Compte;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

public class CompteController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly JwtService _jwtService;
    private readonly InvitationService _invitationService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public CompteController(
        DevSecOpsContext dbContext,
        JwtService jwtService,
        InvitationService invitationService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _jwtService = jwtService;
        _invitationService = invitationService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult Connexion(string? returnUrl = null)
    {
        if (_contexteOrganisation.EstAuthentifieHumain)
        {
            return RedirigerSelonRole(_contexteOrganisation.Role);
        }

        return View(new ConnexionViewModel { ReturnUrl = returnUrl });
    }

    [HttpPost]
    [AllowAnonymous]
    public async Task<IActionResult> Connexion(ConnexionViewModel model, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
        {
            return View(model);
        }

        string emailNormalise = model.Email.Trim().ToLowerInvariant();

        var utilisateur = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.Email.ToLower() == emailNormalise, cancellationToken);

        bool motDePasseValide = utilisateur is not null
            && utilisateur.EstActif
            && !string.IsNullOrWhiteSpace(utilisateur.MotDePasseHash)
            && utilisateur.MotDePasseHash.StartsWith("$2")
            && BCrypt.Net.BCrypt.Verify(model.MotDePasse, utilisateur.MotDePasseHash);

        if (!motDePasseValide || utilisateur is null)
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "CONNEXION_ECHOUEE",
                emailNormalise,
                "Tentative de connexion echouee (identifiants invalides ou compte desactive).",
                utilisateur?.OrganisationId,
                utilisateur?.UtilisateurId,
                emailNormalise,
                cancellationToken: cancellationToken);

            ModelState.AddModelError(string.Empty, "Identifiants invalides ou compte desactive.");
            return View(model);
        }

        DeposerCookieJwt(utilisateur, utilisateur.Role.Code);

        await _auditService.EnregistrerAsync(
            "AUTHENTIFICATION",
            "CONNEXION_REUSSIE",
            $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
            $"Role : {utilisateur.Role.Libelle}",
            utilisateur.OrganisationId,
            utilisateur.UtilisateurId,
            $"{utilisateur.Prenom} {utilisateur.Nom}",
            cancellationToken: cancellationToken);

        if (!string.IsNullOrWhiteSpace(model.ReturnUrl) && Url.IsLocalUrl(model.ReturnUrl))
        {
            return LocalRedirect(model.ReturnUrl);
        }

        Enum.TryParse<RoleCode>(utilisateur.Role.Code, ignoreCase: true, out RoleCode roleEnum);
        return RedirigerSelonRole(roleEnum);
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult InscriptionOrganisation()
    {
        TempData["Info"] = "La creation d'organisation est reservee au proprietaire de la plateforme SaaS. Demandez un lien d'activation via le Portail Owner.";
        return RedirectToAction(nameof(Connexion));
    }

    [HttpPost]
    [AllowAnonymous]
    public IActionResult InscriptionOrganisation(
        InscriptionOrganisationViewModel model,
        CancellationToken cancellationToken)
    {
        return Forbid();
    }

    [HttpGet]
    [AllowAnonymous]
    public async Task<IActionResult> AccepterInvitation(string? jeton, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(jeton))
        {
            return BadRequest("Jeton d'invitation manquant.");
        }

        var invitation = await _invitationService.ObtenirInvitationValideAsync(jeton, cancellationToken);
        if (invitation is null)
        {
            ViewBag.ErreurInvitation = "Ce lien d'invitation est invalide, expire ou a deja ete utilise.";
            return View(new AccepterInvitationViewModel { Jeton = jeton });
        }

        var vm = new AccepterInvitationViewModel
        {
            Jeton = invitation.Jeton,
            Email = invitation.Email,
            NomOrganisation = invitation.Organisation.Nom,
            LibelleRole = invitation.Role.Libelle
        };

        return View(vm);
    }

    [HttpPost]
    [AllowAnonymous]
    public async Task<IActionResult> AccepterInvitation(
        AccepterInvitationViewModel model,
        CancellationToken cancellationToken)
    {
        var invitation = await _invitationService.ObtenirInvitationValideAsync(model.Jeton, cancellationToken);
        if (invitation is null)
        {
            ViewBag.ErreurInvitation = "Ce lien d'invitation est invalide, expire ou a deja ete utilise.";
            return View(model);
        }

        model.Email = invitation.Email;
        model.NomOrganisation = invitation.Organisation.Nom;
        model.LibelleRole = invitation.Role.Libelle;

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        try
        {
            var (utilisateur, codeRole) = await _invitationService.AccepterInvitationAsync(model, cancellationToken);
            DeposerCookieJwt(utilisateur, codeRole);

            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "INVITATION_ACCEPTEE",
                $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
                $"Compte active avec le role {invitation.Role.Libelle}",
                utilisateur.OrganisationId,
                utilisateur.UtilisateurId,
                $"{utilisateur.Prenom} {utilisateur.Nom}",
                cancellationToken: cancellationToken);

            TempData["Succes"] = $"Bienvenue dans {invitation.Organisation.Nom} !";
            Enum.TryParse<RoleCode>(codeRole, ignoreCase: true, out RoleCode roleEnum);
            return RedirigerSelonRole(roleEnum);
        }
        catch (InvalidOperationException ex)
        {
            ModelState.AddModelError(string.Empty, ex.Message);
            return View(model);
        }
    }

    [HttpPost]
    public async Task<IActionResult> Deconnexion(CancellationToken cancellationToken)
    {
        if (_contexteOrganisation.EstAuthentifieHumain)
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "DECONNEXION",
                $"Utilisateur #{_contexteOrganisation.UtilisateurId}",
                $"Role : {_contexteOrganisation.Role}",
                cancellationToken: cancellationToken);
        }

        Response.Cookies.Delete(_jwtService.NomCookie, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = Request.IsHttps
        });

        return RedirectToAction(nameof(Connexion));
    }

    [HttpGet]
    [AllowAnonymous]
    public IActionResult AccesRefuse()
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return View();
    }

    private void DeposerCookieJwt(Utilisateur utilisateur, string codeRole)
    {
        string jwt = _jwtService.GenererJeton(utilisateur, codeRole);

        Response.Cookies.Append(_jwtService.NomCookie, jwt, new CookieOptions
        {
            HttpOnly = true,
            Secure = Request.IsHttps,
            SameSite = SameSiteMode.Strict,
            Expires = DateTimeOffset.UtcNow.AddMinutes(_jwtService.DureeMinutes)
        });
    }

    private IActionResult RedirigerSelonRole(RoleCode? role) => role switch
    {
        RoleCode.Admin => RedirectToAction("Index", "Dashboard", new { area = "Admin" }),
        RoleCode.Developpeur => RedirectToAction("Index", "Dashboard", new { area = "Dev" }),
        RoleCode.AnalysteSOC => RedirectToAction("Index", "Dashboard", new { area = "Soc" }),
        _ => RedirectToAction("Index", "Home")
    };
}

```

---
## File: `DevSecOpsSaaS\Controllers\HomeController.cs`
```csharp
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Controllers;

public class HomeController : Controller
{
    public IActionResult Index()
    {
        return View();
    }

    public IActionResult Privacy()
    {
        return View();
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}


```

---
## File: `DevSecOpsSaaS\Controllers\ProfilController.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Profil;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[Authorize]
public class ProfilController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;

    public ProfilController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        var vm = new ProfilViewModel
        {
            Email = utilisateur.Email,
            NomOrganisation = utilisateur.Organisation.Nom,
            LibelleRole = utilisateur.Role.Libelle,
            DateCreation = utilisateur.DateCreation,
            Prenom = utilisateur.Prenom,
            Nom = utilisateur.Nom,
            Telephone = utilisateur.Telephone
        };

        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> MettreAJour(ProfilViewModel model, CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        model.Email = utilisateur.Email;
        model.NomOrganisation = utilisateur.Organisation.Nom;
        model.LibelleRole = utilisateur.Role.Libelle;
        model.DateCreation = utilisateur.DateCreation;

        if (!ModelState.IsValid)
        {
            return View("Index", model);
        }

        utilisateur.Prenom = model.Prenom.Trim();
        utilisateur.Nom = model.Nom.Trim();
        utilisateur.Telephone = string.IsNullOrWhiteSpace(model.Telephone) ? null : model.Telephone.Trim();

        await _dbContext.SaveChangesAsync(cancellationToken);
        TempData["Succes"] = "Profil mis a jour avec succes.";
        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public IActionResult ChangerMotDePasse()
    {
        return View(new ChangerMotDePasseViewModel());
    }

    [HttpPost]
    public async Task<IActionResult> ChangerMotDePasse(
        ChangerMotDePasseViewModel model,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        if (!utilisateur.MotDePasseHash.StartsWith("$2")
            || !BCrypt.Net.BCrypt.Verify(model.MotDePasseActuel, utilisateur.MotDePasseHash))
        {
            ModelState.AddModelError(nameof(model.MotDePasseActuel), "Le mot de passe actuel est incorrect.");
            return View(model);
        }

        utilisateur.MotDePasseHash = BCrypt.Net.BCrypt.HashPassword(model.NouveauMotDePasse);
        await _dbContext.SaveChangesAsync(cancellationToken);

        TempData["Succes"] = "Mot de passe modifie avec succes.";
        return RedirectToAction(nameof(Index));
    }
}

```

---
## File: `DevSecOpsSaaS\Controllers\RapportsController.cs`
```csharp
using DevSecOpsSaaS.DTOs;
using DevSecOpsSaaS.Security;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Route("api/[controller]")]
[Authorize(AuthenticationSchemes = ApiKeyAuthenticationOptions.SchemeName)]
public class RapportsController : ControllerBase
{
    private readonly RapportService _rapportService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly ILogger<RapportsController> _logger;

    public RapportsController(
        RapportService rapportService,
        ContexteOrganisation contexteOrganisation,
        ILogger<RapportsController> logger)
    {
        _rapportService = rapportService;
        _contexteOrganisation = contexteOrganisation;
        _logger = logger;
    }

    [HttpPost]
    [ProducesResponseType(typeof(RapportResultatDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ValidationProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> PostRapport(
        [FromBody] RapportDto? rapport,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.ProjetIdPipeline.HasValue
            || !_contexteOrganisation.ClePipelineId.HasValue
            || !_contexteOrganisation.OrganisationId.HasValue)
        {
            return Unauthorized(new
            {
                message = "Authentification pipeline invalide : contexte projet ou organisation manquant."
            });
        }

        if (rapport is null || !ModelState.IsValid)
        {
            return BadRequest(ModelState);
        }

        try
        {
            RapportResultatDto resultat = await _rapportService.IngererRapportAsync(
                _contexteOrganisation.ProjetIdPipeline.Value,
                _contexteOrganisation.ClePipelineId.Value,
                rapport,
                cancellationToken);

            _logger.LogInformation(
                "Rapport ingere : AnalyseId={AnalyseId}, ProjetId={ProjetId}, OrgId={OrgId}, ScoreMax={ScoreMax}, Bloquant={Bloquant}",
                resultat.AnalyseId,
                resultat.ProjetId,
                _contexteOrganisation.OrganisationId.Value,
                resultat.ScoreMax,
                resultat.Bloquant);

            return StatusCode(StatusCodes.Status201Created, resultat);
        }
        catch (KeyNotFoundException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
        catch (UnauthorizedAccessException ex)
        {
            return Unauthorized(new { message = ex.Message });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
    }
}

```

---
## File: `DevSecOpsSaaS\Controllers\SaasOwnerController.cs`
```csharp
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[AllowAnonymous]
public class SaasOwnerController : Controller
{
    private const string OwnerCookieName = "saas_owner_session";
    private readonly DevSecOpsContext _dbContext;
    private readonly IConfiguration _configuration;
    private readonly AuditService _auditService;

    public SaasOwnerController(
        DevSecOpsContext dbContext,
        IConfiguration configuration,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _configuration = configuration;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        if (!EstProprietaireAuthentifie())
        {
            return View("ConnexionOwner", new OwnerLoginViewModel());
        }

        var vm = await ConstruireDashboardAsync(new ProvisionnerOrganisationViewModel(), cancellationToken);
        return View(vm);
    }

    [HttpGet]
    public async Task<IActionResult> Historique(
        string? categorie = null,
        string? recherche = null,
        CancellationToken cancellationToken = default)
    {
        if (!EstProprietaireAuthentifie())
        {
            return RedirectToAction(nameof(Index));
        }

        var query = _dbContext.JournalAudits
            .IgnoreQueryFilters()
            .Include(j => j.Organisation)
            .AsQueryable();

        if (!string.IsNullOrWhiteSpace(categorie))
        {
            query = query.Where(j => j.Categorie == categorie);
        }

        if (!string.IsNullOrWhiteSpace(recherche))
        {
            string terme = recherche.Trim().ToLower();
            query = query.Where(j =>
                j.ActeurNom.ToLower().Contains(terme) ||
                j.Cible.ToLower().Contains(terme) ||
                j.Action.ToLower().Contains(terme) ||
                (j.Details != null && j.Details.ToLower().Contains(terme)));
        }

        var entrees = await query
            .OrderByDescending(j => j.DateAction)
            .Take(200)
            .ToListAsync(cancellationToken);

        ViewBag.CategorieFiltre = categorie;
        ViewBag.RechercheFiltre = recherche;
        return View(entrees);
    }

    [HttpPost]
    public async Task<IActionResult> ConnexionOwner(OwnerLoginViewModel model, CancellationToken cancellationToken)
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
        {
            ModelState.AddModelError(string.Empty, "SaasOwner:MasterKey n'est pas configure dans user-secrets.");
            return View(model);
        }

        if (!ModelState.IsValid || !ComparerTempsConstant(model.MasterKey.Trim(), masterKey))
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "OWNER_LOGIN_ECHOUE",
                "Portail SaaS Owner",
                "Tentative d'authentification avec cle maitre invalide.",
                null,
                null,
                "Inconnu",
                cancellationToken: cancellationToken);

            ModelState.AddModelError(string.Empty, "Cle maitre proprietaire invalide.");
            return View(model);
        }

        Response.Cookies.Append(OwnerCookieName, CalculerSignatureOwner(masterKey), new CookieOptions
        {
            HttpOnly = true,
            Secure = Request.IsHttps,
            SameSite = SameSiteMode.Strict,
            Expires = DateTimeOffset.UtcNow.AddHours(4)
        });

        await _auditService.EnregistrerAsync(
            "AUTHENTIFICATION",
            "OWNER_LOGIN_REUSSI",
            "Portail SaaS Owner",
            "Connexion authentifiee via MasterKey.",
            null,
            null,
            "SaaS Owner",
            cancellationToken: cancellationToken);

        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public IActionResult DeconnexionOwner()
    {
        Response.Cookies.Delete(OwnerCookieName);
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> ProvisionnerOrganisation(
        [Bind(Prefix = "NouveauTenant")] ProvisionnerOrganisationViewModel nouveauTenant,
        CancellationToken cancellationToken)
    {
        if (!EstProprietaireAuthentifie())
        {
            return RedirectToAction(nameof(Index));
        }

        if (!ModelState.IsValid)
        {
            var vmInvalide = await ConstruireDashboardAsync(nouveauTenant, cancellationToken);
            return View("Index", vmInvalide);
        }

        string nomOrg = nouveauTenant.NomOrganisation.Trim();
        string emailAdmin = nouveauTenant.EmailAdmin.Trim().ToLowerInvariant();

        bool orgExiste = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .AnyAsync(o => o.Nom.ToLower() == nomOrg.ToLower(), cancellationToken);

        if (orgExiste)
        {
            ModelState.AddModelError(string.Empty, "Une organisation porte deja ce nom.");
            var vmErreur = await ConstruireDashboardAsync(nouveauTenant, cancellationToken);
            return View("Index", vmErreur);
        }

        bool emailExiste = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(u => u.Email.ToLower() == emailAdmin, cancellationToken);

        if (emailExiste)
        {
            ModelState.AddModelError(string.Empty, "Cet email est deja associe a un compte existant.");
            var vmErreur = await ConstruireDashboardAsync(nouveauTenant, cancellationToken);
            return View("Index", vmErreur);
        }

        string codeAdmin = RoleCode.Admin.ToString();
        var roleAdmin = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .FirstAsync(r => r.Code == codeAdmin, cancellationToken);

        int inviteParId = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .Where(u => u.RoleId == roleAdmin.RoleId)
            .OrderBy(u => u.UtilisateurId)
            .Select(u => u.UtilisateurId)
            .FirstOrDefaultAsync(cancellationToken);

        if (inviteParId == 0)
        {
            ModelState.AddModelError(string.Empty, "Aucun compte Admin de reference n'existe encore en base pour l'emission d'invitation.");
            var vmErreur = await ConstruireDashboardAsync(nouveauTenant, cancellationToken);
            return View("Index", vmErreur);
        }

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);

        try
        {
            var organisation = new Organisation
            {
                Nom = nomOrg,
                DateCreation = DateTime.UtcNow
            };
            _dbContext.Organisations.Add(organisation);
            await _dbContext.SaveChangesAsync(cancellationToken);

            _dbContext.ParametreScorings.Add(new ParametreScoring
            {
                OrganisationId = organisation.OrganisationId,
                FacteurFaible = 1.00m,
                FacteurMoyenne = 1.50m,
                FacteurHaute = 2.00m,
                FacteurCritique = 2.50m,
                FacteurInternet = 1.50m,
                FacteurInterne = 1.00m,
                SeuilAlerte = 8.00m,
                TelegramChatId = null
            });

            string jetonUnique = $"inv_org_{Guid.NewGuid():N}";
            var invitationAdmin = new Invitation
            {
                Email = emailAdmin,
                RoleId = roleAdmin.RoleId,
                Jeton = jetonUnique,
                DateExpiration = DateTime.UtcNow.AddDays(7),
                EstUtilisee = false,
                OrganisationId = organisation.OrganisationId,
                InviteParId = inviteParId
            };
            _dbContext.Invitations.Add(invitationAdmin);

            await _dbContext.SaveChangesAsync(cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "TENANT_PROVISIONNE",
                organisation.Nom,
                $"Invitation Admin generee pour {emailAdmin}",
                organisation.OrganisationId,
                null,
                "SaaS Owner",
                cancellationToken: cancellationToken);

            await transaction.CommitAsync(cancellationToken);

            string lienActivation = Url.Action(
                "AccepterInvitation",
                "Compte",
                new { area = "", jeton = jetonUnique },
                Request.Scheme) ?? $"/Compte/AccepterInvitation?jeton={jetonUnique}";

            TempData["LienActivationTenant"] = lienActivation;
            TempData["Succes"] = $"Organisation '{organisation.Nom}' provisionnee. Transmettez le lien d'activation unique a {emailAdmin}.";
            return RedirectToAction(nameof(Index));
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }

    private async Task<SaasOwnerDashboardViewModel> ConstruireDashboardAsync(
        ProvisionnerOrganisationViewModel form,
        CancellationToken cancellationToken)
    {
        DateTime maintenant = DateTime.UtcNow;
        DateTime ilYa24h = maintenant.AddHours(-24);
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();

        var orgs = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .Include(o => o.Utilisateurs)
            .Include(o => o.Projets)
                .ThenInclude(p => p.ClePipelines)
            .Include(o => o.Projets)
                .ThenInclude(p => p.Vulnerabilites)
                    .ThenInclude(v => v.StatutVulnerabilite)
            .Include(o => o.Invitations)
            .Include(o => o.ParametreScoring)
            .OrderByDescending(o => o.OrganisationId)
            .Select(o => new TenantSummaryItem
            {
                OrganisationId = o.OrganisationId,
                Nom = o.Nom,
                DateCreation = o.DateCreation,
                NbUtilisateurs = o.Utilisateurs.Count,
                NbProjets = o.Projets.Count,
                NbClesActives = o.Projets.SelectMany(p => p.ClePipelines).Count(c => !c.EstRevoquee),
                NbVulnerabilitesOuvertes = o.Projets.SelectMany(p => p.Vulnerabilites)
                    .Count(v => v.StatutVulnerabilite.Code == codeOuverte),
                SeuilAlerte = o.ParametreScoring != null ? o.ParametreScoring.SeuilAlerte : 8.00m,
                TelegramConfigure = o.ParametreScoring != null && !string.IsNullOrWhiteSpace(o.ParametreScoring.TelegramChatId),
                InvitationAdminEnAttente = o.Invitations
                    .Where(i => !i.EstUtilisee && i.DateExpiration > maintenant)
                    .Select(i => i.Jeton)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        int analyses24h = await _dbContext.Analyses
            .IgnoreQueryFilters()
            .CountAsync(a => a.DateAnalyse >= ilYa24h, cancellationToken);

        return new SaasOwnerDashboardViewModel
        {
            TotalOrganisations = orgs.Count,
            TotalUtilisateurs = orgs.Sum(o => o.NbUtilisateurs),
            TotalProjets = orgs.Sum(o => o.NbProjets),
            TotalInvitationsEnAttente = orgs.Count(o => !string.IsNullOrEmpty(o.InvitationAdminEnAttente)),
            TotalAnalyses24h = analyses24h,
            Organisations = orgs,
            NouveauTenant = form
        };
    }

    private bool EstProprietaireAuthentifie()
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
        {
            return false;
        }

        if (!Request.Cookies.TryGetValue(OwnerCookieName, out string? cookieVal) || string.IsNullOrWhiteSpace(cookieVal))
        {
            return false;
        }

        return ComparerTempsConstant(cookieVal, CalculerSignatureOwner(masterKey));
    }

    private static string CalculerSignatureOwner(string masterKey)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"DevSecOpsSaaS.Owner::{masterKey}"));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool ComparerTempsConstant(string a, string b)
    {
        byte[] ba = Encoding.UTF8.GetBytes(a);
        byte[] bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    public class OwnerLoginViewModel
    {
        [Required(ErrorMessage = "La cle maitre est obligatoire.")]
        [DataType(DataType.Password)]
        [Display(Name = "Cle maitre SaaS Owner")]
        public string MasterKey { get; set; } = string.Empty;
    }

    public class ProvisionnerOrganisationViewModel
    {
        [Required(ErrorMessage = "Le nom de l'organisation est obligatoire.")]
        [StringLength(150)]
        [Display(Name = "Nom de l'organisation cliente")]
        public string NomOrganisation { get; set; } = string.Empty;

        [Required(ErrorMessage = "L'adresse email du premier Admin est obligatoire.")]
        [EmailAddress(ErrorMessage = "Adresse email invalide.")]
        [StringLength(180)]
        [Display(Name = "Email du premier Administrateur")]
        public string EmailAdmin { get; set; } = string.Empty;
    }

    public class TenantSummaryItem
    {
        public int OrganisationId { get; set; }
        public string Nom { get; set; } = string.Empty;
        public DateTime DateCreation { get; set; }
        public int NbUtilisateurs { get; set; }
        public int NbProjets { get; set; }
        public int NbClesActives { get; set; }
        public int NbVulnerabilitesOuvertes { get; set; }
        public decimal SeuilAlerte { get; set; }
        public bool TelegramConfigure { get; set; }
        public string? InvitationAdminEnAttente { get; set; }
    }

    public class SaasOwnerDashboardViewModel
    {
        public int TotalOrganisations { get; set; }
        public int TotalUtilisateurs { get; set; }
        public int TotalProjets { get; set; }
        public int TotalInvitationsEnAttente { get; set; }
        public int TotalAnalyses24h { get; set; }
        public List<TenantSummaryItem> Organisations { get; set; } = new();
        public ProvisionnerOrganisationViewModel NouveauTenant { get; set; } = new();
    }
}

```

---
## File: `DevSecOpsSaaS\Data\DevSecOpsContext.cs`
```csharp
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Services;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Data;

public partial class DevSecOpsContext : DbContext
{
    private readonly ContexteOrganisation? _contexte;

    public DevSecOpsContext(
        DbContextOptions<DevSecOpsContext> options,
        ContexteOrganisation contexte)
        : base(options)
    {
        _contexte = contexte;
    }

    public virtual DbSet<Alerte> Alertes { get; set; } = null!;
    public virtual DbSet<Analyse> Analyses { get; set; } = null!;
    public virtual DbSet<ClePipeline> ClePipelines { get; set; } = null!;
    public virtual DbSet<Invitation> Invitations { get; set; } = null!;
    public virtual DbSet<JournalAudit> JournalAudits { get; set; } = null!;
    public virtual DbSet<NiveauCriticite> NiveauCriticites { get; set; } = null!;
    public virtual DbSet<NiveauGravite> NiveauGravites { get; set; } = null!;
    public virtual DbSet<Organisation> Organisations { get; set; } = null!;
    public virtual DbSet<ParametreScoring> ParametreScorings { get; set; } = null!;
    public virtual DbSet<Projet> Projets { get; set; } = null!;
    public virtual DbSet<RoleUtilisateur> RoleUtilisateurs { get; set; } = null!;
    public virtual DbSet<StatutAlerte> StatutAlertes { get; set; } = null!;
    public virtual DbSet<StatutVulnerabilite> StatutVulnerabilites { get; set; } = null!;
    public virtual DbSet<Utilisateur> Utilisateurs { get; set; } = null!;
    public virtual DbSet<Vulnerabilite> Vulnerabilites { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Organisation>(entity =>
        {
            entity.ToTable("Organisation");
            entity.HasKey(e => e.OrganisationId);
        });

        modelBuilder.Entity<RoleUtilisateur>(entity =>
        {
            entity.ToTable("RoleUtilisateur");
            entity.HasKey(e => e.RoleId);
        });

        modelBuilder.Entity<NiveauCriticite>(entity =>
        {
            entity.ToTable("NiveauCriticite");
            entity.HasKey(e => e.CriticiteId);
        });

        modelBuilder.Entity<NiveauGravite>(entity =>
        {
            entity.ToTable("NiveauGravite");
            entity.HasKey(e => e.GraviteId);
        });

        modelBuilder.Entity<StatutVulnerabilite>(entity =>
        {
            entity.ToTable("StatutVulnerabilite");
            entity.HasKey(e => e.StatutVulnerabiliteId);
        });

        modelBuilder.Entity<StatutAlerte>(entity =>
        {
            entity.ToTable("StatutAlerte");
            entity.HasKey(e => e.StatutAlerteId);
        });

        modelBuilder.Entity<Utilisateur>(entity =>
        {
            entity.ToTable("Utilisateur");
            entity.HasKey(e => e.UtilisateurId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Invitation>(entity =>
        {
            entity.ToTable("Invitation");
            entity.HasKey(e => e.InvitationId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<JournalAudit>(entity =>
        {
            entity.ToTable("JournalAudit");
            entity.HasKey(e => e.JournalAuditId);

            entity.Property(e => e.ActeurNom).HasMaxLength(150);
            entity.Property(e => e.Categorie).HasMaxLength(50);
            entity.Property(e => e.Action).HasMaxLength(100);
            entity.Property(e => e.Cible).HasMaxLength(200);
            entity.Property(e => e.Details).HasMaxLength(1000);

            entity.HasOne(e => e.Organisation)
                .WithMany()
                .HasForeignKey(e => e.OrganisationId)
                .OnDelete(DeleteBehavior.NoAction);

            entity.HasOne(e => e.Utilisateur)
                .WithMany()
                .HasForeignKey(e => e.UtilisateurId)
                .OnDelete(DeleteBehavior.NoAction);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Projet>(entity =>
        {
            entity.ToTable("Projet");
            entity.HasKey(e => e.ProjetId);

            entity.HasMany(d => d.Utilisateurs)
                .WithMany(p => p.Projets)
                .UsingEntity<Dictionary<string, object>>(
                    "ProjetUtilisateur",
                    r => r.HasOne<Utilisateur>().WithMany().HasForeignKey("UtilisateurId"),
                    l => l.HasOne<Projet>().WithMany().HasForeignKey("ProjetId"),
                    j =>
                    {
                        j.HasKey("ProjetId", "UtilisateurId");
                        j.ToTable("ProjetUtilisateur");
                    });

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<ParametreScoring>(entity =>
        {
            entity.ToTable("ParametreScoring");
            entity.HasKey(e => e.ParametreScoringId);

            entity.Property(e => e.FacteurFaible).HasPrecision(5, 2);
            entity.Property(e => e.FacteurMoyenne).HasPrecision(5, 2);
            entity.Property(e => e.FacteurHaute).HasPrecision(5, 2);
            entity.Property(e => e.FacteurCritique).HasPrecision(5, 2);
            entity.Property(e => e.FacteurInternet).HasPrecision(5, 2);
            entity.Property(e => e.FacteurInterne).HasPrecision(5, 2);
            entity.Property(e => e.SeuilAlerte).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<ClePipeline>(entity =>
        {
            entity.ToTable("ClePipeline");
            entity.HasKey(e => e.ClePipelineId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Analyse>(entity =>
        {
            entity.ToTable("Analyse");
            entity.HasKey(e => e.AnalyseId);

            entity.Property(e => e.ScoreMax).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Vulnerabilite>(entity =>
        {
            entity.ToTable("Vulnerabilite");
            entity.HasKey(e => e.VulnerabiliteId);

            entity.Property(e => e.ScoreBrut).HasPrecision(5, 2);
            entity.Property(e => e.ScoreReel).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Alerte>(entity =>
        {
            entity.ToTable("Alerte");
            entity.HasKey(e => e.AlerteId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Vulnerabilite.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        ValiderIsolationMultiTenant();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override int SaveChanges()
    {
        ValiderIsolationMultiTenant();
        return base.SaveChanges();
    }

    private void ValiderIsolationMultiTenant()
    {
        int orgId = _contexte?.OrganisationIdCourante ?? 0;
        if (orgId <= 0)
        {
            return;
        }

        foreach (var entry in ChangeTracker.Entries())
        {
            if (entry.State is EntityState.Added or EntityState.Modified)
            {
                switch (entry.Entity)
                {
                    case Utilisateur u when u.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Utilisateur.");
                    case Invitation i when i.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Invitation.");
                    case Projet p when p.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Projet.");
                    case ParametreScoring ps when ps.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur ParametreScoring.");
                    case JournalAudit ja when ja.OrganisationId.HasValue && ja.OrganisationId.Value != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur JournalAudit.");
                }
            }
        }
    }
}

```

---
## File: `DevSecOpsSaaS\Data\DevSecOpsContext.Partial.cs`
```csharp
using System.Linq;
using DevSecOpsSaaS.Models;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Data;

public partial class DevSecOpsContext
{
    public int? OrganisationIdCourante { get; set; }

    public int? UtilisateurIdCourant { get; set; }

    public bool FiltrerParAffectationDeveloppeur { get; set; }

    public void AppliquerFiltresMultiTenant(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Organisation>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || e.OrganisationId == OrganisationIdCourante.Value);

        modelBuilder.Entity<ParametreScoring>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || e.OrganisationId == OrganisationIdCourante.Value);

        modelBuilder.Entity<Utilisateur>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || e.OrganisationId == OrganisationIdCourante.Value);

        modelBuilder.Entity<Invitation>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || e.OrganisationId == OrganisationIdCourante.Value);

        modelBuilder.Entity<Projet>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || (e.OrganisationId == OrganisationIdCourante.Value
                                  && (!FiltrerParAffectationDeveloppeur
                                      || !UtilisateurIdCourant.HasValue
                                      || e.Utilisateurs.Any(u => u.UtilisateurId == UtilisateurIdCourant.Value))));

        modelBuilder.Entity<ClePipeline>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || (e.Projet.OrganisationId == OrganisationIdCourante.Value
                                  && (!FiltrerParAffectationDeveloppeur
                                      || !UtilisateurIdCourant.HasValue
                                      || e.Projet.Utilisateurs.Any(u => u.UtilisateurId == UtilisateurIdCourant.Value))));

        modelBuilder.Entity<Analyse>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || (e.Projet.OrganisationId == OrganisationIdCourante.Value
                                  && (!FiltrerParAffectationDeveloppeur
                                      || !UtilisateurIdCourant.HasValue
                                      || e.Projet.Utilisateurs.Any(u => u.UtilisateurId == UtilisateurIdCourant.Value))));

        modelBuilder.Entity<Vulnerabilite>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || (e.Projet.OrganisationId == OrganisationIdCourante.Value
                                  && (!FiltrerParAffectationDeveloppeur
                                      || !UtilisateurIdCourant.HasValue
                                      || e.Projet.Utilisateurs.Any(u => u.UtilisateurId == UtilisateurIdCourant.Value))));

        modelBuilder.Entity<Alerte>()
            .HasQueryFilter(e => !OrganisationIdCourante.HasValue
                              || (e.Vulnerabilite.Projet.OrganisationId == OrganisationIdCourante.Value
                                  && (!FiltrerParAffectationDeveloppeur
                                      || !UtilisateurIdCourant.HasValue
                                      || e.Vulnerabilite.Projet.Utilisateurs.Any(u => u.UtilisateurId == UtilisateurIdCourant.Value))));
    }
}

```

---
## File: `DevSecOpsSaaS\Database\01_CreateSchema.sql`
```sql
USE [master];
GO
IF DB_ID(N'DevSecOpsDB') IS NOT NULL
BEGIN
    ALTER DATABASE [DevSecOpsDB] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE [DevSecOpsDB];
END
GO
CREATE DATABASE [DevSecOpsDB];
GO
USE [DevSecOpsDB];
GO

CREATE TABLE [dbo].[RoleUtilisateur] (
    [RoleId]  INT           IDENTITY(1,1) NOT NULL,
    [Code]    NVARCHAR(50)  NOT NULL,
    [Libelle] NVARCHAR(100) NOT NULL,
    CONSTRAINT [PK_RoleUtilisateur] PRIMARY KEY CLUSTERED ([RoleId] ASC),
    CONSTRAINT [UQ_RoleUtilisateur_Code] UNIQUE NONCLUSTERED ([Code] ASC)
);

CREATE TABLE [dbo].[NiveauCriticite] (
    [CriticiteId] INT           IDENTITY(1,1) NOT NULL,
    [Code]        NVARCHAR(50)  NOT NULL,
    [Libelle]     NVARCHAR(100) NOT NULL,
    CONSTRAINT [PK_NiveauCriticite] PRIMARY KEY CLUSTERED ([CriticiteId] ASC),
    CONSTRAINT [UQ_NiveauCriticite_Code] UNIQUE NONCLUSTERED ([Code] ASC)
);

CREATE TABLE [dbo].[NiveauGravite] (
    [GraviteId] INT           IDENTITY(1,1) NOT NULL,
    [Code]      NVARCHAR(50)  NOT NULL,
    [Libelle]   NVARCHAR(100) NOT NULL,
    CONSTRAINT [PK_NiveauGravite] PRIMARY KEY CLUSTERED ([GraviteId] ASC),
    CONSTRAINT [UQ_NiveauGravite_Code] UNIQUE NONCLUSTERED ([Code] ASC)
);

CREATE TABLE [dbo].[StatutVulnerabilite] (
    [StatutVulnerabiliteId] INT           IDENTITY(1,1) NOT NULL,
    [Code]                  NVARCHAR(50)  NOT NULL,
    [Libelle]               NVARCHAR(100) NOT NULL,
    CONSTRAINT [PK_StatutVulnerabilite] PRIMARY KEY CLUSTERED ([StatutVulnerabiliteId] ASC),
    CONSTRAINT [UQ_StatutVulnerabilite_Code] UNIQUE NONCLUSTERED ([Code] ASC)
);

CREATE TABLE [dbo].[StatutAlerte] (
    [StatutAlerteId] INT           IDENTITY(1,1) NOT NULL,
    [Code]            NVARCHAR(50)  NOT NULL,
    [Libelle]         NVARCHAR(100) NOT NULL,
    CONSTRAINT [PK_StatutAlerte] PRIMARY KEY CLUSTERED ([StatutAlerteId] ASC),
    CONSTRAINT [UQ_StatutAlerte_Code] UNIQUE NONCLUSTERED ([Code] ASC)
);

CREATE TABLE [dbo].[Organisation] (
    [OrganisationId] INT           IDENTITY(1,1) NOT NULL,
    [Nom]            NVARCHAR(150) NOT NULL,
    [DateCreation]   DATETIME2(7)  NOT NULL CONSTRAINT [DF_Organisation_DateCreation] DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT [PK_Organisation] PRIMARY KEY CLUSTERED ([OrganisationId] ASC),
    CONSTRAINT [UQ_Organisation_Nom] UNIQUE NONCLUSTERED ([Nom] ASC)
);

CREATE TABLE [dbo].[ParametreScoring] (
    [ParametreScoringId] INT           IDENTITY(1,1) NOT NULL,
    [OrganisationId]     INT           NOT NULL,
    [FacteurFaible]      DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurFaible] DEFAULT (1.00),
    [FacteurMoyenne]     DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurMoyenne] DEFAULT (1.50),
    [FacteurHaute]       DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurHaute] DEFAULT (2.00),
    [FacteurCritique]    DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurCritique] DEFAULT (2.50),
    [FacteurInternet]    DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurInternet] DEFAULT (1.50),
    [FacteurInterne]     DECIMAL(5,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_FacteurInterne] DEFAULT (1.00),
    [SeuilAlerte]        DECIMAL(6,2)  NOT NULL CONSTRAINT [DF_ParametreScoring_SeuilAlerte] DEFAULT (8.00),
    [TelegramChatId]     NVARCHAR(100) NULL,
    CONSTRAINT [PK_ParametreScoring] PRIMARY KEY CLUSTERED ([ParametreScoringId] ASC),
    CONSTRAINT [UQ_ParametreScoring_OrganisationId] UNIQUE NONCLUSTERED ([OrganisationId] ASC),
    CONSTRAINT [FK_ParametreScoring_Organisation] FOREIGN KEY ([OrganisationId])
        REFERENCES [dbo].[Organisation] ([OrganisationId])
);

CREATE TABLE [dbo].[Utilisateur] (
    [UtilisateurId]  INT           IDENTITY(1,1) NOT NULL,
    [Email]          NVARCHAR(256) NOT NULL,
    [MotDePasseHash] NVARCHAR(500) NOT NULL,
    [Nom]            NVARCHAR(100) NOT NULL,
    [Prenom]         NVARCHAR(100) NOT NULL,
    [Telephone]      NVARCHAR(30)  NULL,
    [RoleId]         INT           NOT NULL,
    [EstActif]       BIT           NOT NULL CONSTRAINT [DF_Utilisateur_EstActif] DEFAULT (1),
    [DateCreation]   DATETIME2(7)  NOT NULL CONSTRAINT [DF_Utilisateur_DateCreation] DEFAULT (SYSUTCDATETIME()),
    [OrganisationId] INT           NOT NULL,
    CONSTRAINT [PK_Utilisateur] PRIMARY KEY CLUSTERED ([UtilisateurId] ASC),
    CONSTRAINT [UQ_Utilisateur_Email] UNIQUE NONCLUSTERED ([Email] ASC),
    CONSTRAINT [FK_Utilisateur_RoleUtilisateur] FOREIGN KEY ([RoleId])
        REFERENCES [dbo].[RoleUtilisateur] ([RoleId]),
    CONSTRAINT [FK_Utilisateur_Organisation] FOREIGN KEY ([OrganisationId])
        REFERENCES [dbo].[Organisation] ([OrganisationId])
);

CREATE TABLE [dbo].[Invitation] (
    [InvitationId]   INT           IDENTITY(1,1) NOT NULL,
    [Email]          NVARCHAR(256) NOT NULL,
    [RoleId]         INT           NOT NULL,
    [Jeton]          NVARCHAR(200) NOT NULL,
    [DateExpiration] DATETIME2(7)  NOT NULL,
    [EstUtilisee]    BIT           NOT NULL CONSTRAINT [DF_Invitation_EstUtilisee] DEFAULT (0),
    [OrganisationId] INT           NOT NULL,
    [InviteParId]    INT           NOT NULL,
    CONSTRAINT [PK_Invitation] PRIMARY KEY CLUSTERED ([InvitationId] ASC),
    CONSTRAINT [UQ_Invitation_Jeton] UNIQUE NONCLUSTERED ([Jeton] ASC),
    CONSTRAINT [FK_Invitation_RoleUtilisateur] FOREIGN KEY ([RoleId])
        REFERENCES [dbo].[RoleUtilisateur] ([RoleId]),
    CONSTRAINT [FK_Invitation_Organisation] FOREIGN KEY ([OrganisationId])
        REFERENCES [dbo].[Organisation] ([OrganisationId]),
    CONSTRAINT [FK_Invitation_InvitePar] FOREIGN KEY ([InviteParId])
        REFERENCES [dbo].[Utilisateur] ([UtilisateurId])
);

CREATE TABLE [dbo].[Projet] (
    [ProjetId]       INT           IDENTITY(1,1) NOT NULL,
    [Nom]            NVARCHAR(150) NOT NULL,
    [DepotUrl]       NVARCHAR(500) NOT NULL,
    [CriticiteId]    INT           NOT NULL,
    [ExposeInternet] BIT           NOT NULL CONSTRAINT [DF_Projet_ExposeInternet] DEFAULT (0),
    [DateCreation]   DATETIME2(7)  NOT NULL CONSTRAINT [DF_Projet_DateCreation] DEFAULT (SYSUTCDATETIME()),
    [OrganisationId] INT           NOT NULL,
    CONSTRAINT [PK_Projet] PRIMARY KEY CLUSTERED ([ProjetId] ASC),
    CONSTRAINT [FK_Projet_NiveauCriticite] FOREIGN KEY ([CriticiteId])
        REFERENCES [dbo].[NiveauCriticite] ([CriticiteId]),
    CONSTRAINT [FK_Projet_Organisation] FOREIGN KEY ([OrganisationId])
        REFERENCES [dbo].[Organisation] ([OrganisationId])
);

CREATE TABLE [dbo].[ProjetUtilisateur] (
    [ProjetId]      INT NOT NULL,
    [UtilisateurId] INT NOT NULL,
    CONSTRAINT [PK_ProjetUtilisateur] PRIMARY KEY CLUSTERED ([ProjetId] ASC, [UtilisateurId] ASC),
    CONSTRAINT [FK_ProjetUtilisateur_Projet] FOREIGN KEY ([ProjetId])
        REFERENCES [dbo].[Projet] ([ProjetId]),
    CONSTRAINT [FK_ProjetUtilisateur_Utilisateur] FOREIGN KEY ([UtilisateurId])
        REFERENCES [dbo].[Utilisateur] ([UtilisateurId])
);

CREATE TABLE [dbo].[ClePipeline] (
    [ClePipelineId]     INT           IDENTITY(1,1) NOT NULL,
    [Nom]               NVARCHAR(120) NOT NULL,
    [HashCle]           NVARCHAR(256) NOT NULL,
    [Prefixe]           NVARCHAR(32)  NOT NULL,
    [EstRevoquee]       BIT           NOT NULL CONSTRAINT [DF_ClePipeline_EstRevoquee] DEFAULT (0),
    [DateCreation]      DATETIME2(7)  NOT NULL CONSTRAINT [DF_ClePipeline_DateCreation] DEFAULT (SYSUTCDATETIME()),
    [DerniereUtilisation] DATETIME2(7)  NULL,
    [ProjetId]          INT           NOT NULL,
    CONSTRAINT [PK_ClePipeline] PRIMARY KEY CLUSTERED ([ClePipelineId] ASC),
    CONSTRAINT [UQ_ClePipeline_HashCle] UNIQUE NONCLUSTERED ([HashCle] ASC),
    CONSTRAINT [FK_ClePipeline_Projet] FOREIGN KEY ([ProjetId])
        REFERENCES [dbo].[Projet] ([ProjetId])
);

CREATE TABLE [dbo].[Analyse] (
    [AnalyseId]        INT           IDENTITY(1,1) NOT NULL,
    [DateAnalyse]      DATETIME2(7)  NOT NULL CONSTRAINT [DF_Analyse_DateAnalyse] DEFAULT (SYSUTCDATETIME()),
    [Outil]            NVARCHAR(100) NOT NULL,
    [CommitSha]        NVARCHAR(100) NOT NULL,
    [Branche]          NVARCHAR(150) NOT NULL,
    [NumeroBuild]      NVARCHAR(100) NOT NULL,
    [NbVulnerabilites] INT           NOT NULL CONSTRAINT [DF_Analyse_NbVulnerabilites] DEFAULT (0),
    [ScoreMax]         DECIMAL(6,2)  NOT NULL CONSTRAINT [DF_Analyse_ScoreMax] DEFAULT (0.00),
    [ProjetId]         INT           NOT NULL,
    [ClePipelineId]    INT           NOT NULL,
    CONSTRAINT [PK_Analyse] PRIMARY KEY CLUSTERED ([AnalyseId] ASC),
    CONSTRAINT [FK_Analyse_Projet] FOREIGN KEY ([ProjetId])
        REFERENCES [dbo].[Projet] ([ProjetId]),
    CONSTRAINT [FK_Analyse_ClePipeline] FOREIGN KEY ([ClePipelineId])
        REFERENCES [dbo].[ClePipeline] ([ClePipelineId])
);

CREATE TABLE [dbo].[Vulnerabilite] (
    [VulnerabiliteId]       INT            IDENTITY(1,1) NOT NULL,
    [CveId]                 NVARCHAR(100)  NOT NULL,
    [Titre]                 NVARCHAR(250)  NOT NULL,
    [Description]           NVARCHAR(MAX)  NOT NULL,
    [Fichier]               NVARCHAR(500)  NULL,
    [Ligne]                 INT            NULL,
    [Package]               NVARCHAR(250)  NOT NULL,
    [Recommandation]        NVARCHAR(MAX)  NULL,
    [ScoreBrut]             DECIMAL(4,2)   NOT NULL,
    [ScoreReel]             DECIMAL(6,2)   NOT NULL,
    [GraviteId]             INT            NOT NULL,
    [StatutVulnerabiliteId] INT            NOT NULL,
    [DatePremiereDetection] DATETIME2(7)   NOT NULL CONSTRAINT [DF_Vulnerabilite_DatePremiereDetection] DEFAULT (SYSUTCDATETIME()),
    [DateCorrection]        DATETIME2(7)   NULL,
    [ProjetId]              INT            NOT NULL,
    [AnalyseDetecteeId]     INT            NOT NULL,
    CONSTRAINT [PK_Vulnerabilite] PRIMARY KEY CLUSTERED ([VulnerabiliteId] ASC),
    CONSTRAINT [UQ_Vulnerabilite_Projet_Cve_Package] UNIQUE NONCLUSTERED ([ProjetId] ASC, [CveId] ASC, [Package] ASC),
    CONSTRAINT [FK_Vulnerabilite_NiveauGravite] FOREIGN KEY ([GraviteId])
        REFERENCES [dbo].[NiveauGravite] ([GraviteId]),
    CONSTRAINT [FK_Vulnerabilite_StatutVulnerabilite] FOREIGN KEY ([StatutVulnerabiliteId])
        REFERENCES [dbo].[StatutVulnerabilite] ([StatutVulnerabiliteId]),
    CONSTRAINT [FK_Vulnerabilite_Projet] FOREIGN KEY ([ProjetId])
        REFERENCES [dbo].[Projet] ([ProjetId]),
    CONSTRAINT [FK_Vulnerabilite_AnalyseDetectee] FOREIGN KEY ([AnalyseDetecteeId])
        REFERENCES [dbo].[Analyse] ([AnalyseId])
);

CREATE TABLE [dbo].[Alerte] (
    [AlerteId]            INT           IDENTITY(1,1) NOT NULL,
    [StatutAlerteId]      INT           NOT NULL,
    [DateCreation]        DATETIME2(7)  NOT NULL CONSTRAINT [DF_Alerte_DateCreation] DEFAULT (SYSUTCDATETIME()),
    [DatePriseEnCharge]   DATETIME2(7)  NULL,
    [DateCloture]         DATETIME2(7)  NULL,
    [Commentaire]         NVARCHAR(MAX) NULL,
    [NotificationEnvoyee] BIT           NOT NULL CONSTRAINT [DF_Alerte_NotificationEnvoyee] DEFAULT (0),
    [VulnerabiliteId]     INT           NOT NULL,
    [PrisEnChargeParId]   INT           NULL,
    CONSTRAINT [PK_Alerte] PRIMARY KEY CLUSTERED ([AlerteId] ASC),
    CONSTRAINT [UQ_Alerte_VulnerabiliteId] UNIQUE NONCLUSTERED ([VulnerabiliteId] ASC),
    CONSTRAINT [FK_Alerte_StatutAlerte] FOREIGN KEY ([StatutAlerteId])
        REFERENCES [dbo].[StatutAlerte] ([StatutAlerteId]),
    CONSTRAINT [FK_Alerte_Vulnerabilite] FOREIGN KEY ([VulnerabiliteId])
        REFERENCES [dbo].[Vulnerabilite] ([VulnerabiliteId]),
    CONSTRAINT [FK_Alerte_PrisEnChargePar] FOREIGN KEY ([PrisEnChargeParId])
        REFERENCES [dbo].[Utilisateur] ([UtilisateurId])
);
GO


```

---
## File: `DevSecOpsSaaS\Database\02_SeedData.sql`
```sql
USE [DevSecOpsDB];
GO

INSERT INTO [dbo].[RoleUtilisateur] ([Code], [Libelle]) VALUES
    (N'Admin',       N'Administrateur Organisation'),
    (N'Developpeur', N'Developpeur'),
    (N'AnalysteSOC', N'Analyste SOC');

INSERT INTO [dbo].[NiveauCriticite] ([Code], [Libelle]) VALUES
    (N'Faible',   N'Criticite Faible'),
    (N'Moyenne',  N'Criticite Moyenne'),
    (N'Haute',    N'Criticite Haute'),
    (N'Critique', N'Criticite Critique');

INSERT INTO [dbo].[NiveauGravite] ([Code], [Libelle]) VALUES
    (N'Faible',   N'Gravite Faible'),
    (N'Moyenne',  N'Gravite Moyenne'),
    (N'Haute',    N'Gravite Haute'),
    (N'Critique', N'Gravite Critique');

INSERT INTO [dbo].[StatutVulnerabilite] ([Code], [Libelle]) VALUES
    (N'Ouverte',           N'Ouverte'),
    (N'EnCoursCorrection', N'En cours de correction'),
    (N'Corrigee',          N'Corrigee');

INSERT INTO [dbo].[StatutAlerte] ([Code], [Libelle]) VALUES
    (N'Nouvelle',    N'Nouvelle'),
    (N'EnCours',     N'En cours'),
    (N'Resolue',     N'Resolue'),
    (N'FauxPositif', N'Faux positif');

INSERT INTO [dbo].[Organisation] ([Nom]) VALUES
    (N'Atlas CyberOps'),
    (N'Maghreb CloudSec');

DECLARE @Org1 INT = (SELECT [OrganisationId] FROM [dbo].[Organisation] WHERE [Nom] = N'Atlas CyberOps');
DECLARE @Org2 INT = (SELECT [OrganisationId] FROM [dbo].[Organisation] WHERE [Nom] = N'Maghreb CloudSec');

DECLARE @RoleAdmin INT = (SELECT [RoleId] FROM [dbo].[RoleUtilisateur] WHERE [Code] = N'Admin');
DECLARE @RoleDev   INT = (SELECT [RoleId] FROM [dbo].[RoleUtilisateur] WHERE [Code] = N'Developpeur');
DECLARE @RoleSoc   INT = (SELECT [RoleId] FROM [dbo].[RoleUtilisateur] WHERE [Code] = N'AnalysteSOC');

DECLARE @CritCritique INT = (SELECT [CriticiteId] FROM [dbo].[NiveauCriticite] WHERE [Code] = N'Critique');
DECLARE @CritMoyenne  INT = (SELECT [CriticiteId] FROM [dbo].[NiveauCriticite] WHERE [Code] = N'Moyenne');
DECLARE @CritHaute    INT = (SELECT [CriticiteId] FROM [dbo].[NiveauCriticite] WHERE [Code] = N'Haute');

DECLARE @GravCritique INT = (SELECT [GraviteId] FROM [dbo].[NiveauGravite] WHERE [Code] = N'Critique');
DECLARE @GravHaute    INT = (SELECT [GraviteId] FROM [dbo].[NiveauGravite] WHERE [Code] = N'Haute');
DECLARE @GravMoyenne  INT = (SELECT [GraviteId] FROM [dbo].[NiveauGravite] WHERE [Code] = N'Moyenne');

DECLARE @StatVulnOuverte INT = (SELECT [StatutVulnerabiliteId] FROM [dbo].[StatutVulnerabilite] WHERE [Code] = N'Ouverte');
DECLARE @StatVulnEnCours INT = (SELECT [StatutVulnerabiliteId] FROM [dbo].[StatutVulnerabilite] WHERE [Code] = N'EnCoursCorrection');

DECLARE @StatAlerteNouvelle INT = (SELECT [StatutAlerteId] FROM [dbo].[StatutAlerte] WHERE [Code] = N'Nouvelle');
DECLARE @StatAlerteEnCours  INT = (SELECT [StatutAlerteId] FROM [dbo].[StatutAlerte] WHERE [Code] = N'EnCours');

INSERT INTO [dbo].[ParametreScoring] ([OrganisationId], [SeuilAlerte], [TelegramChatId]) VALUES
    (@Org1, 8.00, N'-100200300400'),
    (@Org2, 7.50, NULL);

INSERT INTO [dbo].[Utilisateur] ([Email], [MotDePasseHash], [Nom], [Prenom], [Telephone], [RoleId], [EstActif], [OrganisationId]) VALUES
    (N'admin@atlas-cyberops.ma',   N'$2a$11$DemoSeedHashAdminAtlas2026', N'Benali',     N'Youssef', N'+212600000001', @RoleAdmin, 1, @Org1),
    (N'dev1@atlas-cyberops.ma',    N'$2a$11$DemoSeedHashDev1Atlas2026',  N'El Amrani',  N'Salma',   N'+212600000002', @RoleDev,   1, @Org1),
    (N'soc@atlas-cyberops.ma',     N'$2a$11$DemoSeedHashSocAtlas2026',   N'Mansouri',   N'Nadia',   N'+212600000003', @RoleSoc,   1, @Org1),
    (N'admin@maghreb-cloudsec.ma', N'$2a$11$DemoSeedHashAdminCloud2026', N'Ouali',      N'Mehdi',   N'+212600000004', @RoleAdmin, 1, @Org2);

DECLARE @AdminOrg1 INT = (SELECT [UtilisateurId] FROM [dbo].[Utilisateur] WHERE [Email] = N'admin@atlas-cyberops.ma');
DECLARE @Dev1Org1   INT = (SELECT [UtilisateurId] FROM [dbo].[Utilisateur] WHERE [Email] = N'dev1@atlas-cyberops.ma');
DECLARE @SocOrg1    INT = (SELECT [UtilisateurId] FROM [dbo].[Utilisateur] WHERE [Email] = N'soc@atlas-cyberops.ma');

INSERT INTO [dbo].[Invitation] ([Email], [RoleId], [Jeton], [DateExpiration], [EstUtilisee], [OrganisationId], [InviteParId]) VALUES
    (N'nouveau.dev@atlas-cyberops.ma', @RoleDev, N'inv_tok_9f8e7d6c5b4a3210', DATEADD(DAY, 7, SYSUTCDATETIME()), 0, @Org1, @AdminOrg1);

INSERT INTO [dbo].[Projet] ([Nom], [DepotUrl], [CriticiteId], [ExposeInternet], [OrganisationId]) VALUES
    (N'Passerelle Paiement Core', N'https://github.com/atlas-cyberops/payment-gateway.git', @CritCritique, 1, @Org1),
    (N'Portail Interne RH',       N'https://github.com/atlas-cyberops/hr-internal.git',     @CritMoyenne,  0, @Org1),
    (N'API Client CloudSec',       N'https://github.com/maghreb-cloudsec/client-api.git',    @CritHaute,    1, @Org2);

DECLARE @ProjPaiement INT = (SELECT [ProjetId] FROM [dbo].[Projet] WHERE [Nom] = N'Passerelle Paiement Core');
DECLARE @ProjRH       INT = (SELECT [ProjetId] FROM [dbo].[Projet] WHERE [Nom] = N'Portail Interne RH');
DECLARE @ProjCloud    INT = (SELECT [ProjetId] FROM [dbo].[Projet] WHERE [Nom] = N'API Client CloudSec');

INSERT INTO [dbo].[ProjetUtilisateur] ([ProjetId], [UtilisateurId]) VALUES
    (@ProjPaiement, @Dev1Org1);

INSERT INTO [dbo].[ClePipeline] ([Nom], [HashCle], [Prefixe], [EstRevoquee], [ProjetId]) VALUES
    (N'GitHub Actions - Main',  N'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', N'dso_live_pay_', 0, @ProjPaiement),
    (N'GitLab CI - Internal',   N'8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4', N'dso_live_hr__', 0, @ProjRH),
    (N'GitHub Actions - Cloud', N'2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae', N'dso_live_cld_', 0, @ProjCloud);

DECLARE @ClePaiement INT = (SELECT [ClePipelineId] FROM [dbo].[ClePipeline] WHERE [Prefixe] = N'dso_live_pay_');
DECLARE @CleRH       INT = (SELECT [ClePipelineId] FROM [dbo].[ClePipeline] WHERE [Prefixe] = N'dso_live_hr__');
DECLARE @CleCloud    INT = (SELECT [ClePipelineId] FROM [dbo].[ClePipeline] WHERE [Prefixe] = N'dso_live_cld_');

INSERT INTO [dbo].[Analyse] ([Outil], [CommitSha], [Branche], [NumeroBuild], [NbVulnerabilites], [ScoreMax], [ProjetId], [ClePipelineId]) VALUES
    (N'Trivy',   N'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678', N'main',    N'build-1042', 2, 9.80, @ProjPaiement, @ClePaiement),
    (N'Semgrep', N'9876543210fedcba0987654321fedcba09876543', N'develop', N'build-218',  1, 5.40, @ProjRH,       @CleRH),
    (N'Trivy',   N'11223344556677889900aabbccddeeff00112233', N'main',    N'build-509',  1, 8.60, @ProjCloud,    @CleCloud);

DECLARE @AnaPaiement INT = (SELECT [AnalyseId] FROM [dbo].[Analyse] WHERE [NumeroBuild] = N'build-1042');
DECLARE @AnaRH       INT = (SELECT [AnalyseId] FROM [dbo].[Analyse] WHERE [NumeroBuild] = N'build-218');
DECLARE @AnaCloud    INT = (SELECT [AnalyseId] FROM [dbo].[Analyse] WHERE [NumeroBuild] = N'build-509');

INSERT INTO [dbo].[Vulnerabilite] ([CveId], [Titre], [Description], [Fichier], [Ligne], [Package], [Recommandation], [ScoreBrut], [ScoreReel], [GraviteId], [StatutVulnerabiliteId], [ProjetId], [AnalyseDetecteeId]) VALUES
    (N'CVE-2024-3094',  N'XZ Utils Backdoor',       N'Version compromise de xz-utils.',        N'Dockerfile',              14, N'xz-utils@5.6.1',      N'Mettre a jour >= 5.6.2.', 9.80, 9.80, @GravCritique, @StatVulnOuverte, @ProjPaiement, @AnaPaiement),
    (N'CVE-2024-21626', N'Echappement conteneur runc',N'Fuite de descripteur vers l hote.',     N'Dockerfile',              3,  N'runc@1.1.11',         N'Mettre a jour >= 1.1.12.', 8.60, 8.60, @GravHaute,    @StatVulnEnCours, @ProjPaiement, @AnaPaiement),
    (N'CWE-89-01',      N'Concatenation SQL',         N'Requete SQL potentiellement non param.',N'Services/ReportService.cs',88, N'System.Data.SqlClient', N'Utiliser EF Core.',         5.40, 5.40, @GravMoyenne,  @StatVulnOuverte, @ProjRH,       @AnaRH),
    (N'CVE-2025-1001',  N'Deserialisation SDK',       N'Entree non validee dans le SDK.',       N'src/deserializer.go',     42, N'pkg/codec@1.4.0',     N'Mettre a jour >= 1.4.2.', 8.60, 8.60, @GravHaute,    @StatVulnOuverte, @ProjCloud,    @AnaCloud);

DECLARE @Vuln1 INT = (SELECT [VulnerabiliteId] FROM [dbo].[Vulnerabilite] WHERE [CveId] = N'CVE-2024-3094' AND [ProjetId] = @ProjPaiement);
DECLARE @Vuln2 INT = (SELECT [VulnerabiliteId] FROM [dbo].[Vulnerabilite] WHERE [CveId] = N'CVE-2024-21626' AND [ProjetId] = @ProjPaiement);
DECLARE @Vuln4 INT = (SELECT [VulnerabiliteId] FROM [dbo].[Vulnerabilite] WHERE [CveId] = N'CVE-2025-1001' AND [ProjetId] = @ProjCloud);

INSERT INTO [dbo].[Alerte] ([StatutAlerteId], [DatePriseEnCharge], [Commentaire], [NotificationEnvoyee], [VulnerabiliteId], [PrisEnChargeParId]) VALUES
    (@StatAlerteNouvelle, NULL,               N'Alerte critique sur passerelle exposee.', 1, @Vuln1, NULL),
    (@StatAlerteEnCours,  SYSUTCDATETIME(), N'Investigation runc en cours.',             1, @Vuln2, @SocOrg1),
    (@StatAlerteNouvelle, NULL,               N'Alerte haute criticite CloudSec.',          0, @Vuln4, NULL);
GO


```

---
## File: `DevSecOpsSaaS\DevSecOpsSaaS.csproj`
```xml
<Project Sdk="Microsoft.NET.Sdk.Web">

  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <UserSecretsId>7518b2e2-bea9-43d8-8760-f934497b6686</UserSecretsId>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="BCrypt.Net-Next" Version="4.*" />
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="10.*" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.Design" Version="10.*" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="10.*" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.Tools" Version="10.*" />
    <PackageReference Include="Swashbuckle.AspNetCore" Version="11.0.1" />
    <PackageReference Include="System.Text.Json" Version="8.0.0" />
  </ItemGroup>

</Project>


```

---
## File: `DevSecOpsSaaS\DTOs\RapportDto.cs`
```csharp
using System.ComponentModel.DataAnnotations;

namespace DevSecOpsSaaS.DTOs;

public class RapportDto
{
    [Required(ErrorMessage = "Le nom de l'outil d'analyse est obligatoire.")]
    [StringLength(100)]
    public string Outil { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le hash du commit est obligatoire.")]
    [StringLength(100)]
    public string CommitSha { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom de la branche est obligatoire.")]
    [StringLength(150)]
    public string Branche { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le numero de build est obligatoire.")]
    [StringLength(100)]
    public string NumeroBuild { get; set; } = string.Empty;

    [Required(ErrorMessage = "La liste des vulnerabilites est obligatoire (peut etre vide).")]
    public List<VulnerabiliteItemDto> Vulnerabilites { get; set; } = new();
}

public class VulnerabiliteItemDto
{
    [Required(ErrorMessage = "L'identifiant CVE/CWE est obligatoire.")]
    [StringLength(100)]
    public string CveId { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le titre est obligatoire.")]
    [StringLength(250)]
    public string Titre { get; set; } = string.Empty;

    [Required(ErrorMessage = "La description est obligatoire.")]
    public string Description { get; set; } = string.Empty;

    [StringLength(500)]
    public string? Fichier { get; set; }

    [Range(1, int.MaxValue, ErrorMessage = "Le numero de ligne doit etre positif.")]
    public int? Ligne { get; set; }

    [Required(ErrorMessage = "Le nom du package est obligatoire.")]
    [StringLength(250)]
    public string Package { get; set; } = string.Empty;

    public string? Recommandation { get; set; }

    [Range(0.0, 10.0, ErrorMessage = "Le score brut CVSS doit etre compris entre 0 et 10.")]
    public decimal ScoreBrut { get; set; }

    [Required(ErrorMessage = "Le code de gravite est obligatoire (Faible, Moyenne, Haute, Critique).")]
    [StringLength(50)]
    public string Gravite { get; set; } = string.Empty;
}

public class RapportResultatDto
{
    public int AnalyseId { get; set; }
    public int ProjetId { get; set; }
    public string ProjetNom { get; set; } = string.Empty;
    public int NbVulnerabilitesDetectees { get; set; }
    public int NbNouvellesVulnerabilites { get; set; }
    public int NbVulnerabilitesCorrigeesAuto { get; set; }
    public int NbAlertesGenerees { get; set; }
    public decimal ScoreMax { get; set; }
    public bool Bloquant { get; set; }
}

```

---
## File: `DevSecOpsSaaS\Migrations\20261205102850_InitialCreate.cs`
```csharp
using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "NiveauCriticite",
                columns: table => new
                {
                    CriticiteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NiveauCriticite", x => x.CriticiteId);
                });

            migrationBuilder.CreateTable(
                name: "NiveauGravite",
                columns: table => new
                {
                    GraviteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NiveauGravite", x => x.GraviteId);
                });

            migrationBuilder.CreateTable(
                name: "Organisation",
                columns: table => new
                {
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Organisation", x => x.OrganisationId);
                });

            migrationBuilder.CreateTable(
                name: "RoleUtilisateur",
                columns: table => new
                {
                    RoleId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RoleUtilisateur", x => x.RoleId);
                });

            migrationBuilder.CreateTable(
                name: "StatutAlerte",
                columns: table => new
                {
                    StatutAlerteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_StatutAlerte", x => x.StatutAlerteId);
                });

            migrationBuilder.CreateTable(
                name: "StatutVulnerabilite",
                columns: table => new
                {
                    StatutVulnerabiliteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_StatutVulnerabilite", x => x.StatutVulnerabiliteId);
                });

            migrationBuilder.CreateTable(
                name: "ParametreScoring",
                columns: table => new
                {
                    ParametreScoringId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    OrganisationId = table.Column<int>(type: "int", nullable: false),
                    FacteurFaible = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurMoyenne = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurHaute = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurCritique = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurInternet = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurInterne = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    SeuilAlerte = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    TelegramChatId = table.Column<string>(type: "nvarchar(max)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ParametreScoring", x => x.ParametreScoringId);
                    table.ForeignKey(
                        name: "FK_ParametreScoring_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Projet",
                columns: table => new
                {
                    ProjetId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DepotUrl = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    CriticiteId = table.Column<int>(type: "int", nullable: false),
                    ExposeInternet = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Projet", x => x.ProjetId);
                    table.ForeignKey(
                        name: "FK_Projet_NiveauCriticite_CriticiteId",
                        column: x => x.CriticiteId,
                        principalTable: "NiveauCriticite",
                        principalColumn: "CriticiteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Projet_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Utilisateur",
                columns: table => new
                {
                    UtilisateurId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Email = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    MotDePasseHash = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Prenom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Telephone = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    RoleId = table.Column<int>(type: "int", nullable: false),
                    EstActif = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Utilisateur", x => x.UtilisateurId);
                    table.ForeignKey(
                        name: "FK_Utilisateur_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Utilisateur_RoleUtilisateur_RoleId",
                        column: x => x.RoleId,
                        principalTable: "RoleUtilisateur",
                        principalColumn: "RoleId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ClePipeline",
                columns: table => new
                {
                    ClePipelineId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    HashCle = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Prefixe = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    EstRevoquee = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DerniereUtilisation = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ClePipeline", x => x.ClePipelineId);
                    table.ForeignKey(
                        name: "FK_ClePipeline_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Invitation",
                columns: table => new
                {
                    InvitationId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Email = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    RoleId = table.Column<int>(type: "int", nullable: false),
                    Jeton = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DateExpiration = table.Column<DateTime>(type: "datetime2", nullable: false),
                    EstUtilisee = table.Column<bool>(type: "bit", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false),
                    InviteParId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Invitation", x => x.InvitationId);
                    table.ForeignKey(
                        name: "FK_Invitation_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Invitation_RoleUtilisateur_RoleId",
                        column: x => x.RoleId,
                        principalTable: "RoleUtilisateur",
                        principalColumn: "RoleId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Invitation_Utilisateur_InviteParId",
                        column: x => x.InviteParId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ProjetUtilisateur",
                columns: table => new
                {
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    UtilisateurId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProjetUtilisateur", x => new { x.ProjetId, x.UtilisateurId });
                    table.ForeignKey(
                        name: "FK_ProjetUtilisateur_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ProjetUtilisateur_Utilisateur_UtilisateurId",
                        column: x => x.UtilisateurId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Analyse",
                columns: table => new
                {
                    AnalyseId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    DateAnalyse = table.Column<DateTime>(type: "datetime2", nullable: false),
                    Outil = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    CommitSha = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Branche = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    NumeroBuild = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    NbVulnerabilites = table.Column<int>(type: "int", nullable: false),
                    ScoreMax = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    ClePipelineId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Analyse", x => x.AnalyseId);
                    table.ForeignKey(
                        name: "FK_Analyse_ClePipeline_ClePipelineId",
                        column: x => x.ClePipelineId,
                        principalTable: "ClePipeline",
                        principalColumn: "ClePipelineId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Analyse_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Vulnerabilite",
                columns: table => new
                {
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    CveId = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Titre = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Description = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Fichier = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    Ligne = table.Column<int>(type: "int", nullable: true),
                    Package = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Recommandation = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    ScoreBrut = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    ScoreReel = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    GraviteId = table.Column<int>(type: "int", nullable: false),
                    StatutVulnerabiliteId = table.Column<int>(type: "int", nullable: false),
                    DatePremiereDetection = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DateCorrection = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    AnalyseDetecteeId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Vulnerabilite", x => x.VulnerabiliteId);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_Analyse_AnalyseDetecteeId",
                        column: x => x.AnalyseDetecteeId,
                        principalTable: "Analyse",
                        principalColumn: "AnalyseId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_NiveauGravite_GraviteId",
                        column: x => x.GraviteId,
                        principalTable: "NiveauGravite",
                        principalColumn: "GraviteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_StatutVulnerabilite_StatutVulnerabiliteId",
                        column: x => x.StatutVulnerabiliteId,
                        principalTable: "StatutVulnerabilite",
                        principalColumn: "StatutVulnerabiliteId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Alerte",
                columns: table => new
                {
                    AlerteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    StatutAlerteId = table.Column<int>(type: "int", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DatePriseEnCharge = table.Column<DateTime>(type: "datetime2", nullable: true),
                    DateCloture = table.Column<DateTime>(type: "datetime2", nullable: true),
                    Commentaire = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    NotificationEnvoyee = table.Column<bool>(type: "bit", nullable: false),
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: false),
                    PrisEnChargeParId = table.Column<int>(type: "int", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Alerte", x => x.AlerteId);
                    table.ForeignKey(
                        name: "FK_Alerte_StatutAlerte_StatutAlerteId",
                        column: x => x.StatutAlerteId,
                        principalTable: "StatutAlerte",
                        principalColumn: "StatutAlerteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Alerte_Utilisateur_PrisEnChargeParId",
                        column: x => x.PrisEnChargeParId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId");
                    table.ForeignKey(
                        name: "FK_Alerte_Vulnerabilite_VulnerabiliteId",
                        column: x => x.VulnerabiliteId,
                        principalTable: "Vulnerabilite",
                        principalColumn: "VulnerabiliteId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_PrisEnChargeParId",
                table: "Alerte",
                column: "PrisEnChargeParId");

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_StatutAlerteId",
                table: "Alerte",
                column: "StatutAlerteId");

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_VulnerabiliteId",
                table: "Alerte",
                column: "VulnerabiliteId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Analyse_ClePipelineId",
                table: "Analyse",
                column: "ClePipelineId");

            migrationBuilder.CreateIndex(
                name: "IX_Analyse_ProjetId",
                table: "Analyse",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_ClePipeline_ProjetId",
                table: "ClePipeline",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_InviteParId",
                table: "Invitation",
                column: "InviteParId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_OrganisationId",
                table: "Invitation",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_RoleId",
                table: "Invitation",
                column: "RoleId");

            migrationBuilder.CreateIndex(
                name: "IX_ParametreScoring_OrganisationId",
                table: "ParametreScoring",
                column: "OrganisationId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Projet_CriticiteId",
                table: "Projet",
                column: "CriticiteId");

            migrationBuilder.CreateIndex(
                name: "IX_Projet_OrganisationId",
                table: "Projet",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_ProjetUtilisateur_UtilisateurId",
                table: "ProjetUtilisateur",
                column: "UtilisateurId");

            migrationBuilder.CreateIndex(
                name: "IX_Utilisateur_OrganisationId",
                table: "Utilisateur",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_Utilisateur_RoleId",
                table: "Utilisateur",
                column: "RoleId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_AnalyseDetecteeId",
                table: "Vulnerabilite",
                column: "AnalyseDetecteeId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_GraviteId",
                table: "Vulnerabilite",
                column: "GraviteId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_ProjetId",
                table: "Vulnerabilite",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_StatutVulnerabiliteId",
                table: "Vulnerabilite",
                column: "StatutVulnerabiliteId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "Alerte");

            migrationBuilder.DropTable(
                name: "Invitation");

            migrationBuilder.DropTable(
                name: "ParametreScoring");

            migrationBuilder.DropTable(
                name: "ProjetUtilisateur");

            migrationBuilder.DropTable(
                name: "StatutAlerte");

            migrationBuilder.DropTable(
                name: "Vulnerabilite");

            migrationBuilder.DropTable(
                name: "Utilisateur");

            migrationBuilder.DropTable(
                name: "Analyse");

            migrationBuilder.DropTable(
                name: "NiveauGravite");

            migrationBuilder.DropTable(
                name: "StatutVulnerabilite");

            migrationBuilder.DropTable(
                name: "RoleUtilisateur");

            migrationBuilder.DropTable(
                name: "ClePipeline");

            migrationBuilder.DropTable(
                name: "Projet");

            migrationBuilder.DropTable(
                name: "NiveauCriticite");

            migrationBuilder.DropTable(
                name: "Organisation");
        }
    }
}


```

---
## File: `DevSecOpsSaaS\Migrations\20261205102850_InitialCreate.Designer.cs`
```csharp
// <auto-generated />
using System;
using DevSecOpsSaaS.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    [DbContext(typeof(DevSecOpsContext))]
    [Migration("20261205102850_InitialCreate")]
    partial class InitialCreate
    {
        /// <inheritdoc />
        protected override void BuildTargetModel(ModelBuilder modelBuilder)
        {
#pragma warning disable 612, 618
            modelBuilder
                .HasAnnotation("ProductVersion", "10.0.15")
                .HasAnnotation("Relational:MaxIdentifierLength", 128);

            SqlServerModelBuilderExtensions.UseIdentityColumns(modelBuilder);

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.Property<int>("AlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AlerteId"));

                    b.Property<string>("Commentaire")
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCloture")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DatePriseEnCharge")
                        .HasColumnType("datetime2");

                    b.Property<bool>("NotificationEnvoyee")
                        .HasColumnType("bit");

                    b.Property<int?>("PrisEnChargeParId")
                        .HasColumnType("int");

                    b.Property<int>("StatutAlerteId")
                        .HasColumnType("int");

                    b.Property<int>("VulnerabiliteId")
                        .HasColumnType("int");

                    b.HasKey("AlerteId");

                    b.HasIndex("PrisEnChargeParId");

                    b.HasIndex("StatutAlerteId");

                    b.HasIndex("VulnerabiliteId")
                        .IsUnique();

                    b.ToTable("Alerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Property<int>("AnalyseId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AnalyseId"));

                    b.Property<string>("Branche")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ClePipelineId")
                        .HasColumnType("int");

                    b.Property<string>("CommitSha")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime>("DateAnalyse")
                        .HasColumnType("datetime2");

                    b.Property<int>("NbVulnerabilites")
                        .HasColumnType("int");

                    b.Property<string>("NumeroBuild")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Outil")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<decimal>("ScoreMax")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.HasKey("AnalyseId");

                    b.HasIndex("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("Analyse", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Property<int>("ClePipelineId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ClePipelineId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DerniereUtilisation")
                        .HasColumnType("datetime2");

                    b.Property<bool>("EstRevoquee")
                        .HasColumnType("bit");

                    b.Property<string>("HashCle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Prefixe")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.HasKey("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("ClePipeline", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.Property<int>("InvitationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("InvitationId"));

                    b.Property<DateTime>("DateExpiration")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstUtilisee")
                        .HasColumnType("bit");

                    b.Property<int>("InviteParId")
                        .HasColumnType("int");

                    b.Property<string>("Jeton")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.HasKey("InvitationId");

                    b.HasIndex("InviteParId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Invitation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Property<int>("CriticiteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("CriticiteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("CriticiteId");

                    b.ToTable("NiveauCriticite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Property<int>("GraviteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("GraviteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("GraviteId");

                    b.ToTable("NiveauGravite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Property<int>("OrganisationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("OrganisationId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("OrganisationId");

                    b.ToTable("Organisation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.Property<int>("ParametreScoringId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ParametreScoringId"));

                    b.Property<decimal>("FacteurCritique")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurFaible")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurHaute")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInterne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInternet")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurMoyenne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<decimal>("SeuilAlerte")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<string>("TelegramChatId")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("ParametreScoringId");

                    b.HasIndex("OrganisationId")
                        .IsUnique();

                    b.ToTable("ParametreScoring", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Property<int>("ProjetId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ProjetId"));

                    b.Property<int>("CriticiteId")
                        .HasColumnType("int");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("DepotUrl")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("ExposeInternet")
                        .HasColumnType("bit");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId");

                    b.HasIndex("CriticiteId");

                    b.HasIndex("OrganisationId");

                    b.ToTable("Projet", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Property<int>("RoleId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("RoleId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("RoleId");

                    b.ToTable("RoleUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Property<int>("StatutAlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutAlerteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutAlerteId");

                    b.ToTable("StatutAlerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Property<int>("StatutVulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutVulnerabiliteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutVulnerabiliteId");

                    b.ToTable("StatutVulnerabilite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Property<int>("UtilisateurId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("UtilisateurId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstActif")
                        .HasColumnType("bit");

                    b.Property<string>("MotDePasseHash")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<string>("Prenom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.Property<string>("Telephone")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("UtilisateurId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Utilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Property<int>("VulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("VulnerabiliteId"));

                    b.Property<int>("AnalyseDetecteeId")
                        .HasColumnType("int");

                    b.Property<string>("CveId")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCorrection")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DatePremiereDetection")
                        .HasColumnType("datetime2");

                    b.Property<string>("Description")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Fichier")
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("GraviteId")
                        .HasColumnType("int");

                    b.Property<int?>("Ligne")
                        .HasColumnType("int");

                    b.Property<string>("Package")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<string>("Recommandation")
                        .HasColumnType("nvarchar(max)");

                    b.Property<decimal>("ScoreBrut")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("ScoreReel")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("StatutVulnerabiliteId")
                        .HasColumnType("int");

                    b.Property<string>("Titre")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("VulnerabiliteId");

                    b.HasIndex("AnalyseDetecteeId");

                    b.HasIndex("GraviteId");

                    b.HasIndex("ProjetId");

                    b.HasIndex("StatutVulnerabiliteId");

                    b.ToTable("Vulnerabilite", (string)null);
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<int>("UtilisateurId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId", "UtilisateurId");

                    b.HasIndex("UtilisateurId");

                    b.ToTable("ProjetUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "PrisEnChargePar")
                        .WithMany("Alertes")
                        .HasForeignKey("PrisEnChargeParId");

                    b.HasOne("DevSecOpsSaaS.Models.StatutAlerte", "StatutAlerte")
                        .WithMany("Alertes")
                        .HasForeignKey("StatutAlerteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Vulnerabilite", "Vulnerabilite")
                        .WithOne("Alerte")
                        .HasForeignKey("DevSecOpsSaaS.Models.Alerte", "VulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("PrisEnChargePar");

                    b.Navigation("StatutAlerte");

                    b.Navigation("Vulnerabilite");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.ClePipeline", "ClePipeline")
                        .WithMany("Analyses")
                        .HasForeignKey("ClePipelineId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Analyses")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("ClePipeline");

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("ClePipelines")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "InvitePar")
                        .WithMany("Invitations")
                        .HasForeignKey("InviteParId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Invitations")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Invitations")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("InvitePar");

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithOne("ParametreScoring")
                        .HasForeignKey("DevSecOpsSaaS.Models.ParametreScoring", "OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.NiveauCriticite", "Criticite")
                        .WithMany("Projets")
                        .HasForeignKey("CriticiteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Projets")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Criticite");

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Analyse", "AnalyseDetectee")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("AnalyseDetecteeId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.NiveauGravite", "Gravite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("GraviteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.StatutVulnerabilite", "StatutVulnerabilite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("StatutVulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("AnalyseDetectee");

                    b.Navigation("Gravite");

                    b.Navigation("Projet");

                    b.Navigation("StatutVulnerabilite");
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", null)
                        .WithMany()
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", null)
                        .WithMany()
                        .HasForeignKey("UtilisateurId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Navigation("Analyses");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Navigation("Projets");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("ParametreScoring");

                    b.Navigation("Projets");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Navigation("Analyses");

                    b.Navigation("ClePipelines");

                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Navigation("Alertes");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Navigation("Alertes");

                    b.Navigation("Invitations");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Navigation("Alerte");
                });
#pragma warning restore 612, 618
        }
    }
}


```

---
## File: `DevSecOpsSaaS\Migrations\20261211165818_AddJournalAudit.cs`
```csharp
using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    /// <inheritdoc />
    public partial class AddJournalAudit : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "JournalAudit",
                columns: table => new
                {
                    JournalAuditId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    OrganisationId = table.Column<int>(type: "int", nullable: true),
                    UtilisateurId = table.Column<int>(type: "int", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: true),
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: true),
                    ActeurNom = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    Categorie = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    Action = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    Cible = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Details = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: true),
                    DateAction = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_JournalAudit", x => x.JournalAuditId);
                    table.ForeignKey(
                        name: "FK_JournalAudit_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId");
                    table.ForeignKey(
                        name: "FK_JournalAudit_Utilisateur_UtilisateurId",
                        column: x => x.UtilisateurId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId");
                });

            migrationBuilder.CreateIndex(
                name: "IX_JournalAudit_OrganisationId",
                table: "JournalAudit",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_JournalAudit_UtilisateurId",
                table: "JournalAudit",
                column: "UtilisateurId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "JournalAudit");
        }
    }
}


```

---
## File: `DevSecOpsSaaS\Migrations\20261211165818_AddJournalAudit.Designer.cs`
```csharp
// <auto-generated />
using System;
using DevSecOpsSaaS.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    [DbContext(typeof(DevSecOpsContext))]
    [Migration("20261211165818_AddJournalAudit")]
    partial class AddJournalAudit
    {
        /// <inheritdoc />
        protected override void BuildTargetModel(ModelBuilder modelBuilder)
        {
#pragma warning disable 612, 618
            modelBuilder
                .HasAnnotation("ProductVersion", "10.0.16")
                .HasAnnotation("Relational:MaxIdentifierLength", 128);

            SqlServerModelBuilderExtensions.UseIdentityColumns(modelBuilder);

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.Property<int>("AlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AlerteId"));

                    b.Property<string>("Commentaire")
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCloture")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DatePriseEnCharge")
                        .HasColumnType("datetime2");

                    b.Property<bool>("NotificationEnvoyee")
                        .HasColumnType("bit");

                    b.Property<int?>("PrisEnChargeParId")
                        .HasColumnType("int");

                    b.Property<int>("StatutAlerteId")
                        .HasColumnType("int");

                    b.Property<int>("VulnerabiliteId")
                        .HasColumnType("int");

                    b.HasKey("AlerteId");

                    b.HasIndex("PrisEnChargeParId");

                    b.HasIndex("StatutAlerteId");

                    b.HasIndex("VulnerabiliteId")
                        .IsUnique();

                    b.ToTable("Alerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Property<int>("AnalyseId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AnalyseId"));

                    b.Property<string>("Branche")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ClePipelineId")
                        .HasColumnType("int");

                    b.Property<string>("CommitSha")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime>("DateAnalyse")
                        .HasColumnType("datetime2");

                    b.Property<int>("NbVulnerabilites")
                        .HasColumnType("int");

                    b.Property<string>("NumeroBuild")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Outil")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<decimal>("ScoreMax")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.HasKey("AnalyseId");

                    b.HasIndex("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("Analyse", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Property<int>("ClePipelineId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ClePipelineId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DerniereUtilisation")
                        .HasColumnType("datetime2");

                    b.Property<bool>("EstRevoquee")
                        .HasColumnType("bit");

                    b.Property<string>("HashCle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Prefixe")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.HasKey("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("ClePipeline", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.Property<int>("InvitationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("InvitationId"));

                    b.Property<DateTime>("DateExpiration")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstUtilisee")
                        .HasColumnType("bit");

                    b.Property<int>("InviteParId")
                        .HasColumnType("int");

                    b.Property<string>("Jeton")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.HasKey("InvitationId");

                    b.HasIndex("InviteParId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Invitation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.JournalAudit", b =>
                {
                    b.Property<int>("JournalAuditId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("JournalAuditId"));

                    b.Property<string>("ActeurNom")
                        .IsRequired()
                        .HasMaxLength(150)
                        .HasColumnType("nvarchar(150)");

                    b.Property<string>("Action")
                        .IsRequired()
                        .HasMaxLength(100)
                        .HasColumnType("nvarchar(100)");

                    b.Property<string>("Categorie")
                        .IsRequired()
                        .HasMaxLength(50)
                        .HasColumnType("nvarchar(50)");

                    b.Property<string>("Cible")
                        .IsRequired()
                        .HasMaxLength(200)
                        .HasColumnType("nvarchar(200)");

                    b.Property<DateTime>("DateAction")
                        .HasColumnType("datetime2");

                    b.Property<string>("Details")
                        .HasMaxLength(1000)
                        .HasColumnType("nvarchar(1000)");

                    b.Property<int?>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<int?>("ProjetId")
                        .HasColumnType("int");

                    b.Property<int?>("UtilisateurId")
                        .HasColumnType("int");

                    b.Property<int?>("VulnerabiliteId")
                        .HasColumnType("int");

                    b.HasKey("JournalAuditId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("UtilisateurId");

                    b.ToTable("JournalAudit", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Property<int>("CriticiteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("CriticiteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("CriticiteId");

                    b.ToTable("NiveauCriticite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Property<int>("GraviteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("GraviteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("GraviteId");

                    b.ToTable("NiveauGravite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Property<int>("OrganisationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("OrganisationId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("OrganisationId");

                    b.ToTable("Organisation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.Property<int>("ParametreScoringId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ParametreScoringId"));

                    b.Property<decimal>("FacteurCritique")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurFaible")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurHaute")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInterne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInternet")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurMoyenne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<decimal>("SeuilAlerte")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<string>("TelegramChatId")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("ParametreScoringId");

                    b.HasIndex("OrganisationId")
                        .IsUnique();

                    b.ToTable("ParametreScoring", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Property<int>("ProjetId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ProjetId"));

                    b.Property<int>("CriticiteId")
                        .HasColumnType("int");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("DepotUrl")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("ExposeInternet")
                        .HasColumnType("bit");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId");

                    b.HasIndex("CriticiteId");

                    b.HasIndex("OrganisationId");

                    b.ToTable("Projet", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Property<int>("RoleId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("RoleId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("RoleId");

                    b.ToTable("RoleUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Property<int>("StatutAlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutAlerteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutAlerteId");

                    b.ToTable("StatutAlerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Property<int>("StatutVulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutVulnerabiliteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutVulnerabiliteId");

                    b.ToTable("StatutVulnerabilite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Property<int>("UtilisateurId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("UtilisateurId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstActif")
                        .HasColumnType("bit");

                    b.Property<string>("MotDePasseHash")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<string>("Prenom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.Property<string>("Telephone")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("UtilisateurId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Utilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Property<int>("VulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("VulnerabiliteId"));

                    b.Property<int>("AnalyseDetecteeId")
                        .HasColumnType("int");

                    b.Property<string>("CveId")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCorrection")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DatePremiereDetection")
                        .HasColumnType("datetime2");

                    b.Property<string>("Description")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Fichier")
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("GraviteId")
                        .HasColumnType("int");

                    b.Property<int?>("Ligne")
                        .HasColumnType("int");

                    b.Property<string>("Package")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<string>("Recommandation")
                        .HasColumnType("nvarchar(max)");

                    b.Property<decimal>("ScoreBrut")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("ScoreReel")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("StatutVulnerabiliteId")
                        .HasColumnType("int");

                    b.Property<string>("Titre")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("VulnerabiliteId");

                    b.HasIndex("AnalyseDetecteeId");

                    b.HasIndex("GraviteId");

                    b.HasIndex("ProjetId");

                    b.HasIndex("StatutVulnerabiliteId");

                    b.ToTable("Vulnerabilite", (string)null);
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<int>("UtilisateurId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId", "UtilisateurId");

                    b.HasIndex("UtilisateurId");

                    b.ToTable("ProjetUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "PrisEnChargePar")
                        .WithMany("Alertes")
                        .HasForeignKey("PrisEnChargeParId");

                    b.HasOne("DevSecOpsSaaS.Models.StatutAlerte", "StatutAlerte")
                        .WithMany("Alertes")
                        .HasForeignKey("StatutAlerteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Vulnerabilite", "Vulnerabilite")
                        .WithOne("Alerte")
                        .HasForeignKey("DevSecOpsSaaS.Models.Alerte", "VulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("PrisEnChargePar");

                    b.Navigation("StatutAlerte");

                    b.Navigation("Vulnerabilite");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.ClePipeline", "ClePipeline")
                        .WithMany("Analyses")
                        .HasForeignKey("ClePipelineId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Analyses")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("ClePipeline");

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("ClePipelines")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "InvitePar")
                        .WithMany("Invitations")
                        .HasForeignKey("InviteParId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Invitations")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Invitations")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("InvitePar");

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.JournalAudit", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany()
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.NoAction);

                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "Utilisateur")
                        .WithMany()
                        .HasForeignKey("UtilisateurId")
                        .OnDelete(DeleteBehavior.NoAction);

                    b.Navigation("Organisation");

                    b.Navigation("Utilisateur");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithOne("ParametreScoring")
                        .HasForeignKey("DevSecOpsSaaS.Models.ParametreScoring", "OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.NiveauCriticite", "Criticite")
                        .WithMany("Projets")
                        .HasForeignKey("CriticiteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Projets")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Criticite");

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Analyse", "AnalyseDetectee")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("AnalyseDetecteeId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.NiveauGravite", "Gravite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("GraviteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.StatutVulnerabilite", "StatutVulnerabilite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("StatutVulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("AnalyseDetectee");

                    b.Navigation("Gravite");

                    b.Navigation("Projet");

                    b.Navigation("StatutVulnerabilite");
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", null)
                        .WithMany()
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", null)
                        .WithMany()
                        .HasForeignKey("UtilisateurId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Navigation("Analyses");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Navigation("Projets");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("ParametreScoring");

                    b.Navigation("Projets");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Navigation("Analyses");

                    b.Navigation("ClePipelines");

                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Navigation("Alertes");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Navigation("Alertes");

                    b.Navigation("Invitations");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Navigation("Alerte");
                });
#pragma warning restore 612, 618
        }
    }
}


```

---
## File: `DevSecOpsSaaS\Migrations\DevSecOpsContextModelSnapshot.cs`
```csharp
// <auto-generated />
using System;
using DevSecOpsSaaS.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    [DbContext(typeof(DevSecOpsContext))]
    partial class DevSecOpsContextModelSnapshot : ModelSnapshot
    {
        protected override void BuildModel(ModelBuilder modelBuilder)
        {
#pragma warning disable 612, 618
            modelBuilder
                .HasAnnotation("ProductVersion", "10.0.16")
                .HasAnnotation("Relational:MaxIdentifierLength", 128);

            SqlServerModelBuilderExtensions.UseIdentityColumns(modelBuilder);

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.Property<int>("AlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AlerteId"));

                    b.Property<string>("Commentaire")
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCloture")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DatePriseEnCharge")
                        .HasColumnType("datetime2");

                    b.Property<bool>("NotificationEnvoyee")
                        .HasColumnType("bit");

                    b.Property<int?>("PrisEnChargeParId")
                        .HasColumnType("int");

                    b.Property<int>("StatutAlerteId")
                        .HasColumnType("int");

                    b.Property<int>("VulnerabiliteId")
                        .HasColumnType("int");

                    b.HasKey("AlerteId");

                    b.HasIndex("PrisEnChargeParId");

                    b.HasIndex("StatutAlerteId");

                    b.HasIndex("VulnerabiliteId")
                        .IsUnique();

                    b.ToTable("Alerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Property<int>("AnalyseId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("AnalyseId"));

                    b.Property<string>("Branche")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ClePipelineId")
                        .HasColumnType("int");

                    b.Property<string>("CommitSha")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime>("DateAnalyse")
                        .HasColumnType("datetime2");

                    b.Property<int>("NbVulnerabilites")
                        .HasColumnType("int");

                    b.Property<string>("NumeroBuild")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Outil")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<decimal>("ScoreMax")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.HasKey("AnalyseId");

                    b.HasIndex("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("Analyse", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Property<int>("ClePipelineId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ClePipelineId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<DateTime?>("DerniereUtilisation")
                        .HasColumnType("datetime2");

                    b.Property<bool>("EstRevoquee")
                        .HasColumnType("bit");

                    b.Property<string>("HashCle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Prefixe")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.HasKey("ClePipelineId");

                    b.HasIndex("ProjetId");

                    b.ToTable("ClePipeline", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.Property<int>("InvitationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("InvitationId"));

                    b.Property<DateTime>("DateExpiration")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstUtilisee")
                        .HasColumnType("bit");

                    b.Property<int>("InviteParId")
                        .HasColumnType("int");

                    b.Property<string>("Jeton")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.HasKey("InvitationId");

                    b.HasIndex("InviteParId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Invitation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.JournalAudit", b =>
                {
                    b.Property<int>("JournalAuditId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("JournalAuditId"));

                    b.Property<string>("ActeurNom")
                        .IsRequired()
                        .HasMaxLength(150)
                        .HasColumnType("nvarchar(150)");

                    b.Property<string>("Action")
                        .IsRequired()
                        .HasMaxLength(100)
                        .HasColumnType("nvarchar(100)");

                    b.Property<string>("Categorie")
                        .IsRequired()
                        .HasMaxLength(50)
                        .HasColumnType("nvarchar(50)");

                    b.Property<string>("Cible")
                        .IsRequired()
                        .HasMaxLength(200)
                        .HasColumnType("nvarchar(200)");

                    b.Property<DateTime>("DateAction")
                        .HasColumnType("datetime2");

                    b.Property<string>("Details")
                        .HasMaxLength(1000)
                        .HasColumnType("nvarchar(1000)");

                    b.Property<int?>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<int?>("ProjetId")
                        .HasColumnType("int");

                    b.Property<int?>("UtilisateurId")
                        .HasColumnType("int");

                    b.Property<int?>("VulnerabiliteId")
                        .HasColumnType("int");

                    b.HasKey("JournalAuditId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("UtilisateurId");

                    b.ToTable("JournalAudit", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Property<int>("CriticiteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("CriticiteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("CriticiteId");

                    b.ToTable("NiveauCriticite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Property<int>("GraviteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("GraviteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("GraviteId");

                    b.ToTable("NiveauGravite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Property<int>("OrganisationId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("OrganisationId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("OrganisationId");

                    b.ToTable("Organisation", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.Property<int>("ParametreScoringId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ParametreScoringId"));

                    b.Property<decimal>("FacteurCritique")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurFaible")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurHaute")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInterne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurInternet")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("FacteurMoyenne")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<decimal>("SeuilAlerte")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<string>("TelegramChatId")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("ParametreScoringId");

                    b.HasIndex("OrganisationId")
                        .IsUnique();

                    b.ToTable("ParametreScoring", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Property<int>("ProjetId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("ProjetId"));

                    b.Property<int>("CriticiteId")
                        .HasColumnType("int");

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("DepotUrl")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("ExposeInternet")
                        .HasColumnType("bit");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId");

                    b.HasIndex("CriticiteId");

                    b.HasIndex("OrganisationId");

                    b.ToTable("Projet", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Property<int>("RoleId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("RoleId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("RoleId");

                    b.ToTable("RoleUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Property<int>("StatutAlerteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutAlerteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutAlerteId");

                    b.ToTable("StatutAlerte", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Property<int>("StatutVulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("StatutVulnerabiliteId"));

                    b.Property<string>("Code")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Libelle")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("StatutVulnerabiliteId");

                    b.ToTable("StatutVulnerabilite", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Property<int>("UtilisateurId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("UtilisateurId"));

                    b.Property<DateTime>("DateCreation")
                        .HasColumnType("datetime2");

                    b.Property<string>("Email")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<bool>("EstActif")
                        .HasColumnType("bit");

                    b.Property<string>("MotDePasseHash")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Nom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("OrganisationId")
                        .HasColumnType("int");

                    b.Property<string>("Prenom")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("RoleId")
                        .HasColumnType("int");

                    b.Property<string>("Telephone")
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("UtilisateurId");

                    b.HasIndex("OrganisationId");

                    b.HasIndex("RoleId");

                    b.ToTable("Utilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Property<int>("VulnerabiliteId")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("int");

                    SqlServerPropertyBuilderExtensions.UseIdentityColumn(b.Property<int>("VulnerabiliteId"));

                    b.Property<int>("AnalyseDetecteeId")
                        .HasColumnType("int");

                    b.Property<string>("CveId")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<DateTime?>("DateCorrection")
                        .HasColumnType("datetime2");

                    b.Property<DateTime>("DatePremiereDetection")
                        .HasColumnType("datetime2");

                    b.Property<string>("Description")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<string>("Fichier")
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("GraviteId")
                        .HasColumnType("int");

                    b.Property<int?>("Ligne")
                        .HasColumnType("int");

                    b.Property<string>("Package")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<string>("Recommandation")
                        .HasColumnType("nvarchar(max)");

                    b.Property<decimal>("ScoreBrut")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<decimal>("ScoreReel")
                        .HasPrecision(5, 2)
                        .HasColumnType("decimal(5,2)");

                    b.Property<int>("StatutVulnerabiliteId")
                        .HasColumnType("int");

                    b.Property<string>("Titre")
                        .IsRequired()
                        .HasColumnType("nvarchar(max)");

                    b.HasKey("VulnerabiliteId");

                    b.HasIndex("AnalyseDetecteeId");

                    b.HasIndex("GraviteId");

                    b.HasIndex("ProjetId");

                    b.HasIndex("StatutVulnerabiliteId");

                    b.ToTable("Vulnerabilite", (string)null);
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.Property<int>("ProjetId")
                        .HasColumnType("int");

                    b.Property<int>("UtilisateurId")
                        .HasColumnType("int");

                    b.HasKey("ProjetId", "UtilisateurId");

                    b.HasIndex("UtilisateurId");

                    b.ToTable("ProjetUtilisateur", (string)null);
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Alerte", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "PrisEnChargePar")
                        .WithMany("Alertes")
                        .HasForeignKey("PrisEnChargeParId");

                    b.HasOne("DevSecOpsSaaS.Models.StatutAlerte", "StatutAlerte")
                        .WithMany("Alertes")
                        .HasForeignKey("StatutAlerteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Vulnerabilite", "Vulnerabilite")
                        .WithOne("Alerte")
                        .HasForeignKey("DevSecOpsSaaS.Models.Alerte", "VulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("PrisEnChargePar");

                    b.Navigation("StatutAlerte");

                    b.Navigation("Vulnerabilite");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.ClePipeline", "ClePipeline")
                        .WithMany("Analyses")
                        .HasForeignKey("ClePipelineId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Analyses")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("ClePipeline");

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("ClePipelines")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Projet");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Invitation", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "InvitePar")
                        .WithMany("Invitations")
                        .HasForeignKey("InviteParId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Invitations")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Invitations")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("InvitePar");

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.JournalAudit", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany()
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.NoAction);

                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", "Utilisateur")
                        .WithMany()
                        .HasForeignKey("UtilisateurId")
                        .OnDelete(DeleteBehavior.NoAction);

                    b.Navigation("Organisation");

                    b.Navigation("Utilisateur");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ParametreScoring", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithOne("ParametreScoring")
                        .HasForeignKey("DevSecOpsSaaS.Models.ParametreScoring", "OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.NiveauCriticite", "Criticite")
                        .WithMany("Projets")
                        .HasForeignKey("CriticiteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Projets")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Criticite");

                    b.Navigation("Organisation");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Organisation", "Organisation")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("OrganisationId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.RoleUtilisateur", "Role")
                        .WithMany("Utilisateurs")
                        .HasForeignKey("RoleId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("Organisation");

                    b.Navigation("Role");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Analyse", "AnalyseDetectee")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("AnalyseDetecteeId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.NiveauGravite", "Gravite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("GraviteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Projet", "Projet")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.StatutVulnerabilite", "StatutVulnerabilite")
                        .WithMany("Vulnerabilites")
                        .HasForeignKey("StatutVulnerabiliteId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.Navigation("AnalyseDetectee");

                    b.Navigation("Gravite");

                    b.Navigation("Projet");

                    b.Navigation("StatutVulnerabilite");
                });

            modelBuilder.Entity("ProjetUtilisateur", b =>
                {
                    b.HasOne("DevSecOpsSaaS.Models.Projet", null)
                        .WithMany()
                        .HasForeignKey("ProjetId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();

                    b.HasOne("DevSecOpsSaaS.Models.Utilisateur", null)
                        .WithMany()
                        .HasForeignKey("UtilisateurId")
                        .OnDelete(DeleteBehavior.Cascade)
                        .IsRequired();
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Analyse", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.ClePipeline", b =>
                {
                    b.Navigation("Analyses");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauCriticite", b =>
                {
                    b.Navigation("Projets");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.NiveauGravite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Organisation", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("ParametreScoring");

                    b.Navigation("Projets");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Projet", b =>
                {
                    b.Navigation("Analyses");

                    b.Navigation("ClePipelines");

                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.RoleUtilisateur", b =>
                {
                    b.Navigation("Invitations");

                    b.Navigation("Utilisateurs");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutAlerte", b =>
                {
                    b.Navigation("Alertes");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.StatutVulnerabilite", b =>
                {
                    b.Navigation("Vulnerabilites");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Utilisateur", b =>
                {
                    b.Navigation("Alertes");

                    b.Navigation("Invitations");
                });

            modelBuilder.Entity("DevSecOpsSaaS.Models.Vulnerabilite", b =>
                {
                    b.Navigation("Alerte");
                });
#pragma warning restore 612, 618
        }
    }
}


```

---
## File: `DevSecOpsSaaS\Models\Alerte.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Alerte
{
    public int AlerteId { get; set; }

    public int StatutAlerteId { get; set; }

    public DateTime DateCreation { get; set; }

    public DateTime? DatePriseEnCharge { get; set; }

    public DateTime? DateCloture { get; set; }

    public string? Commentaire { get; set; }

    public bool NotificationEnvoyee { get; set; }

    public int VulnerabiliteId { get; set; }

    public int? PrisEnChargeParId { get; set; }

    public virtual Utilisateur? PrisEnChargePar { get; set; }

    public virtual StatutAlerte StatutAlerte { get; set; } = null!;

    public virtual Vulnerabilite Vulnerabilite { get; set; } = null!;
}


```

---
## File: `DevSecOpsSaaS\Models\Analyse.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Analyse
{
    public int AnalyseId { get; set; }

    public DateTime DateAnalyse { get; set; }

    public string Outil { get; set; } = null!;

    public string CommitSha { get; set; } = null!;

    public string Branche { get; set; } = null!;

    public string NumeroBuild { get; set; } = null!;

    public int NbVulnerabilites { get; set; }

    public decimal ScoreMax { get; set; }

    public int ProjetId { get; set; }

    public int ClePipelineId { get; set; }

    public virtual ClePipeline ClePipeline { get; set; } = null!;

    public virtual Projet Projet { get; set; } = null!;

    public virtual ICollection<Vulnerabilite> Vulnerabilites { get; set; } = new List<Vulnerabilite>();
}


```

---
## File: `DevSecOpsSaaS\Models\ClePipeline.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class ClePipeline
{
    public int ClePipelineId { get; set; }

    public string Nom { get; set; } = null!;

    public string HashCle { get; set; } = null!;

    public string Prefixe { get; set; } = null!;

    public bool EstRevoquee { get; set; }

    public DateTime DateCreation { get; set; }

    public DateTime? DerniereUtilisation { get; set; }

    public int ProjetId { get; set; }

    public virtual ICollection<Analyse> Analyses { get; set; } = new List<Analyse>();

    public virtual Projet Projet { get; set; } = null!;
}


```

---
## File: `DevSecOpsSaaS\Models\Enums\CriticiteCode.cs`
```csharp
namespace DevSecOpsSaaS.Models.Enums;

public enum CriticiteCode
{
    Faible = 1,
    Moyenne = 2,
    Haute = 3,
    Critique = 4
}


```

---
## File: `DevSecOpsSaaS\Models\Enums\GraviteCode.cs`
```csharp
namespace DevSecOpsSaaS.Models.Enums;

public enum GraviteCode
{
    Faible = 1,
    Moyenne = 2,
    Haute = 3,
    Critique = 4
}


```

---
## File: `DevSecOpsSaaS\Models\Enums\RoleCode.cs`
```csharp
namespace DevSecOpsSaaS.Models.Enums;

public enum RoleCode
{
    Admin = 1,
    Developpeur = 2,
    AnalysteSOC = 3
}


```

---
## File: `DevSecOpsSaaS\Models\Enums\StatutAlerteCode.cs`
```csharp
namespace DevSecOpsSaaS.Models.Enums;

public enum StatutAlerteCode
{
    Nouvelle = 1,
    EnCours = 2,
    Resolue = 3,
    FauxPositif = 4
}


```

---
## File: `DevSecOpsSaaS\Models\Enums\StatutVulnerabiliteCode.cs`
```csharp
namespace DevSecOpsSaaS.Models.Enums;

public enum StatutVulnerabiliteCode
{
    Ouverte = 1,
    EnCoursCorrection = 2,
    Corrigee = 3
}


```

---
## File: `DevSecOpsSaaS\Models\ErrorViewModel.cs`
```csharp
namespace DevSecOpsSaaS.Models;

public class ErrorViewModel
{
    public string? RequestId { get; set; }

    public bool ShowRequestId => !string.IsNullOrEmpty(RequestId);
}


```

---
## File: `DevSecOpsSaaS\Models\Invitation.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Invitation
{
    public int InvitationId { get; set; }

    public string Email { get; set; } = null!;

    public int RoleId { get; set; }

    public string Jeton { get; set; } = null!;

    public DateTime DateExpiration { get; set; }

    public bool EstUtilisee { get; set; }

    public int OrganisationId { get; set; }

    public int InviteParId { get; set; }

    public virtual Utilisateur InvitePar { get; set; } = null!;

    public virtual Organisation Organisation { get; set; } = null!;

    public virtual RoleUtilisateur Role { get; set; } = null!;
}


```

---
## File: `DevSecOpsSaaS\Models\JournalAudit.cs`
```csharp
using System;

namespace DevSecOpsSaaS.Models;

public partial class JournalAudit
{
    public int JournalAuditId { get; set; }

    public int? OrganisationId { get; set; }

    public int? UtilisateurId { get; set; }

    public int? ProjetId { get; set; }

    public int? VulnerabiliteId { get; set; }

    public string ActeurNom { get; set; } = null!;

    public string Categorie { get; set; } = null!;

    public string Action { get; set; } = null!;

    public string Cible { get; set; } = null!;

    public string? Details { get; set; }

    public DateTime DateAction { get; set; }

    public virtual Organisation? Organisation { get; set; }

    public virtual Utilisateur? Utilisateur { get; set; }
}

```

---
## File: `DevSecOpsSaaS\Models\NiveauCriticite.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class NiveauCriticite
{
    public int CriticiteId { get; set; }

    public string Code { get; set; } = null!;

    public string Libelle { get; set; } = null!;

    public virtual ICollection<Projet> Projets { get; set; } = new List<Projet>();
}


```

---
## File: `DevSecOpsSaaS\Models\NiveauGravite.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class NiveauGravite
{
    public int GraviteId { get; set; }

    public string Code { get; set; } = null!;

    public string Libelle { get; set; } = null!;

    public virtual ICollection<Vulnerabilite> Vulnerabilites { get; set; } = new List<Vulnerabilite>();
}


```

---
## File: `DevSecOpsSaaS\Models\Organisation.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Organisation
{
    public int OrganisationId { get; set; }

    public string Nom { get; set; } = null!;

    public DateTime DateCreation { get; set; }

    public virtual ICollection<Invitation> Invitations { get; set; } = new List<Invitation>();

    public virtual ParametreScoring? ParametreScoring { get; set; }

    public virtual ICollection<Projet> Projets { get; set; } = new List<Projet>();

    public virtual ICollection<Utilisateur> Utilisateurs { get; set; } = new List<Utilisateur>();
}


```

---
## File: `DevSecOpsSaaS\Models\ParametreScoring.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class ParametreScoring
{
    public int ParametreScoringId { get; set; }

    public int OrganisationId { get; set; }

    public decimal FacteurFaible { get; set; }

    public decimal FacteurMoyenne { get; set; }

    public decimal FacteurHaute { get; set; }

    public decimal FacteurCritique { get; set; }

    public decimal FacteurInternet { get; set; }

    public decimal FacteurInterne { get; set; }

    public decimal SeuilAlerte { get; set; }

    public string? TelegramChatId { get; set; }

    public virtual Organisation Organisation { get; set; } = null!;
}


```

---
## File: `DevSecOpsSaaS\Models\Projet.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Projet
{
    public int ProjetId { get; set; }

    public string Nom { get; set; } = null!;

    public string DepotUrl { get; set; } = null!;

    public int CriticiteId { get; set; }

    public bool ExposeInternet { get; set; }

    public DateTime DateCreation { get; set; }

    public int OrganisationId { get; set; }

    public virtual ICollection<Analyse> Analyses { get; set; } = new List<Analyse>();

    public virtual ICollection<ClePipeline> ClePipelines { get; set; } = new List<ClePipeline>();

    public virtual NiveauCriticite Criticite { get; set; } = null!;

    public virtual Organisation Organisation { get; set; } = null!;

    public virtual ICollection<Vulnerabilite> Vulnerabilites { get; set; } = new List<Vulnerabilite>();

    public virtual ICollection<Utilisateur> Utilisateurs { get; set; } = new List<Utilisateur>();
}


```

---
## File: `DevSecOpsSaaS\Models\RoleUtilisateur.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class RoleUtilisateur
{
    public int RoleId { get; set; }

    public string Code { get; set; } = null!;

    public string Libelle { get; set; } = null!;

    public virtual ICollection<Invitation> Invitations { get; set; } = new List<Invitation>();

    public virtual ICollection<Utilisateur> Utilisateurs { get; set; } = new List<Utilisateur>();
}


```

---
## File: `DevSecOpsSaaS\Models\StatutAlerte.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class StatutAlerte
{
    public int StatutAlerteId { get; set; }

    public string Code { get; set; } = null!;

    public string Libelle { get; set; } = null!;

    public virtual ICollection<Alerte> Alertes { get; set; } = new List<Alerte>();
}


```

---
## File: `DevSecOpsSaaS\Models\StatutVulnerabilite.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class StatutVulnerabilite
{
    public int StatutVulnerabiliteId { get; set; }

    public string Code { get; set; } = null!;

    public string Libelle { get; set; } = null!;

    public virtual ICollection<Vulnerabilite> Vulnerabilites { get; set; } = new List<Vulnerabilite>();
}


```

---
## File: `DevSecOpsSaaS\Models\Utilisateur.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Utilisateur
{
    public int UtilisateurId { get; set; }

    public string Email { get; set; } = null!;

    public string MotDePasseHash { get; set; } = null!;

    public string Nom { get; set; } = null!;

    public string Prenom { get; set; } = null!;

    public string? Telephone { get; set; }

    public int RoleId { get; set; }

    public bool EstActif { get; set; }

    public DateTime DateCreation { get; set; }

    public int OrganisationId { get; set; }

    public virtual ICollection<Alerte> Alertes { get; set; } = new List<Alerte>();

    public virtual ICollection<Invitation> Invitations { get; set; } = new List<Invitation>();

    public virtual Organisation Organisation { get; set; } = null!;

    public virtual RoleUtilisateur Role { get; set; } = null!;

    public virtual ICollection<Projet> Projets { get; set; } = new List<Projet>();
}


```

---
## File: `DevSecOpsSaaS\Models\Vulnerabilite.cs`
```csharp
using System;
using System.Collections.Generic;

namespace DevSecOpsSaaS.Models;

public partial class Vulnerabilite
{
    public int VulnerabiliteId { get; set; }

    public string CveId { get; set; } = null!;

    public string Titre { get; set; } = null!;

    public string Description { get; set; } = null!;

    public string? Fichier { get; set; }

    public int? Ligne { get; set; }

    public string Package { get; set; } = null!;

    public string? Recommandation { get; set; }

    public decimal ScoreBrut { get; set; }

    public decimal ScoreReel { get; set; }

    public int GraviteId { get; set; }

    public int StatutVulnerabiliteId { get; set; }

    public DateTime DatePremiereDetection { get; set; }

    public DateTime? DateCorrection { get; set; }

    public int ProjetId { get; set; }

    public int AnalyseDetecteeId { get; set; }

    public virtual Alerte? Alerte { get; set; }

    public virtual Analyse AnalyseDetectee { get; set; } = null!;

    public virtual NiveauGravite Gravite { get; set; } = null!;

    public virtual Projet Projet { get; set; } = null!;

    public virtual StatutVulnerabilite StatutVulnerabilite { get; set; } = null!;
}


```

---
## File: `DevSecOpsSaaS\Program.cs`
```csharp
using System.Security.Claims;
using System.Text;
using System.Text.Json.Nodes;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Security;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.SwaggerGen;

var builder = WebApplication.CreateBuilder(args);

// 1. Base de donnees SQL Server + Contexte Multi-Tenant
string connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("La chaine de connexion 'DefaultConnection' est introuvable.");

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ContexteOrganisation>();

builder.Services.AddDbContext<DevSecOpsContext>((serviceProvider, options) =>
{
    options.UseSqlServer(connectionString);
});

// 2. Services metier, audit & securite
builder.Services.AddSingleton<JwtService>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddScoped<InvitationService>();
builder.Services.AddScoped<CleApiService>();
builder.Services.AddScoped<ScoringService>();
builder.Services.AddScoped<AlerteService>();
builder.Services.AddScoped<RapportService>();
builder.Services.AddHttpClient<INotificateur, TelegramNotifier>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(10);
});

// 3. Authentification : Cookie HttpOnly JWT + Cle API Pipeline CI/CD
string jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("La cle 'Jwt:Key' est introuvable dans la configuration.");
string jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "DevSecOpsSaaS";
string jwtAudience = builder.Configuration["Jwt:Audience"] ?? "DevSecOpsSaaS.Client";

var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ValidateIssuer = true,
            ValidIssuer = jwtIssuer,
            ValidateAudience = true,
            ValidAudience = jwtAudience,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
            RoleClaimType = ClaimTypes.Role
        };

        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                string? authHeader = context.Request.Headers.Authorization.FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(authHeader)
                    && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    string bearerToken = authHeader["Bearer ".Length..].Trim();
                    if (!bearerToken.StartsWith("dso_live_", StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(bearerToken))
                    {
                        context.Token = bearerToken;
                        return Task.CompletedTask;
                    }
                }

                var jwtService = context.HttpContext.RequestServices.GetRequiredService<JwtService>();
                if (context.Request.Cookies.TryGetValue(jwtService.NomCookie, out string? cookieToken)
                    && !string.IsNullOrWhiteSpace(cookieToken))
                {
                    context.Token = cookieToken;
                }

                return Task.CompletedTask;
            },

            OnTokenValidated = context =>
            {
                if (context.Principal?.Identity is ClaimsIdentity identity)
                {
                    string? rawRole = identity.FindFirst(ClaimTypes.Role)?.Value
                        ?? identity.FindFirst("role")?.Value;

                    if (!string.IsNullOrWhiteSpace(rawRole)
                        && Enum.TryParse<RoleCode>(rawRole, ignoreCase: true, out RoleCode parsedRole))
                    {
                        string canonicalRole = parsedRole.ToString();

                        var existingRoleClaims = identity.FindAll(c =>
                            c.Type == identity.RoleClaimType ||
                            c.Type == ClaimTypes.Role ||
                            c.Type == "role").ToList();

                        foreach (var claim in existingRoleClaims)
                        {
                            identity.RemoveClaim(claim);
                        }

                        identity.AddClaim(new Claim(identity.RoleClaimType, canonicalRole));
                    }
                }

                return Task.CompletedTask;
            },

            OnChallenge = context =>
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                {
                    return Task.CompletedTask;
                }

                context.HandleResponse();
                string returnUrl = Uri.EscapeDataString(
                    context.Request.Path + context.Request.QueryString);
                context.Response.Redirect($"/Compte/Connexion?returnUrl={returnUrl}");
                return Task.CompletedTask;
            },

            OnForbidden = context =>
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                {
                    return Task.CompletedTask;
                }

                context.Response.Redirect("/Compte/AccesRefuse");
                return Task.CompletedTask;
            }
        };
    })
    .AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>("ApiKey", _ => { });

builder.Services.AddAuthorization();

// 4. MVC + Protection Anti-CSRF globale + Swagger / OpenAPI (Demo Day)
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "DevSecOpsSaaS - Demo API",
        Version = "v1",
        Description = "Demonstration live : payload pre-rempli pour modifier les chiffres le jour J et tester l'ingestion."
    });

    options.DocInclusionPredicate((_, apiDesc) =>
        apiDesc.RelativePath?.StartsWith("api/", StringComparison.OrdinalIgnoreCase) == true);

    options.TagActionsBy(apiDesc =>
    {
        if (apiDesc.ActionDescriptor is ControllerActionDescriptor cad)
        {
            return cad.ControllerName switch
            {
                "Rapports" => ["1 - Ingestion CI/CD"],
                "AuditProbe" => ["2 - Verification & Sonde"],
                _ => [cad.ControllerName]
            };
        }
        return ["API"];
    });

    options.SchemaFilter<DemoRapportSchemaFilter>();

    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "API Key",
        Description = "Cle pipeline projet (ex: dso_live_4_...)"
    });

    options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
    {
        [new OpenApiSecuritySchemeReference("Bearer", document)] = []
    });
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "DevSecOpsSaaS Demo API v1");
        options.RoutePrefix = "swagger";
        options.DefaultModelsExpandDepth(-1);
    });
}
else
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "areas",
    pattern: "{area:exists}/{controller=Dashboard}/{action=Index}/{id?}");

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();

sealed class DemoRapportSchemaFilter : ISchemaFilter
{
    private const string DemoPayloadJson = """
        {
          "outil": "Trivy",
          "commitSha": "9f84c2d1e7b3a40519c8d2e6f4a1b7c9d0e2f3a4",
          "branche": "main",
          "numeroBuild": "BUILD-201",
          "vulnerabilites": [
            {
              "cveId": "CVE-2024-30105",
              "titre": "Unbounded recursion in Npgsql SSL/TLS renegotiation",
              "description": "Improper TLS renegotiation handling in Npgsql allows CPU or stack exhaustion on crafted renegotiation requests.",
              "fichier": "src/Gateway.Api/Gateway.Api.csproj",
              "ligne": 18,
              "package": "Npgsql",
              "recommandation": "Upgrade Npgsql to 8.0.3 or later",
              "scoreBrut": 7.5,
              "gravite": "Haute"
            },
            {
              "cveId": "CVE-2024-29041",
              "titre": "Information disclosure via improper cookie handling in Netty",
              "description": "Improper cookie header parsing in io.netty:netty-codec-http can expose session or header metadata under crafted requests.",
              "fichier": "infra/proxy/pom.xml",
              "ligne": 42,
              "package": "io.netty:netty-codec-http",
              "recommandation": "Upgrade io.netty:netty-codec-http to 4.1.108.Final or later",
              "scoreBrut": 6.1,
              "gravite": "Moyenne"
            },
            {
              "cveId": "SECRET-STRIPE-LIVE-001",
              "titre": "Stripe live secret key exposed in configuration template",
              "description": "A live Stripe secret API key pattern was detected in a tracked repository configuration file.",
              "fichier": "config/payments.staging.json",
              "ligne": 12,
              "package": "config/payments.staging.json",
              "recommandation": "Revoke the key in Stripe, move secrets to environment/vault variables, and scrub git history",
              "scoreBrut": 9.1,
              "gravite": "Critique"
            },
            {
              "cveId": "CWE-89-SQLI-014",
              "titre": "SQL injection from untrusted query parameter in ledger search",
              "description": "Untrusted request input is concatenated into a SQL query string without parameterization.",
              "fichier": "src/Ledger.Service/Repositories/TransactionRepository.cs",
              "ligne": 87,
              "package": "src/Ledger.Service/Repositories/TransactionRepository.cs",
              "recommandation": "Use parameterized SQL commands or Entity Framework Core LINQ queries",
              "scoreBrut": 8.6,
              "gravite": "Haute"
            }
          ]
        }
        """;

    public void Apply(IOpenApiSchema schema, SchemaFilterContext context)
    {
        if (context.Type.Name.Contains("Rapport", StringComparison.OrdinalIgnoreCase)
            && schema is OpenApiSchema concreteSchema)
        {
            concreteSchema.Example = JsonNode.Parse(DemoPayloadJson);
        }
    }
}

```

---
## File: `DevSecOpsSaaS\Properties\launchSettings.json`
```json
{
  "$schema": "https://json.schemastore.org/launchsettings.json",
  "profiles": {
    "http": {
      "commandName": "Project",
      "dotnetRunMessages": true,
      "launchBrowser": true,
      "applicationUrl": "http://localhost:5108",
      "environmentVariables": {
        "ASPNETCORE_ENVIRONMENT": "Development"
      }
    },
    "https": {
      "commandName": "Project",
      "dotnetRunMessages": true,
      "launchBrowser": true,
      "applicationUrl": "https://localhost:7263;http://localhost:5108",
      "environmentVariables": {
        "ASPNETCORE_ENVIRONMENT": "Development"
      }
    }
  }
}


```

---
## File: `DevSecOpsSaaS\Security\ApiKeyAuthenticationHandler.cs`
```csharp
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using DevSecOpsSaaS.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DevSecOpsSaaS.Security;

public class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
    public const string SchemeName = "ApiKey";
}

public class ApiKeyAuthenticationHandler : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    private readonly DevSecOpsContext _dbContext;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        DevSecOpsContext dbContext)
        : base(options, logger, encoder)
    {
        _dbContext = dbContext;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
        {
            return AuthenticateResult.Fail("En-tete Authorization manquant.");
        }

        string? headerValue = authHeaderValues.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(headerValue)
            || !headerValue.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.Fail("Format Authorization attendu : Bearer <cle_api>.");
        }

        string rawApiKey = headerValue["Bearer ".Length..].Trim();
        if (string.IsNullOrWhiteSpace(rawApiKey))
        {
            return AuthenticateResult.Fail("Cle API vide.");
        }

        string hashCle = CalculerSha256Hex(rawApiKey);

        // IgnoreQueryFilters car aucun cookie JWT humain n'est present lors d'un appel pipeline CI/CD
        var cleInfo = await _dbContext.ClePipelines
            .IgnoreQueryFilters()
            .Where(c => c.HashCle == hashCle && !c.EstRevoquee)
            .Select(c => new
            {
                c.ClePipelineId,
                c.ProjetId,
                c.Projet.OrganisationId,
                c.Projet.Nom
            })
            .FirstOrDefaultAsync(Context.RequestAborted);

        if (cleInfo is null)
        {
            return AuthenticateResult.Fail("Cle API invalide ou revoquee.");
        }

        var claims = new List<Claim>
        {
            new("clePipelineId", cleInfo.ClePipelineId.ToString()),
            new("projetId", cleInfo.ProjetId.ToString()),
            new("orgId", cleInfo.OrganisationId.ToString()),
            new("authType", ApiKeyAuthenticationOptions.SchemeName)
        };

        var identity = new ClaimsIdentity(claims, ApiKeyAuthenticationOptions.SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, ApiKeyAuthenticationOptions.SchemeName);

        return AuthenticateResult.Success(ticket);
    }

    public static string CalculerSha256Hex(string valeur)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(valeur));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

```

---
## File: `DevSecOpsSaaS\SecurityAuditTest\AuditProbeController.cs`
```csharp
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace DevSecOpsSaaS.SecurityAuditTest;

[ApiController]
[Route("api/audit-probe")]
public class AuditProbeController : ControllerBase
{
    // GITLEAKS TRIGGER: High-entropy AWS Access Key ID pattern (dummy/non-existent key)
    private const string DummyAwsAccessKey = "AKIAIOSFODNN7EXAMPLE";
    private const string DummyAwsSecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    // CODEQL TRIGGER (cs/weak-crypto): Broken MD5 hash algorithm
    [HttpGet("hash")]
    public string ComputeLegacyHash(string input)
    {
        using var md5 = MD5.Create();
        byte[] hash = md5.ComputeHash(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash);
    }

    // CODEQL TRIGGER (cs/path-injection): Unsanitized user-controlled file path read
    [HttpGet("read")]
    public IActionResult ReadAuditLog([FromQuery] string fileName)
    {
        string content = System.IO.File.ReadAllText("/var/logs/" + fileName);
        return Ok(content);
    }
}

```

---
## File: `DevSecOpsSaaS\Services\AlerteService.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public class AlerteService
{
    private readonly DevSecOpsContext _dbContext;
    private readonly INotificateur _notificateur;

    public AlerteService(DevSecOpsContext dbContext, INotificateur notificateur)
    {
        _dbContext = dbContext;
        _notificateur = notificateur;
    }

    public async Task<bool> TraiterSeuilAlerteAsync(
        Vulnerabilite vulnerabilite,
        Projet projet,
        ParametreScoring parametres,
        bool depasseSeuil,
        CancellationToken cancellationToken = default)
    {
        if (!depasseSeuil)
        {
            return false;
        }

        int statutNouvelleId = await ObtenirStatutAlerteIdAsync(StatutAlerteCode.Nouvelle, cancellationToken);

        var alerteExistante = await _dbContext.Alertes
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(a => a.VulnerabiliteId == vulnerabilite.VulnerabiliteId, cancellationToken);

        if (alerteExistante is null)
        {
            alerteExistante = new Alerte
            {
                VulnerabiliteId = vulnerabilite.VulnerabiliteId,
                StatutAlerteId = statutNouvelleId,
                DateCreation = DateTime.UtcNow,
                NotificationEnvoyee = false
            };

            _dbContext.Alertes.Add(alerteExistante);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        bool envoyee = await _notificateur.EnvoyerAlerteAsync(
            alerteExistante,
            vulnerabilite,
            projet,
            parametres.TelegramChatId,
            cancellationToken);

        if (envoyee && !alerteExistante.NotificationEnvoyee)
        {
            alerteExistante.NotificationEnvoyee = true;
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        return true;
    }

    private async Task<int> ObtenirStatutAlerteIdAsync(
        StatutAlerteCode code,
        CancellationToken cancellationToken)
    {
        string codeStr = code.ToString();
        return await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .Where(s => s.Code == codeStr)
            .Select(s => s.StatutAlerteId)
            .FirstAsync(cancellationToken);
    }
}

```

---
## File: `DevSecOpsSaaS\Services\AuditService.cs`
```csharp
using System.Security.Claims;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Services;

public class AuditService
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexte;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public AuditService(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexte,
        IHttpContextAccessor httpContextAccessor)
    {
        _dbContext = dbContext;
        _contexte = contexte;
        _httpContextAccessor = httpContextAccessor;
    }

    public async Task EnregistrerAsync(
        string categorie,
        string action,
        string cible,
        string? details = null,
        int? organisationId = null,
        int? utilisateurId = null,
        string? acteurNom = null,
        int? projetId = null,
        int? vulnerabiliteId = null,
        CancellationToken cancellationToken = default)
    {
        int? orgIdEffectif = organisationId ?? _contexte.OrganisationId;
        int? userIdEffectif = utilisateurId ?? _contexte.UtilisateurId;

        string acteurEffectif = !string.IsNullOrWhiteSpace(acteurNom)
            ? acteurNom.Trim()
            : ResoudreActeurCourant();

        var entree = new JournalAudit
        {
            OrganisationId = orgIdEffectif,
            UtilisateurId = userIdEffectif,
            ProjetId = projetId,
            VulnerabiliteId = vulnerabiliteId,
            ActeurNom = acteurEffectif.Length > 150 ? acteurEffectif[..150] : acteurEffectif,
            Categorie = categorie.Length > 50 ? categorie[..50] : categorie,
            Action = action.Length > 100 ? action[..100] : action,
            Cible = cible.Length > 200 ? cible[..200] : cible,
            Details = details is null ? null : (details.Length > 1000 ? details[..1000] : details),
            DateAction = DateTime.UtcNow
        };

        _dbContext.JournalAudits.Add(entree);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    private string ResoudreActeurCourant()
    {
        var user = _httpContextAccessor.HttpContext?.User;
        if (user?.Identity?.IsAuthenticated == true)
        {
            string? email = user.FindFirst(ClaimTypes.Email)?.Value
                ?? user.FindFirst("email")?.Value;
            if (!string.IsNullOrWhiteSpace(email))
            {
                return email;
            }

            if (_contexte.UtilisateurId.HasValue)
            {
                return $"Utilisateur #{_contexte.UtilisateurId.Value}";
            }
        }

        return "Systeme";
    }
}

```

---
## File: `DevSecOpsSaaS\Services\CleApiService.cs`
```csharp
using System.Security.Cryptography;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Security;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public record NouvelleCleApiResultat(ClePipeline CleEntite, string CleEnClair);

public class CleApiService
{
    private readonly DevSecOpsContext _dbContext;

    public CleApiService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<NouvelleCleApiResultat> GenererCleAsync(
        int projetId,
        string nom,
        CancellationToken cancellationToken = default)
    {
        var projet = await _dbContext.Projets
            .FirstOrDefaultAsync(p => p.ProjetId == projetId, cancellationToken)
            ?? throw new KeyNotFoundException("Projet introuvable dans l'organisation courante.");

        byte[] randomBytes = RandomNumberGenerator.GetBytes(24);
        string secretPart = Convert.ToHexString(randomBytes).ToLowerInvariant();
        string cleEnClair = $"dso_live_{projet.ProjetId}_{secretPart}";
        string prefixe = cleEnClair.Length >= 16 ? cleEnClair[..16] : cleEnClair;
        string hashCle = ApiKeyAuthenticationHandler.CalculerSha256Hex(cleEnClair);

        var cle = new ClePipeline
        {
            Nom = nom.Trim(),
            Prefixe = prefixe,
            HashCle = hashCle,
            EstRevoquee = false,
            DateCreation = DateTime.UtcNow,
            DerniereUtilisation = null,
            ProjetId = projet.ProjetId
        };

        _dbContext.ClePipelines.Add(cle);
        await _dbContext.SaveChangesAsync(cancellationToken);

        return new NouvelleCleApiResultat(cle, cleEnClair);
    }

    public async Task<bool> RevoquerCleAsync(
        int clePipelineId,
        CancellationToken cancellationToken = default)
    {
        var cle = await _dbContext.ClePipelines
            .FirstOrDefaultAsync(c => c.ClePipelineId == clePipelineId, cancellationToken);

        if (cle is null)
        {
            return false;
        }

        if (!cle.EstRevoquee)
        {
            cle.EstRevoquee = true;
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        return true;
    }
}

```

---
## File: `DevSecOpsSaaS\Services\ContexteOrganisation.cs`
```csharp
using System.Security.Claims;
using DevSecOpsSaaS.Models.Enums;

namespace DevSecOpsSaaS.Services;

public class ContexteOrganisation
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public ContexteOrganisation(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    private ClaimsPrincipal? User => _httpContextAccessor.HttpContext?.User;

    private string? TrouverClaim(params string[] noms)
    {
        if (User == null)
        {
            return null;
        }

        foreach (var nom in noms)
        {
            var claim = User.Claims.FirstOrDefault(c =>
                string.Equals(c.Type, nom, StringComparison.OrdinalIgnoreCase));
            if (claim != null && !string.IsNullOrWhiteSpace(claim.Value))
            {
                return claim.Value;
            }
        }

        return null;
    }

    public int? OrganisationId
    {
        get
        {
            string? val = TrouverClaim("orgId", "OrganisationId", "organisationId", "organisation_id", "org_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int OrganisationIdCourante => OrganisationId ?? 0;

    public int? UtilisateurId
    {
        get
        {
            string? val = TrouverClaim(ClaimTypes.NameIdentifier, "sub", "UtilisateurId", "utilisateurId", "utilisateur_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int? ProjetIdPipeline
    {
        get
        {
            string? val = TrouverClaim("ProjetId", "projetId", "projet_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int? ClePipelineId
    {
        get
        {
            string? val = TrouverClaim("ClePipelineId", "clePipelineId", "cle_pipeline_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public RoleCode? Role
    {
        get
        {
            string? val = TrouverClaim(ClaimTypes.Role, "role");
            return Enum.TryParse<RoleCode>(val, ignoreCase: true, out var role) ? role : null;
        }
    }

    public bool EstAuthentifieHumain =>
        User?.Identity?.IsAuthenticated == true
        && OrganisationId.HasValue
        && UtilisateurId.HasValue
        && Role.HasValue;

    public bool EstAdmin => EstAuthentifieHumain && Role == RoleCode.Admin;
    public bool EstDeveloppeur => EstAuthentifieHumain && Role == RoleCode.Developpeur;
    public bool EstAnalysteSoc => EstAuthentifieHumain && Role == RoleCode.AnalysteSOC;
}

```

---
## File: `DevSecOpsSaaS\Services\INotificateur.cs`
```csharp
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Services;

public interface INotificateur
{
    Task<bool> EnvoyerAlerteAsync(
        Alerte alerte,
        Vulnerabilite vulnerabilite,
        Projet projet,
        string? telegramChatId,
        CancellationToken cancellationToken = default);
}

```

---
## File: `DevSecOpsSaaS\Services\InvitationService.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Compte;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public class InvitationService
{
    private readonly DevSecOpsContext _dbContext;

    public InvitationService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<Invitation?> ObtenirInvitationValideAsync(
        string jeton,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jeton))
        {
            return null;
        }

        string jetonNettoye = jeton.Trim();
        DateTime maintenant = DateTime.UtcNow;

        return await _dbContext.Invitations
            .IgnoreQueryFilters()
            .Include(i => i.Organisation)
            .Include(i => i.Role)
            .FirstOrDefaultAsync(i =>
                i.Jeton == jetonNettoye
                && !i.EstUtilisee
                && i.DateExpiration > maintenant,
                cancellationToken);
    }

    public async Task<Invitation> CreerInvitationAsync(
        int organisationId,
        int inviteParUtilisateurId,
        string email,
        int roleId,
        CancellationToken cancellationToken = default)
    {
        string emailNormalise = email.Trim().ToLowerInvariant();

        bool emailDejaInscrit = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(u => u.Email.ToLower() == emailNormalise, cancellationToken);

        if (emailDejaInscrit)
        {
            throw new InvalidOperationException("Un compte existe deja avec cette adresse email.");
        }

        bool roleExiste = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(r => r.RoleId == roleId, cancellationToken);

        if (!roleExiste)
        {
            throw new ArgumentException("Le role selectionne est invalide.");
        }

        // Invalider d'eventuelles anciennes invitations non utilisees pour le meme email dans cette organisation
        var anciennes = await _dbContext.Invitations
            .IgnoreQueryFilters()
            .Where(i => i.OrganisationId == organisationId
                        && !i.EstUtilisee
                        && i.Email.ToLower() == emailNormalise)
            .ToListAsync(cancellationToken);

        foreach (var anc in anciennes)
        {
            anc.EstUtilisee = true;
        }

        string jetonUnique = $"inv_{Guid.NewGuid():N}{Guid.NewGuid():N}";

        var invitation = new Invitation
        {
            Email = emailNormalise,
            RoleId = roleId,
            Jeton = jetonUnique,
            DateExpiration = DateTime.UtcNow.AddDays(7),
            EstUtilisee = false,
            OrganisationId = organisationId,
            InviteParId = inviteParUtilisateurId
        };

        _dbContext.Invitations.Add(invitation);
        await _dbContext.SaveChangesAsync(cancellationToken);

        return invitation;
    }

    public async Task<(Utilisateur Utilisateur, string CodeRole)> AccepterInvitationAsync(
        AccepterInvitationViewModel model,
        CancellationToken cancellationToken = default)
    {
        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);

        try
        {
            var invitation = await ObtenirInvitationValideAsync(model.Jeton, cancellationToken)
                ?? throw new InvalidOperationException("Ce lien d'invitation est invalide, expire ou a deja ete utilise.");

            bool emailDejaPris = await _dbContext.Utilisateurs
                .IgnoreQueryFilters()
                .AnyAsync(u => u.Email.ToLower() == invitation.Email.ToLower(), cancellationToken);

            if (emailDejaPris)
            {
                throw new InvalidOperationException("Cette adresse email est deja associee a un compte existant.");
            }

            var utilisateur = new Utilisateur
            {
                Email = invitation.Email.Trim().ToLowerInvariant(),
                MotDePasseHash = BCrypt.Net.BCrypt.HashPassword(model.MotDePasse),
                Nom = model.Nom.Trim(),
                Prenom = model.Prenom.Trim(),
                Telephone = string.IsNullOrWhiteSpace(model.Telephone) ? null : model.Telephone.Trim(),
                RoleId = invitation.RoleId,
                EstActif = true,
                DateCreation = DateTime.UtcNow,
                OrganisationId = invitation.OrganisationId
            };

            _dbContext.Utilisateurs.Add(utilisateur);
            invitation.EstUtilisee = true;

            await _dbContext.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return (utilisateur, invitation.Role.Code);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }
}

```

---
## File: `DevSecOpsSaaS\Services\JwtService.cs`
```csharp
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using DevSecOpsSaaS.Models;
using Microsoft.IdentityModel.Tokens;

namespace DevSecOpsSaaS.Services;

public class JwtService
{
    private readonly IConfiguration _configuration;

    public JwtService(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public string GenererJeton(Utilisateur utilisateur, string codeRole)
    {
        string key = _configuration["Jwt:Key"]
            ?? throw new InvalidOperationException("La cle secrete 'Jwt:Key' est manquante dans la configuration.");
        string issuer = _configuration["Jwt:Issuer"] ?? "DevSecOpsSaaS";
        string audience = _configuration["Jwt:Audience"] ?? "DevSecOpsSaaS.Users";

        int expirationMinutes = int.TryParse(_configuration["Jwt:ExpirationMinutes"], out int mins) && mins > 0
            ? mins
            : 480;

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, utilisateur.UtilisateurId.ToString()),
            new(ClaimTypes.NameIdentifier, utilisateur.UtilisateurId.ToString()),
            new(JwtRegisteredClaimNames.Email, utilisateur.Email),
            new("role", codeRole),
            new(ClaimTypes.Role, codeRole),
            new("orgId", utilisateur.OrganisationId.ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key));
        var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(expirationMinutes),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string NomCookie => _configuration["Jwt:CookieName"] ?? "access_token";

    public int DureeMinutes => int.TryParse(_configuration["Jwt:ExpirationMinutes"], out int mins) && mins > 0
        ? mins
        : 480;
}

```

---
## File: `DevSecOpsSaaS\Services\RapportService.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.DTOs;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public class RapportService
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ScoringService _scoringService;
    private readonly AlerteService _alerteService;
    private readonly AuditService _auditService;

    public RapportService(
        DevSecOpsContext dbContext,
        ScoringService scoringService,
        AlerteService alerteService,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _scoringService = scoringService;
        _alerteService = alerteService;
        _auditService = auditService;
    }

    public async Task<RapportResultatDto> IngererRapportAsync(
        int projetId,
        int clePipelineId,
        RapportDto rapport,
        CancellationToken cancellationToken = default)
    {
        var projet = await _dbContext.Projets
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(p => p.ProjetId == projetId, cancellationToken)
            ?? throw new KeyNotFoundException($"Projet {projetId} introuvable.");

        var clePipeline = await _dbContext.ClePipelines
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(c => c.ClePipelineId == clePipelineId && !c.EstRevoquee, cancellationToken)
            ?? throw new UnauthorizedAccessException("Cle de pipeline invalide ou revoquee.");

        var parametres = await _scoringService.ObtenirOuCreerParametresAsync(
            projet.OrganisationId,
            cancellationToken);

        var gravitesMap = await _dbContext.NiveauGravites
            .IgnoreQueryFilters()
            .ToDictionaryAsync(g => g.Code, g => g.GraviteId, StringComparer.OrdinalIgnoreCase, cancellationToken);

        var statutsVulnMap = await _dbContext.StatutVulnerabilites
            .IgnoreQueryFilters()
            .ToDictionaryAsync(s => s.Code, s => s.StatutVulnerabiliteId, StringComparer.OrdinalIgnoreCase, cancellationToken);

        int statutOuverteId = statutsVulnMap[StatutVulnerabiliteCode.Ouverte.ToString()];
        int statutEnCoursId = statutsVulnMap[StatutVulnerabiliteCode.EnCoursCorrection.ToString()];
        int statutCorrigeeId = statutsVulnMap[StatutVulnerabiliteCode.Corrigee.ToString()];
        int graviteDefautId = gravitesMap[GraviteCode.Faible.ToString()];

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);

        try
        {
            DateTime maintenant = DateTime.UtcNow;
            clePipeline.DerniereUtilisation = maintenant;

            string outilNormalise = rapport.Outil.Trim();
            string acteurPipeline = $"Pipeline CI/CD ({outilNormalise})";

            var analyse = new Analyse
            {
                DateAnalyse = maintenant,
                Outil = outilNormalise,
                CommitSha = rapport.CommitSha.Trim(),
                Branche = rapport.Branche.Trim(),
                NumeroBuild = rapport.NumeroBuild.Trim(),
                NbVulnerabilites = rapport.Vulnerabilites.Count,
                ScoreMax = 0m,
                ProjetId = projet.ProjetId,
                ClePipelineId = clePipeline.ClePipelineId
            };

            _dbContext.Analyses.Add(analyse);
            await _dbContext.SaveChangesAsync(cancellationToken);

            var itemsUniques = rapport.Vulnerabilites
                .GroupBy(v => (CveId: v.CveId.Trim(), Package: v.Package.Trim()),
                         new CleCvePackageComparer())
                .Select(g => g.OrderByDescending(x => x.ScoreBrut).First())
                .ToList();

            var clesPresentes = itemsUniques
                .Select(x => (CveId: x.CveId.Trim(), Package: x.Package.Trim()))
                .ToHashSet(new CleCvePackageComparer());

            var existantesProjet = await _dbContext.Vulnerabilites
                .IgnoreQueryFilters()
                .Include(v => v.AnalyseDetectee)
                .Where(v => v.ProjetId == projet.ProjetId)
                .ToListAsync(cancellationToken);

            var existantesParCle = existantesProjet
                .ToDictionary(v => (v.CveId, v.Package), new CleCvePackageComparer());

            int nbNouvelles = 0;
            int nbReouvertes = 0;
            int nbAlertesGenerees = 0;
            decimal scoreMaxAnalyse = 0m;
            bool auMoinsUneBloquante = false;

            var vulnerabilitesAlerte = new List<(Vulnerabilite Vuln, bool DepasseSeuil)>();
            var nouvellesEntites = new List<Vulnerabilite>();
            var reouvertesEntites = new List<Vulnerabilite>();

            foreach (var item in itemsUniques)
            {
                string cveId = item.CveId.Trim();
                string pkg = item.Package.Trim();

                GraviteCode graviteEnum = Enum.TryParse<GraviteCode>(item.Gravite.Trim(), true, out var gParsed)
                    ? gParsed
                    : GraviteCode.Faible;

                int graviteId = gravitesMap.TryGetValue(graviteEnum.ToString(), out int gId)
                    ? gId
                    : graviteDefautId;

                var scoring = _scoringService.CalculerScore(
                    item.ScoreBrut,
                    graviteEnum,
                    projet.ExposeInternet,
                    parametres);

                if (scoring.ScoreReel > scoreMaxAnalyse)
                {
                    scoreMaxAnalyse = scoring.ScoreReel;
                }

                if (scoring.DepasseSeuil)
                {
                    auMoinsUneBloquante = true;
                }

                if (existantesParCle.TryGetValue((cveId, pkg), out var vulnExistante))
                {
                    bool etaitCorrigee = vulnExistante.StatutVulnerabiliteId == statutCorrigeeId;

                    vulnExistante.Titre = item.Titre.Trim();
                    vulnExistante.Description = item.Description.Trim();
                    vulnExistante.Fichier = item.Fichier?.Trim();
                    vulnExistante.Ligne = item.Ligne;
                    vulnExistante.Recommandation = item.Recommandation?.Trim();
                    vulnExistante.ScoreBrut = item.ScoreBrut;
                    vulnExistante.ScoreReel = scoring.ScoreReel;
                    vulnExistante.GraviteId = graviteId;
                    vulnExistante.DateCorrection = null;

                    if (etaitCorrigee)
                    {
                        vulnExistante.StatutVulnerabiliteId = statutOuverteId;
                        nbReouvertes++;
                        reouvertesEntites.Add(vulnExistante);
                    }

                    vulnerabilitesAlerte.Add((vulnExistante, scoring.DepasseSeuil));
                }
                else
                {
                    var nouvelleVuln = new Vulnerabilite
                    {
                        CveId = cveId,
                        Titre = item.Titre.Trim(),
                        Description = item.Description.Trim(),
                        Fichier = item.Fichier?.Trim(),
                        Ligne = item.Ligne,
                        Package = pkg,
                        Recommandation = item.Recommandation?.Trim(),
                        ScoreBrut = item.ScoreBrut,
                        ScoreReel = scoring.ScoreReel,
                        GraviteId = graviteId,
                        StatutVulnerabiliteId = statutOuverteId,
                        DatePremiereDetection = maintenant,
                        DateCorrection = null,
                        ProjetId = projet.ProjetId,
                        AnalyseDetecteeId = analyse.AnalyseId
                    };

                    _dbContext.Vulnerabilites.Add(nouvelleVuln);
                    existantesParCle[(cveId, pkg)] = nouvelleVuln;
                    nouvellesEntites.Add(nouvelleVuln);
                    nbNouvelles++;
                    vulnerabilitesAlerte.Add((nouvelleVuln, scoring.DepasseSeuil));
                }
            }

            // Cloture scopee par outil d'analyse : ne ferme que les vulnerabilites actives issues du meme scanner
            int nbCorrigeesAuto = 0;
            var corrigeesEntites = new List<Vulnerabilite>();
            foreach (var vuln in existantesProjet)
            {
                bool estActive = vuln.StatutVulnerabiliteId == statutOuverteId
                              || vuln.StatutVulnerabiliteId == statutEnCoursId;

                bool memeOutil = string.Equals(
                    vuln.AnalyseDetectee?.Outil,
                    outilNormalise,
                    StringComparison.OrdinalIgnoreCase);

                if (estActive && memeOutil && !clesPresentes.Contains((vuln.CveId, vuln.Package)))
                {
                    vuln.StatutVulnerabiliteId = statutCorrigeeId;
                    vuln.DateCorrection = maintenant;
                    nbCorrigeesAuto++;
                    corrigeesEntites.Add(vuln);
                }
            }

            analyse.ScoreMax = scoreMaxAnalyse;
            analyse.NbVulnerabilites = itemsUniques.Count;

            await _dbContext.SaveChangesAsync(cancellationToken);

            foreach (var nv in nouvellesEntites)
            {
                await _auditService.EnregistrerAsync(
                    "VULNERABILITE",
                    "VULN_DETECTEE",
                    $"{projet.Nom} Â· {nv.CveId}",
                    $"Nouvelle faille ({nv.Package}) | Score brut {nv.ScoreBrut:0.0} -> reel {nv.ScoreReel:0.00} | Build {analyse.NumeroBuild}",
                    projet.OrganisationId,
                    null,
                    acteurPipeline,
                    projet.ProjetId,
                    nv.VulnerabiliteId,
                    cancellationToken);
            }

            foreach (var rv in reouvertesEntites)
            {
                await _auditService.EnregistrerAsync(
                    "VULNERABILITE",
                    "VULN_REGRESSION",
                    $"{projet.Nom} Â· {rv.CveId}",
                    $"Regression detectee ({rv.Package}) sur commit {analyse.CommitSha} (Build {analyse.NumeroBuild}) -> Statut Ouverte",
                    projet.OrganisationId,
                    null,
                    acteurPipeline,
                    projet.ProjetId,
                    rv.VulnerabiliteId,
                    cancellationToken);
            }

            foreach (var cv in corrigeesEntites)
            {
                await _auditService.EnregistrerAsync(
                    "VULNERABILITE",
                    "VULN_CORRIGEE_AUTO",
                    $"{projet.Nom} Â· {cv.CveId}",
                    $"Absente du scan {outilNormalise} ({analyse.NumeroBuild}) -> Statut Corrigee automatiquement",
                    projet.OrganisationId,
                    null,
                    acteurPipeline,
                    projet.ProjetId,
                    cv.VulnerabiliteId,
                    cancellationToken);
            }

            foreach (var (vuln, depasseSeuil) in vulnerabilitesAlerte)
            {
                bool alerteCreeeOuActive = await _alerteService.TraiterSeuilAlerteAsync(
                    vuln,
                    projet,
                    parametres,
                    depasseSeuil,
                    cancellationToken);

                if (alerteCreeeOuActive)
                {
                    nbAlertesGenerees++;
                }
            }

            await _auditService.EnregistrerAsync(
                "CI_CD",
                "SCAN_INGERE",
                $"{projet.Nom} ({outilNormalise})",
                $"Branche {analyse.Branche} | Commit {analyse.CommitSha} | Build {analyse.NumeroBuild} | {itemsUniques.Count} faille(s), {nbNouvelles} nouvelle(s), {nbCorrigeesAuto} corrigee(s), ScoreMax={scoreMaxAnalyse:0.00}",
                projet.OrganisationId,
                null,
                acteurPipeline,
                projet.ProjetId,
                null,
                cancellationToken);

            await transaction.CommitAsync(cancellationToken);

            return new RapportResultatDto
            {
                AnalyseId = analyse.AnalyseId,
                ProjetId = projet.ProjetId,
                ProjetNom = projet.Nom,
                NbVulnerabilitesDetectees = itemsUniques.Count,
                NbNouvellesVulnerabilites = nbNouvelles,
                NbVulnerabilitesCorrigeesAuto = nbCorrigeesAuto,
                NbAlertesGenerees = nbAlertesGenerees,
                ScoreMax = scoreMaxAnalyse,
                Bloquant = auMoinsUneBloquante
            };
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }

    private sealed class CleCvePackageComparer : IEqualityComparer<(string CveId, string Package)>
    {
        public bool Equals((string CveId, string Package) x, (string CveId, string Package) y) =>
            string.Equals(x.CveId, y.CveId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Package, y.Package, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string CveId, string Package) obj) =>
            HashCode.Combine(
                obj.CveId.ToLowerInvariant(),
                obj.Package.ToLowerInvariant());
    }
}

```

---
## File: `DevSecOpsSaaS\Services\ScoringService.cs`
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public record ResultatScoring(decimal ScoreReel, bool DepasseSeuil);

public class ScoringService
{
    private readonly DevSecOpsContext _dbContext;

    public ScoringService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<ParametreScoring> ObtenirOuCreerParametresAsync(
        int organisationId,
        CancellationToken cancellationToken = default)
    {
        var parametres = await _dbContext.ParametreScorings
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(p => p.OrganisationId == organisationId, cancellationToken);

        if (parametres is not null)
        {
            return parametres;
        }

        parametres = new ParametreScoring
        {
            OrganisationId = organisationId,
            FacteurFaible = 1.00m,
            FacteurMoyenne = 1.50m,
            FacteurHaute = 2.00m,
            FacteurCritique = 2.50m,
            FacteurInternet = 1.50m,
            FacteurInterne = 1.00m,
            SeuilAlerte = 8.00m,
            TelegramChatId = null
        };

        _dbContext.ParametreScorings.Add(parametres);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return parametres;
    }

    public ResultatScoring CalculerScore(
        decimal scoreBrut,
        GraviteCode gravite,
        bool exposeInternet,
        ParametreScoring parametres)
    {
        decimal facteurGravite = gravite switch
        {
            GraviteCode.Faible => parametres.FacteurFaible,
            GraviteCode.Moyenne => parametres.FacteurMoyenne,
            GraviteCode.Haute => parametres.FacteurHaute,
            GraviteCode.Critique => parametres.FacteurCritique,
            _ => parametres.FacteurFaible
        };

        decimal facteurExposition = exposeInternet
            ? parametres.FacteurInternet
            : parametres.FacteurInterne;

        decimal scoreCalcule = Math.Round(
            scoreBrut * facteurGravite * facteurExposition,
            2,
            MidpointRounding.AwayFromZero);

        bool depasseSeuil = scoreCalcule >= parametres.SeuilAlerte;
        return new ResultatScoring(scoreCalcule, depasseSeuil);
    }

    public async Task<int> RecalculerScoresOrganisationAsync(
        int organisationId,
        CancellationToken cancellationToken = default)
    {
        var parametres = await ObtenirOuCreerParametresAsync(organisationId, cancellationToken);

        var gravitesById = await _dbContext.NiveauGravites
            .IgnoreQueryFilters()
            .ToDictionaryAsync(g => g.GraviteId, g => g.Code, cancellationToken);

        var vulnerabilites = await _dbContext.Vulnerabilites
            .IgnoreQueryFilters()
            .Include(v => v.Projet)
            .Where(v => v.Projet.OrganisationId == organisationId)
            .ToListAsync(cancellationToken);

        foreach (var vuln in vulnerabilites)
        {
            string codeGravite = gravitesById.TryGetValue(vuln.GraviteId, out string? code)
                ? code
                : GraviteCode.Faible.ToString();

            Enum.TryParse<GraviteCode>(codeGravite, ignoreCase: true, out GraviteCode graviteEnum);

            var resultat = CalculerScore(
                vuln.ScoreBrut,
                graviteEnum,
                vuln.Projet.ExposeInternet,
                parametres);

            vuln.ScoreReel = resultat.ScoreReel;
        }

        return await _dbContext.SaveChangesAsync(cancellationToken);
    }
}

```

---
## File: `DevSecOpsSaaS\Services\TelegramNotifier.cs`
```csharp
using System.Net.Http.Json;
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Services;

public class TelegramNotifier : INotificateur
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly ILogger<TelegramNotifier> _logger;

    public TelegramNotifier(
        HttpClient httpClient,
        IConfiguration configuration,
        ILogger<TelegramNotifier> logger)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<bool> EnvoyerAlerteAsync(
        Alerte alerte,
        Vulnerabilite vulnerabilite,
        Projet projet,
        string? telegramChatId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(telegramChatId))
        {
            _logger.LogInformation(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : aucun TelegramChatId configure.",
                alerte.AlerteId);
            return false;
        }

        string? botToken = _configuration["Telegram:BotToken"];
        if (string.IsNullOrWhiteSpace(botToken))
        {
            _logger.LogWarning(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : Telegram:BotToken absent.",
                alerte.AlerteId);
            return false;
        }

        string message =
            $"[DevSecOpsSaaS - Alerte SOC #{alerte.AlerteId}]\n" +
            $"Projet : {projet.Nom} (Expose Internet : {(projet.ExposeInternet ? "Oui" : "Non")})\n" +
            $"Faille : {vulnerabilite.CveId} - {vulnerabilite.Titre}\n" +
            $"Package : {vulnerabilite.Package}\n" +
            $"Score reel : {vulnerabilite.ScoreReel:0.00} (Brut : {vulnerabilite.ScoreBrut:0.00})";

        string url = $"/bot{botToken}/sendMessage";

        try
        {
            var payload = new
            {
                chat_id = telegramChatId.Trim(),
                text = message,
                disable_web_page_preview = true
            };

            using var response = await _httpClient.PostAsJsonAsync(url, payload, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Echec HTTP ({StatusCode}) lors de l'envoi Telegram pour l'alerte {AlerteId}.",
                    (int)response.StatusCode,
                    alerte.AlerteId);
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            _logger.LogWarning(
                ex,
                "Erreur reseau ou delai expire lors de l'envoi Telegram pour l'alerte {AlerteId}.",
                alerte.AlerteId);
            return false;
        }
    }
}

```

---
## File: `DevSecOpsSaaS\ViewModels\Admin\AdminViewModels.cs`
```csharp
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Admin;

public class AdminDashboardViewModel
{
    public int NbUtilisateursActifs { get; set; }
    public int NbInvitationsEnAttente { get; set; }
    public int NbProjets { get; set; }
    public int NbClesActives { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
    public int NbVulnerabilitesEnCours { get; set; }
    public int NbVulnerabilitesCorrigees { get; set; }
    public int NbAlertesNouvelles { get; set; }

    // Executive KPIs
    public int ScorePostureSecurite { get; set; }
    public double? MttrHeures { get; set; }
    public int NbCritiquesExposeesInternet { get; set; }
    public int NbAnalysesTotal { get; set; }

    // Chart.js Data
    public decimal MoyenneScoreBrut { get; set; }
    public decimal MoyenneScoreReel { get; set; }
    public decimal MoyenneScoreReelInternet { get; set; }
    public decimal MoyenneScoreReelInterne { get; set; }

    public Dictionary<string, int> RepartitionParOutil { get; set; } = new();
    public List<TopProjetRisqueItem> TopProjetsRisques { get; set; } = new();
    public List<AuditLogItemViewModel> DerniersEvenements { get; set; } = new();
}

public class TopProjetRisqueItem
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbOuvertes { get; set; }
    public decimal ScoreReelMax { get; set; }
    public DateTime? DernierScan { get; set; }
}

public class AuditLogItemViewModel
{
    public int JournalAuditId { get; set; }
    public string ActeurNom { get; set; } = string.Empty;
    public string Categorie { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Cible { get; set; } = string.Empty;
    public string? Details { get; set; }
    public DateTime DateAction { get; set; }
}

public class HistoriqueAuditViewModel
{
    public string? CategorieFiltre { get; set; }
    public string? RechercheFiltre { get; set; }
    public List<AuditLogItemViewModel> Evenements { get; set; } = new();
}

public class UtilisateurItemViewModel
{
    public int UtilisateurId { get; set; }
    public string NomComplet { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string? Telephone { get; set; }
    public int RoleId { get; set; }
    public string RoleLibelle { get; set; } = string.Empty;
    public bool EstActif { get; set; }
    public DateTime DateCreation { get; set; }
}

public class InvitationItemViewModel
{
    public int InvitationId { get; set; }
    public string Email { get; set; } = string.Empty;
    public string RoleLibelle { get; set; } = string.Empty;
    public string Jeton { get; set; } = string.Empty;
    public DateTime DateExpiration { get; set; }
    public bool EstUtilisee { get; set; }
}

public class GestionUtilisateursViewModel
{
    public List<UtilisateurItemViewModel> Utilisateurs { get; set; } = new();
    public List<InvitationItemViewModel> Invitations { get; set; } = new();
    public CreerInvitationViewModel NouvelleInvitation { get; set; } = new();
    public List<SelectListItem> RolesDisponibles { get; set; } = new();
}

public class CreerInvitationViewModel
{
    [Required(ErrorMessage = "L'email du collaborateur est obligatoire.")]
    [EmailAddress]
    [StringLength(256)]
    [Display(Name = "Email a inviter")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le role est obligatoire.")]
    [Range(1, int.MaxValue, ErrorMessage = "Veuillez selectionner un role valide.")]
    [Display(Name = "Role attribue")]
    public int RoleId { get; set; }
}

public class ProjetFormViewModel
{
    public int? ProjetId { get; set; }

    [Required(ErrorMessage = "Le nom du projet est obligatoire.")]
    [StringLength(150)]
    [Display(Name = "Nom du projet")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "L'URL du depot est obligatoire.")]
    [Url(ErrorMessage = "URL de depot invalide.")]
    [StringLength(500)]
    [Display(Name = "URL du depot Git")]
    public string DepotUrl { get; set; } = string.Empty;

    [Required(ErrorMessage = "La criticite metier est obligatoire.")]
    [Range(1, int.MaxValue, ErrorMessage = "Veuillez selectionner un niveau de criticite.")]
    [Display(Name = "Criticite metier")]
    public int CriticiteId { get; set; }

    [Display(Name = "Expose sur Internet")]
    public bool ExposeInternet { get; set; }

    [Display(Name = "Developpeurs affectes")]
    public List<int> DeveloppeursSelectionnesIds { get; set; } = new();

    public List<SelectListItem> CriticitesDisponibles { get; set; } = new();
    public List<SelectListItem> DeveloppeursDisponibles { get; set; } = new();
}

public class ProjetListeItemViewModel
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string DepotUrl { get; set; } = string.Empty;
    public string CriticiteCode { get; set; } = string.Empty;
    public string CriticiteLibelle { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbDeveloppeurs { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
}

public class CreerCleApiViewModel
{
    [Required(ErrorMessage = "Le libelle de la cle est obligatoire.")]
    [StringLength(120)]
    [Display(Name = "Nom de la cle (ex: GitHub Actions Main)")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le projet cible est obligatoire.")]
    [Range(1, int.MaxValue)]
    [Display(Name = "Projet")]
    public int ProjetId { get; set; }

    public List<SelectListItem> ProjetsDisponibles { get; set; } = new();
}

public class CleApiItemViewModel
{
    public int ClePipelineId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string Prefixe { get; set; } = string.Empty;
    public string ProjetNom { get; set; } = string.Empty;
    public bool EstRevoquee { get; set; }
    public DateTime DateCreation { get; set; }
    public DateTime? DerniereUtilisation { get; set; }
}

public class ParametreScoringViewModel
{
    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Faible")]
    public decimal FacteurFaible { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Moyenne")]
    public decimal FacteurMoyenne { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Haute")]
    public decimal FacteurHaute { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Critique")]
    public decimal FacteurCritique { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Exposition Internet")]
    public decimal FacteurInternet { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Application Interne")]
    public decimal FacteurInterne { get; set; }

    [Required]
    [Range(0.0, 100.0)]
    [Display(Name = "Seuil d'alerte SOC / Blocage CI")]
    public decimal SeuilAlerte { get; set; }

    [StringLength(100)]
    [Display(Name = "Telegram Chat ID (optionnel)")]
    public string? TelegramChatId { get; set; }
}

```

---
## File: `DevSecOpsSaaS\ViewModels\Compte\CompteViewModels.cs`
```csharp
using System.ComponentModel.DataAnnotations;

namespace DevSecOpsSaaS.ViewModels.Compte;

public class InscriptionOrganisationViewModel
{
    [Required(ErrorMessage = "Le nom de l'organisation est obligatoire.")]
    [StringLength(150, MinimumLength = 2)]
    [Display(Name = "Nom de l'organisation")]
    public string NomOrganisation { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "L'adresse email est obligatoire.")]
    [EmailAddress(ErrorMessage = "Format d'email invalide.")]
    [StringLength(256)]
    [Display(Name = "Email professionnel")]
    public string Email { get; set; } = string.Empty;

    [Phone(ErrorMessage = "Numero de telephone invalide.")]
    [StringLength(30)]
    [Display(Name = "Telephone (optionnel)")]
    public string? Telephone { get; set; }

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Le mot de passe doit contenir au moins 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    [Required(ErrorMessage = "La confirmation du mot de passe est obligatoire.")]
    [Compare(nameof(MotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le mot de passe")]
    public string ConfirmationMotDePasse { get; set; } = string.Empty;
}

public class ConnexionViewModel
{
    [Required(ErrorMessage = "L'email est obligatoire.")]
    [EmailAddress]
    [Display(Name = "Adresse email")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    public string? ReturnUrl { get; set; }
}

public class AccepterInvitationViewModel
{
    [Required]
    public string Jeton { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string NomOrganisation { get; set; } = string.Empty;

    public string LibelleRole { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Phone]
    [StringLength(30)]
    [Display(Name = "Telephone (optionnel)")]
    public string? Telephone { get; set; }

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    [Required]
    [Compare(nameof(MotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le mot de passe")]
    public string ConfirmationMotDePasse { get; set; } = string.Empty;
}

```

---
## File: `DevSecOpsSaaS\ViewModels\Dev\DevViewModels.cs`
```csharp
using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Dev;

public class DevDashboardViewModel
{
    public int NbProjetsAffectes { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
    public int NbVulnerabilitesEnCours { get; set; }
    public int NbVulnerabilitesCorrigees { get; set; }
}

public class DevProjetItemViewModel
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string DepotUrl { get; set; } = string.Empty;
    public string CriticiteLibelle { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbOuvertes { get; set; }
    public int NbEnCours { get; set; }
    public DateTime? DerniereAnalyseDate { get; set; }
}

public class DevVulnerabiliteItemViewModel
{
    public int VulnerabiliteId { get; set; }
    public int ProjetId { get; set; }
    public string ProjetNom { get; set; } = string.Empty;
    public string CveId { get; set; } = string.Empty;
    public string Titre { get; set; } = string.Empty;
    public string Package { get; set; } = string.Empty;
    public string? Fichier { get; set; }
    public int? Ligne { get; set; }
    public decimal ScoreBrut { get; set; }
    public decimal ScoreReel { get; set; }
    public string GraviteCode { get; set; } = string.Empty;
    public string GraviteLibelle { get; set; } = string.Empty;
    public int StatutVulnerabiliteId { get; set; }
    public string StatutCode { get; set; } = string.Empty;
    public string StatutLibelle { get; set; } = string.Empty;
    public DateTime DatePremiereDetection { get; set; }
    public string? Recommandation { get; set; }
    public string? OutilDetection { get; set; }
    public string? BrancheDetection { get; set; }
    public string? CommitShaDetection { get; set; }
    public List<AuditLogItemViewModel> Historique { get; set; } = new();
}

public class DevVulnerabilitesListeViewModel
{
    public int? ProjetIdFiltre { get; set; }
    public int? StatutIdFiltre { get; set; }
    public List<SelectListItem> ProjetsAffectes { get; set; } = new();
    public List<SelectListItem> StatutsDisponibles { get; set; } = new();
    public List<DevVulnerabiliteItemViewModel> Vulnerabilites { get; set; } = new();
}

public class ChangerStatutVulnerabiliteViewModel
{
    [Required]
    public int VulnerabiliteId { get; set; }

    [Required]
    [Range(1, int.MaxValue)]
    public int NouveauStatutVulnerabiliteId { get; set; }
}

```

---
## File: `DevSecOpsSaaS\ViewModels\Profil\ProfilViewModels.cs`
```csharp
using System.ComponentModel.DataAnnotations;

namespace DevSecOpsSaaS.ViewModels.Profil;

public class ProfilViewModel
{
    public string Email { get; set; } = string.Empty;
    public string NomOrganisation { get; set; } = string.Empty;
    public string LibelleRole { get; set; } = string.Empty;
    public DateTime DateCreation { get; set; }

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Phone(ErrorMessage = "Numero de telephone invalide.")]
    [StringLength(30)]
    [Display(Name = "Telephone")]
    public string? Telephone { get; set; }
}

public class ChangerMotDePasseViewModel
{
    [Required(ErrorMessage = "Le mot de passe actuel est obligatoire.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe actuel")]
    public string MotDePasseActuel { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nouveau mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Nouveau mot de passe")]
    public string NouveauMotDePasse { get; set; } = string.Empty;

    [Required]
    [Compare(nameof(NouveauMotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le nouveau mot de passe")]
    public string ConfirmationNouveauMotDePasse { get; set; } = string.Empty;
}

```

---
## File: `DevSecOpsSaaS\ViewModels\Soc\SocViewModels.cs`
```csharp
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Soc;

public class SocDashboardViewModel
{
    public int NbAlertesNouvelles { get; set; }
    public int NbAlertesEnCours { get; set; }
    public int NbAlertesResolues { get; set; }
    public int NbFauxPositifs { get; set; }
    public decimal ScoreMaxActif { get; set; }
}

public class SocAlerteItemViewModel
{
    public int AlerteId { get; set; }
    public int StatutAlerteId { get; set; }
    public string StatutCode { get; set; } = string.Empty;
    public string StatutLibelle { get; set; } = string.Empty;
    public DateTime DateCreation { get; set; }
    public DateTime? DatePriseEnCharge { get; set; }
    public DateTime? DateCloture { get; set; }
    public string? Commentaire { get; set; }
    public bool NotificationEnvoyee { get; set; }
    public string? AnalysteAssigneNom { get; set; }

    public int VulnerabiliteId { get; set; }
    public string CveId { get; set; } = string.Empty;
    public string TitreVulnerabilite { get; set; } = string.Empty;
    public string Package { get; set; } = string.Empty;
    public decimal ScoreBrut { get; set; }
    public decimal ScoreReel { get; set; }
    public string GraviteCode { get; set; } = string.Empty;
    public string ProjetNom { get; set; } = string.Empty;
    public bool ProjetExposeInternet { get; set; }
}

public class SocAlertesListeViewModel
{
    public int? StatutAlerteIdFiltre { get; set; }
    public List<SelectListItem> StatutsDisponibles { get; set; } = new();
    public List<SocAlerteItemViewModel> Alertes { get; set; } = new();
}

public class TraiterAlerteViewModel
{
    [Required]
    public int AlerteId { get; set; }

    [Required(ErrorMessage = "Le nouveau statut de l'alerte est obligatoire.")]
    [Range(1, int.MaxValue)]
    public int NouveauStatutAlerteId { get; set; }

    [StringLength(2000, ErrorMessage = "Le commentaire ne peut pas depasser 2000 caracteres.")]
    [Display(Name = "Commentaire d'investigation / justification")]
    public string? Commentaire { get; set; }
}

```

---
## File: `DevSecOpsSaaS\Views\_ViewImports.cshtml`
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers

```

---
## File: `DevSecOpsSaaS\Views\_ViewStart.cshtml`
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}

```

---
## File: `DevSecOpsSaaS\Views\Compte\AccepterInvitation.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Compte.AccepterInvitationViewModel
@{
    ViewData["Title"] = "Invitation";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>Activation du compte</h1>
        <p>Finalisez votre acces collaborateur.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            @if (ViewBag.ErreurInvitation is string err)
            {
                <div class="alert-enterprise-danger">@err</div>
                <a asp-action="Connexion" class="btn-ghost-enterprise">Retour a la connexion</a>
            }
            else
            {
                <div class="meta-grid">
                    <div>
                        <div class="meta-item-label">Organisation</div>
                        <div class="meta-item-value">@Model.NomOrganisation</div>
                    </div>
                    <div>
                        <div class="meta-item-label">Role</div>
                        <div class="meta-item-value">@Model.LibelleRole</div>
                    </div>
                    <div>
                        <div class="meta-item-label">Identifiant</div>
                        <div class="meta-item-value">@Model.Email</div>
                    </div>
                </div>

                <form asp-action="AccepterInvitation" method="post">
                    <input type="hidden" asp-for="Jeton" />

                    @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                    {
                        <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                    }

                    <div class="row g-3 mb-3">
                        <div class="col-md-6">
                            <label asp-for="Prenom" class="form-label"></label>
                            <input asp-for="Prenom" class="form-control" />
                            <span asp-validation-for="Prenom" class="text-danger small"></span>
                        </div>
                        <div class="col-md-6">
                            <label asp-for="Nom" class="form-label"></label>
                            <input asp-for="Nom" class="form-control" />
                            <span asp-validation-for="Nom" class="text-danger small"></span>
                        </div>
                    </div>

                    <div class="mb-3">
                        <label asp-for="Telephone" class="form-label"></label>
                        <input asp-for="Telephone" class="form-control" />
                        <span asp-validation-for="Telephone" class="text-danger small"></span>
                    </div>

                    <div class="row g-3 mb-4">
                        <div class="col-md-6">
                            <label asp-for="MotDePasse" class="form-label"></label>
                            <input asp-for="MotDePasse" class="form-control" />
                            <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                        </div>
                        <div class="col-md-6">
                            <label asp-for="ConfirmationMotDePasse" class="form-label"></label>
                            <input asp-for="ConfirmationMotDePasse" class="form-control" />
                            <span asp-validation-for="ConfirmationMotDePasse" class="text-danger small"></span>
                        </div>
                    </div>

                    <button type="submit" class="btn-primary-enterprise w-100">Activer le compte</button>
                </form>
            }
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Views\Compte\AccesRefuse.cshtml`
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "Acces refuse";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>403 - Acces refuse</h1>
        <p>Votre role courant ne vous permet pas d'acceder a cette section de la plateforme.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <div class="meta-grid mb-4" style="grid-template-columns: repeat(2, minmax(0, 1fr));">
                <div>
                    <div class="meta-item-label">Role actif</div>
                    <div class="meta-item-value">@(ContexteOrg.Role?.ToString() ?? "Non authentifie")</div>
                </div>
                <div>
                    <div class="meta-item-label">Organisation</div>
                    <div class="meta-item-value">@(ContexteOrg.OrganisationId.HasValue ? $"#{ContexteOrg.OrganisationId}" : "Aucune")</div>
                </div>
            </div>

            <div class="d-flex flex-wrap gap-2">
                @if (ContexteOrg.EstAdmin)
                {
                    <a asp-area="Admin" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Console Administration</a>
                }
                else if (ContexteOrg.EstDeveloppeur)
                {
                    <a asp-area="Dev" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Espace Developpeur</a>
                }
                else if (ContexteOrg.EstAnalysteSoc)
                {
                    <a asp-area="Soc" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Console SOC</a>
                }
                <a asp-area="" asp-controller="Home" asp-action="Index" class="btn-ghost-enterprise">Retour a l'accueil</a>
            </div>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Views\Compte\Connexion.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Compte.ConnexionViewModel
@{
    ViewData["Title"] = "Connexion";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Connexion</h1>
        <p>Accedez a votre console de gouvernance DevSecOps.</p>
    </div>

    @if (TempData["Info"] is string infoMsg)
    {
        <div class="alert-enterprise-danger">@infoMsg</div>
    }

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="Connexion" method="post">
                <input type="hidden" asp-for="ReturnUrl" />

                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-3">
                    <label asp-for="Email" class="form-label"></label>
                    <input asp-for="Email" class="form-control" autocomplete="username" placeholder="nom@entreprise.com" />
                    <span asp-validation-for="Email" class="text-danger small"></span>
                </div>

                <div class="mb-4">
                    <label asp-for="MotDePasse" class="form-label"></label>
                    <input asp-for="MotDePasse" class="form-control" autocomplete="current-password" placeholder="â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢â€¢" />
                    <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Continuer</button>
            </form>
        </div>
    </div>

    <div class="d-flex justify-content-between align-items-center mt-3 px-1 small text-subtle">
        <span>Nouveau client entreprise ?</span>
        <a asp-controller="SaasOwner" asp-action="Index" class="text-dim">Portail Proprietaire SaaS</a>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Views\Compte\InscriptionOrganisation.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Compte.InscriptionOrganisationViewModel
@{
    ViewData["Title"] = "Nouvelle organisation";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>Creer une organisation</h1>
        <p>Initialisez un environnement isole et son compte administrateur principal.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="InscriptionOrganisation" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-3">
                    <label asp-for="NomOrganisation" class="form-label"></label>
                    <input asp-for="NomOrganisation" class="form-control" placeholder="Ex. Atlas CyberOps" />
                    <span asp-validation-for="NomOrganisation" class="text-danger small"></span>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label asp-for="Prenom" class="form-label"></label>
                        <input asp-for="Prenom" class="form-control" />
                        <span asp-validation-for="Prenom" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6">
                        <label asp-for="Nom" class="form-label"></label>
                        <input asp-for="Nom" class="form-control" />
                        <span asp-validation-for="Nom" class="text-danger small"></span>
                    </div>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-7">
                        <label asp-for="Email" class="form-label"></label>
                        <input asp-for="Email" class="form-control" placeholder="admin@entreprise.com" />
                        <span asp-validation-for="Email" class="text-danger small"></span>
                    </div>
                    <div class="col-md-5">
                        <label asp-for="Telephone" class="form-label"></label>
                        <input asp-for="Telephone" class="form-control" />
                        <span asp-validation-for="Telephone" class="text-danger small"></span>
                    </div>
                </div>

                <div class="row g-3 mb-4">
                    <div class="col-md-6">
                        <label asp-for="MotDePasse" class="form-label"></label>
                        <input asp-for="MotDePasse" class="form-control" />
                        <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6">
                        <label asp-for="ConfirmationMotDePasse" class="form-label"></label>
                        <input asp-for="ConfirmationMotDePasse" class="form-control" />
                        <span asp-validation-for="ConfirmationMotDePasse" class="text-danger small"></span>
                    </div>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Creer l'organisation</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Views\Home\Index.cshtml`
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "DevSecOpsSaaS — Gouvernance & Scoring Applicatif";
}

<div class="landing-page">
    <section class="landing-hero">
        <div>
            <div class="landing-eyebrow">
                <span class="landing-eyebrow-line" aria-hidden="true"></span>
                <span>ARCHITECTURE MULTI-TENANT · .NET 10</span>
            </div>

            <h1 class="landing-title">
                Priorisez les vulnérabilités selon l'exposition réelle de vos systèmes.
            </h1>

            <p class="landing-lead">
                Centralisez les rapports issus de vos pipelines CI/CD, appliquez des pondérations métier par organisation et coordonnez la remédiation développeur et la réponse SOC sur un socle unifié.
            </p>

            <div class="landing-cta-group">
                @if (ContexteOrg.EstAuthentifieHumain)
                {
                    if (ContexteOrg.EstAdmin)
                    {
                        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">Console Administration</a>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">Espace Développeur</a>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">Console SOC</a>
                    }
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Mon profil</a>
                }
                else
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                }
            </div>
        </div>

        <div class="telemetry-window" aria-label="Pipeline de traitement DevSecOpsSaaS">
            <div class="telemetry-bar">
                <span>POST /api/rapports</span>
                <span class="telemetry-status">
                    <span class="telemetry-status-dot" aria-hidden="true"></span>
                    Transaction SQL Server
                </span>
            </div>
            <div class="telemetry-body">
                <div class="telemetry-row">
                    <span class="telemetry-key">01 · Authentification</span>
                    <span class="telemetry-val">Bearer ApiKey · SHA-256 vérifié</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">02 · Déduplication</span>
                    <span class="telemetry-val">(ProjetId, CveId, Package)</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">03 · Scoring Pondéré</span>
                    <span class="telemetry-val">ScoreBrut × FacteurGravité × Exposition</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">04 · Détection Correction</span>
                    <span class="telemetry-val">Absente du build → Statut Corrigée</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">05 · Escalade SOC</span>
                    <span class="telemetry-val-critical">ScoreRéel ≥ SeuilAlerte → Alerte</span>
                </div>
            </div>
        </div>
    </section>

    <section class="landing-section" id="simulateur-scoring">
        <div class="section-header">
            <h2>Simulateur interactif de calcul de risque</h2>
            <p>Testez en direct l'impact de la gravité, de l'exposition Internet et du seuil d'alerte sur le score réel et le statut bloquant d'un rapport CI/CD.</p>
        </div>

        <div class="interactive-grid">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h3 class="surface-card-title">Paramètres de la vulnérabilité &amp; du projet</h3>
                </div>
                <div class="surface-card-body">
                    <div class="control-group">
                        <div class="control-header">
                            <label class="form-label m-0" for="simScoreBrut">Score brut (CVSS)</label>
                            <span class="control-value" id="simScoreBrutVal">9.8</span>
                        </div>
                        <input type="range" id="simScoreBrut" class="range-enterprise" min="0" max="10" step="0.1" value="9.8" />
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <span class="form-label m-0">Gravité &amp; multiplicateur</span>
                            <span class="control-value" id="simGraviteFactorVal">× 2.50</span>
                        </div>
                        <div class="seg-group" role="group" aria-label="Gravité">
                            <button type="button" class="seg-btn" data-gravite="Faible" data-factor="1.00">Faible (1.00)</button>
                            <button type="button" class="seg-btn" data-gravite="Moyenne" data-factor="1.50">Moyenne (1.50)</button>
                            <button type="button" class="seg-btn" data-gravite="Haute" data-factor="2.00">Haute (2.00)</button>
                            <button type="button" class="seg-btn is-selected" data-gravite="Critique" data-factor="2.50">Critique (2.50)</button>
                        </div>
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <span class="form-label m-0">Exposition réseau du projet</span>
                            <span class="control-value" id="simExpoFactorVal">× 1.50</span>
                        </div>
                        <div class="seg-group" role="group" aria-label="Exposition">
                            <button type="button" class="seg-btn" data-expo="Interne" data-factor="1.00">Réseau interne (1.00)</button>
                            <button type="button" class="seg-btn is-selected" data-expo="Internet" data-factor="1.50">Exposé Internet (1.50)</button>
                        </div>
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <label class="form-label m-0" for="simSeuil">Seuil d'alerte organisation</label>
                            <span class="control-value" id="simSeuilVal">8.00</span>
                        </div>
                        <input type="range" id="simSeuil" class="range-enterprise" min="1" max="25" step="0.5" value="8.0" />
                    </div>
                </div>
            </div>

            <div class="sim-output-card">
                <div class="sim-score-banner">
                    <div>
                        <div class="meta-item-label">Score réel calculé</div>
                        <div class="sim-score-number" id="simScoreReel">36.75</div>
                    </div>
                    <span class="verdict-pill verdict-blocked" id="simVerdictBadge">BLOQUANT · ALERTE SOC</span>
                </div>

                <div class="surface-card-body">
                    <div class="meta-grid mb-3">
                        <div>
                            <div class="meta-item-label">Formule</div>
                            <div class="meta-item-value small" id="simFormuleText">9.8 × 2.50 × 1.50</div>
                        </div>
                        <div>
                            <div class="meta-item-label">Alerte SOC</div>
                            <div class="meta-item-value small" id="simAlerteText">Générée (Nouvelle)</div>
                        </div>
                        <div>
                            <div class="meta-item-label">Seuil cible</div>
                            <div class="meta-item-value small" id="simSeuilCompare">≥ 8.00</div>
                        </div>
                    </div>

                    <div class="meta-item-label mb-1">Aperçu réponse RapportResultatDto</div>
                    <pre class="m-0 p-3 rounded text-dim small" style="background-color: var(--bg-field); border: 1px solid var(--line-hairline); overflow-x: auto;" id="simJsonPreview"></pre>
                </div>
            </div>
        </div>
    </section>

    <section class="landing-section" id="architecture">
        <div class="section-header">
            <h2>Mécanismes internes &amp; garanties de sécurité</h2>
            <p>Explorez les piliers techniques qui encadrent chaque couche de la plateforme.</p>
        </div>

        <div class="tab-bar" role="tablist" aria-label="Piliers techniques">
            <button type="button" class="tab-btn is-active" data-tab="tab-ingestion">Ingestion &amp; Scoring</button>
            <button type="button" class="tab-btn" data-tab="tab-securite">Authentification &amp; Isolation</button>
            <button type="button" class="tab-btn" data-tab="tab-roles">Parcours Admin, Dev &amp; SOC</button>
        </div>

        <div class="grid-3" id="tab-ingestion">
            <article class="feature-card">
                <div>
                    <div class="feature-index">TRANSACTION UNIQUE</div>
                    <h3>Ingestion atomique EF Core</h3>
                    <p>Chaque rapport crée une entité Analyse, déduplique les entrées sur (ProjetId, CveId, Package) et valide l'ensemble des changements en une seule transaction.</p>
                </div>
                <div class="feature-meta">BeginTransactionAsync · Commit / Rollback</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">CYCLE DE VIE CVE</div>
                    <h3>Réouverture et clôture auto</h3>
                    <p>Une vulnérabilité corrigée qui réapparaît est repassée à Ouverte ; toute faille active absente du rapport courant passe à Corrigée avec DateCorrection.</p>
                </div>
                <div class="feature-meta">Suivi continu entre builds</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">NOTIFICATION RÉSILIENTE</div>
                    <h3>Alertes &amp; Telegram non bloquants</h3>
                    <p>Lorsqu'une vulnérabilité dépasse SeuilAlerte, une alerte est créée et TelegramNotifier tente l'envoi via HttpClient sans jamais faire échouer l'ingestion.</p>
                </div>
                <div class="feature-meta">Timeout maîtrisé · NotificationEnvoyee</div>
            </article>
        </div>

        <div class="grid-3 d-none" id="tab-securite">
            <article class="feature-card">
                <div>
                    <div class="feature-index">SESSION UTILISATEUR</div>
                    <h3>JWT signé &amp; Cookie HttpOnly</h3>
                    <p>Les jetons HMAC-SHA256 contiennent sub, role et orgId, sont stockés dans un cookie HttpOnly SameSite=Strict et protègent les redirections via Url.IsLocalUrl.</p>
                </div>
                <div class="feature-meta">BCrypt · Anti-CSRF global</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">PIPELINES CI/CD</div>
                    <h3>Clés API hachées SHA-256</h3>
                    <p>Les clés pipeline sont affichées une seule fois à la création, stockées sous forme d'empreinte SHA-256 et vérifiées avec contrôle immédiat de EstRevoquee.</p>
                </div>
                <div class="feature-meta">Schéma ApiKey · ProjetId déduit</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">CLOISONNEMENT DONNÉES</div>
                    <h3>Filtres globaux multi-tenant</h3>
                    <p>Le contexte d'organisation provient exclusivement des claims authentifiés et s'applique aux requêtes EF Core, incluant l'affectation développeur.</p>
                </div>
                <div class="feature-meta">Prévention cross-tenant &amp; anti-IDOR</div>
            </article>
        </div>

        <div class="grid-3 d-none" id="tab-roles">
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE ADMIN</div>
                    <h3>Gouvernance &amp; paramétrage</h3>
                    <p>Gestion des utilisateurs et invitations à usage unique, affectation des développeurs aux projets, clés pipeline et recalcul global des scores.</p>
                </div>
                <div class="feature-meta">/Admin/Dashboard</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE DÉVELOPPEUR</div>
                    <h3>Remédiation sur périmètre</h3>
                    <p>Accès limité aux projets affectés, filtrage par projet et statut, et transition des vulnérabilités ouvertes vers EnCoursCorrection.</p>
                </div>
                <div class="feature-meta">/Dev/Vulnerabilites</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE ANALYSTE SOC</div>
                    <h3>Investigation &amp; clôture</h3>
                    <p>File d'alertes filtrable par statut, prise en charge horodatée (EnCours) et clôture commentée en Résolue ou Faux positif.</p>
                </div>
                <div class="feature-meta">/Soc/Alertes</div>
            </article>
        </div>
    </section>

    <section class="landing-section">
        <div class="cta-banner">
            <div>
                <h2>Prêt à structurer votre gouvernance DevSecOps ?</h2>
                <p>Connectez-vous à votre console dédiée ou accédez au portail de provisionnement SaaS Owner.</p>
            </div>
            <div class="landing-cta-group">
                @if (ContexteOrg.EstAuthentifieHumain)
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Accéder à mon profil</a>
                }
                else
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                }
            </div>
        </div>
    </section>
</div>

@section Scripts {
    <script>
        (function () {
            const scoreInput = document.getElementById("simScoreBrut");
            const seuilInput = document.getElementById("simSeuil");
            const graviteBtns = document.querySelectorAll("[data-gravite]");
            const expoBtns = document.querySelectorAll("[data-expo]");

            if (scoreInput && seuilInput) {
                let graviteFactor = 2.50;
                let graviteLabel = "Critique";
                let expoFactor = 1.50;
                let expoLabel = "Internet";

                function updateSimulation() {
                    const brut = parseFloat(scoreInput.value) || 0;
                    const seuil = parseFloat(seuilInput.value) || 8.0;
                    const reel = Math.round(brut * graviteFactor * expoFactor * 100) / 100;
                    const bloquant = reel >= seuil;

                    document.getElementById("simScoreBrutVal").textContent = brut.toFixed(1);
                    document.getElementById("simGraviteFactorVal").textContent = "× " + graviteFactor.toFixed(2);
                    document.getElementById("simExpoFactorVal").textContent = "× " + expoFactor.toFixed(2);
                    document.getElementById("simSeuilVal").textContent = seuil.toFixed(2);
                    document.getElementById("simScoreReel").textContent = reel.toFixed(2);
                    document.getElementById("simFormuleText").textContent =
                        `${brut.toFixed(1)} × ${graviteFactor.toFixed(2)} × ${expoFactor.toFixed(2)}`;
                    document.getElementById("simSeuilCompare").textContent = `≥ ${seuil.toFixed(2)}`;

                    const badge = document.getElementById("simVerdictBadge");
                    const alerteText = document.getElementById("simAlerteText");
                    if (bloquant) {
                        badge.textContent = "BLOQUANT · ALERTE SOC";
                        badge.className = "verdict-pill verdict-blocked";
                        alerteText.textContent = "Générée (Nouvelle)";
                    } else {
                        badge.textContent = "NON BLOQUANT · SUIVI";
                        badge.className = "verdict-pill verdict-passed";
                        alerteText.textContent = "Aucune";
                    }

                    const payload = {
                        outil: "Trivy",
                        gravite: graviteLabel,
                        exposition: expoLabel,
                        scoreBrut: brut,
                        scoreReel: reel,
                        bloquant: bloquant
                    };
                    document.getElementById("simJsonPreview").textContent = JSON.stringify(payload, null, 2);
                }

                scoreInput.addEventListener("input", updateSimulation);
                seuilInput.addEventListener("input", updateSimulation);

                graviteBtns.forEach(btn => {
                    btn.addEventListener("click", () => {
                        graviteBtns.forEach(b => b.classList.remove("is-selected"));
                        btn.classList.add("is-selected");
                        graviteFactor = parseFloat(btn.dataset.factor);
                        graviteLabel = btn.dataset.gravite;
                        updateSimulation();
                    });
                });

                expoBtns.forEach(btn => {
                    btn.addEventListener("click", () => {
                        expoBtns.forEach(b => b.classList.remove("is-selected"));
                        btn.classList.add("is-selected");
                        expoFactor = parseFloat(btn.dataset.factor);
                        expoLabel = btn.dataset.expo;
                        updateSimulation();
                    });
                });

                updateSimulation();
            }

            const tabBtns = document.querySelectorAll("[data-tab]");
            const tabPanels = ["tab-ingestion", "tab-securite", "tab-roles"];
            tabBtns.forEach(btn => {
                btn.addEventListener("click", () => {
                    tabBtns.forEach(b => b.classList.remove("is-active"));
                    btn.classList.add("is-active");
                    const targetId = btn.dataset.tab;
                    tabPanels.forEach(id => {
                        const panel = document.getElementById(id);
                        if (panel) {
                            panel.classList.toggle("d-none", id !== targetId);
                        }
                    });
                });
            });
        })();
    </script>
}

```

---
## File: `DevSecOpsSaaS\Views\Home\Privacy.cshtml`
```html
@{
    ViewData["Title"] = "Privacy Policy";
}
<h1>@ViewData["Title"]</h1>

<p>Use this page to detail your site's privacy policy.</p>


```

---
## File: `DevSecOpsSaaS\Views\Profil\ChangerMotDePasse.cshtml`
```html
@model DevSecOpsSaaS.ViewModels.Profil.ChangerMotDePasseViewModel
@{
    ViewData["Title"] = "Mot de passe";
}

<div style="max-width: 480px;">
    <div class="page-heading">
        <h1>Mot de passe</h1>
        <p>Renouvelez votre secret d'authentification.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ChangerMotDePasse" method="post">
                <div class="mb-3">
                    <label asp-for="MotDePasseActuel" class="form-label"></label>
                    <input asp-for="MotDePasseActuel" class="form-control" />
                    <span asp-validation-for="MotDePasseActuel" class="text-danger small"></span>
                </div>

                <div class="mb-3">
                    <label asp-for="NouveauMotDePasse" class="form-label"></label>
                    <input asp-for="NouveauMotDePasse" class="form-control" />
                    <span asp-validation-for="NouveauMotDePasse" class="text-danger small"></span>
                </div>

                <div class="mb-4">
                    <label asp-for="ConfirmationNouveauMotDePasse" class="form-label"></label>
                    <input asp-for="ConfirmationNouveauMotDePasse" class="form-control" />
                    <span asp-validation-for="ConfirmationNouveauMotDePasse" class="text-danger small"></span>
                </div>

                <div class="d-flex justify-content-between align-items-center">
                    <a asp-action="Index" class="btn-ghost-enterprise">Annuler</a>
                    <button type="submit" class="btn-primary-enterprise">Mettre a jour</button>
                </div>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Views\Profil\Index.cshtml`
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "Accueil";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>DevSecOpsSaaS</h1>
        <p>Plateforme multi-tenant de centralisation des vulnÃ©rabilitÃ©s, calcul de score pondÃ©rÃ© et supervision SOC.</p>
    </div>

    <div class="surface-card mb-4">
        <div class="surface-card-body">
            <div class="meta-grid mb-4">
                <div>
                    <div class="meta-item-label">Architecture</div>
                    <div class="meta-item-value">ASP.NET Core MVC &amp; REST API</div>
                </div>
                <div>
                    <div class="meta-item-label">Isolation</div>
                    <div class="meta-item-value">Multi-Tenant &amp; RBAC</div>
                </div>
                <div>
                    <div class="meta-item-label">Pipeline CI/CD</div>
                    <div class="meta-item-value">POST /api/rapports</div>
                </div>
            </div>

            <p class="text-dim mb-4">
                Centralisez les rapports d'analyse de sÃ©curitÃ© (Trivy, SAST, SCA), appliquez vos facteurs de gravitÃ© et d'exposition au risque par organisation, et suivez la remÃ©diation cÃ´tÃ© dÃ©veloppement ainsi que le traitement des alertes cÃ´tÃ© SOC.
            </p>

            @if (ContexteOrg.EstAuthentifieHumain)
            {
                <div class="d-flex flex-wrap gap-2">
                    @if (ContexteOrg.EstAdmin)
                    {
                        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">AccÃ©der Ã  l'administration</a>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">AccÃ©der Ã  l'espace dÃ©veloppeur</a>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">AccÃ©der Ã  la console SOC</a>
                    }
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Mon profil</a>
                </div>
            }
            else
            {
                <div class="d-flex flex-wrap gap-2">
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="InscriptionOrganisation">CrÃ©er une organisation</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                </div>
            }
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Views\SaasOwner\ConnexionOwner.cshtml`
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.OwnerLoginViewModel
@{
    ViewData["Title"] = "SaaS Owner — Authentification";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Portail Proprietaire SaaS</h1>
        <p>Authentifiez-vous avec votre cle maitre pour provisionner et superviser les organisations clientes.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ConnexionOwner" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-4">
                    <label asp-for="MasterKey" class="form-label"></label>
                    <input asp-for="MasterKey" class="form-control" autocomplete="off" placeholder="••••••••••••" />
                    <span asp-validation-for="MasterKey" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Acceder au provisionnement</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}


```

---
## File: `DevSecOpsSaaS\Views\SaasOwner\Historique.cshtml`
```html
@model IEnumerable<DevSecOpsSaaS.Models.JournalAudit>
@{
    ViewData["Title"] = "SaaS Owner â€” Journal d'Audit Global";
    string? catFiltre = ViewBag.CategorieFiltre as string;
    string? rechFiltre = ViewBag.RechercheFiltre as string;
    var categories = new[] { "AUTHENTIFICATION", "CI_CD", "VULNERABILITE", "ALERTE_SOC", "ADMIN_SECURITE" };
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-2">
        <div>
            <h1>Journal d'Audit Global (Multi-Tenant)</h1>
            <p>Supervision transverse des evenements de securite sur l'ensemble des organisations de la plateforme.</p>
        </div>
        <a asp-action="Index" class="btn-ghost-enterprise">&larr; Retour au Portail Owner</a>
    </div>

    <div class="surface-card mb-4">
        <div class="surface-card-body">
            <form method="get" class="row g-3 align-items-end">
                <div class="col-md-4">
                    <label class="form-label">Categorie</label>
                    <select name="categorie" class="form-select">
                        <option value="">Toutes les categories</option>
                        @foreach (var cat in categories)
                        {
                            <option value="@cat" selected="@(catFiltre == cat)">@cat</option>
                        }
                    </select>
                </div>
                <div class="col-md-5">
                    <label class="form-label">Recherche</label>
                    <input type="text" name="recherche" value="@rechFiltre" class="form-control" placeholder="Organisation, acteur, CVE, action..." />
                </div>
                <div class="col-md-3 d-flex gap-2">
                    <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                    <a asp-action="Historique" class="btn-ghost-enterprise">Reset</a>
                </div>
            </form>
        </div>
    </div>

    <div class="surface-card">
        <div class="surface-card-body p-0">
            <div class="table-responsive">
                <table class="table table-dark table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Date (UTC)</th>
                            <th>Tenant</th>
                            <th>Categorie</th>
                            <th>Action</th>
                            <th>Acteur</th>
                            <th>Cible &amp; Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        @foreach (var e in Model)
                        {
                            <tr>
                                <td class="small text-dim text-nowrap">@e.DateAction.ToString("dd/MM/yyyy HH:mm:ss")</td>
                                <td class="small fw-medium">@(e.Organisation?.Nom ?? "Plateforme")</td>
                                <td><span class="badge bg-secondary">@e.Categorie</span></td>
                                <td class="fw-semibold small">@e.Action</td>
                                <td class="small">@e.ActeurNom</td>
                                <td>
                                    <div class="fw-medium small">@e.Cible</div>
                                    @if (!string.IsNullOrWhiteSpace(e.Details))
                                    {
                                        <div class="text-subtle small">@e.Details</div>
                                    }
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

```

---
## File: `DevSecOpsSaaS\Views\SaasOwner\Index.cshtml`
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.SaasOwnerDashboardViewModel
@{
    ViewData["Title"] = "SaaS Owner â€” Provisionnement des Organisations";
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-2">
        <div>
            <h1>Provisionnement des organisations</h1>
            <p>Creez des environnements clients isoles, suivez l'activite globale et delivrez les liens d'activation Admin.</p>
        </div>
        <div class="d-flex gap-2">
            <a asp-action="Historique" class="btn-ghost-enterprise">Journal d'Audit Global</a>
            <form asp-action="DeconnexionOwner" method="post" class="m-0">
                <button type="submit" class="btn-ghost-enterprise">Fermer la session Owner</button>
            </form>
        </div>
    </div>

    @if (TempData["LienActivationTenant"] is string lien)
    {
        <div class="alert-enterprise-success">
            <div class="fw-semibold mb-1">@TempData["Succes"]</div>
            <div class="small text-dim mb-1">Lien d'activation Admin (usage unique, valable 7 jours) :</div>
            <code class="text-white user-select-all d-block">@lien</code>
        </div>
    }

    <div class="row g-3 mb-4">
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Organisations</div>
                    <div class="fs-4 fw-semibold">@Model.TotalOrganisations</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Utilisateurs &amp; Projets</div>
                    <div class="fs-4 fw-semibold">@Model.TotalUtilisateurs <span class="fs-6 fw-normal text-dim">users</span> &middot; @Model.TotalProjets <span class="fs-6 fw-normal text-dim">projets</span></div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Scans CI/CD (24h)</div>
                    <div class="fs-4 fw-semibold">@Model.TotalAnalyses24h</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Invitations Admin en attente</div>
                    <div class="fs-4 fw-semibold">@Model.TotalInvitationsEnAttente</div>
                </div>
            </div>
        </div>
    </div>

    <div class="row g-4">
        <div class="col-lg-4">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Accorder l'acces a une organisation</h2>
                </div>
                <div class="surface-card-body">
                    <form asp-action="ProvisionnerOrganisation" method="post">
                        @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                        {
                            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                        }

                        <div class="mb-3">
                            <label asp-for="NouveauTenant.NomOrganisation" class="form-label"></label>
                            <input asp-for="NouveauTenant.NomOrganisation" class="form-control" placeholder="Ex. Banque Atlantique Tech" />
                            <span asp-validation-for="NouveauTenant.NomOrganisation" class="text-danger small"></span>
                        </div>

                        <div class="mb-4">
                            <label asp-for="NouveauTenant.EmailAdmin" class="form-label"></label>
                            <input asp-for="NouveauTenant.EmailAdmin" class="form-control" placeholder="rssi@client.ma" />
                            <span asp-validation-for="NouveauTenant.EmailAdmin" class="text-danger small"></span>
                        </div>

                        <button type="submit" class="btn-primary-enterprise w-100">Creer et generer l'acces Admin</button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-lg-8">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Organisations provisionnees (@Model.Organisations.Count)</h2>
                </div>
                <div class="surface-card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-dark table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Organisation</th>
                                    <th>Creation</th>
                                    <th>Membres</th>
                                    <th>Projets</th>
                                    <th>Cles</th>
                                    <th>Failles</th>
                                    <th>Scoring</th>
                                    <th>Admin</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach (var org in Model.Organisations)
                                {
                                    <tr>
                                        <td>#@org.OrganisationId</td>
                                        <td class="fw-medium">@org.Nom</td>
                                        <td class="text-dim small">@org.DateCreation.ToString("dd/MM/yyyy")</td>
                                        <td>@org.NbUtilisateurs</td>
                                        <td>@org.NbProjets</td>
                                        <td>@org.NbClesActives</td>
                                        <td>@org.NbVulnerabilitesOuvertes</td>
                                        <td class="small text-dim">
                                            <div>Seuil @org.SeuilAlerte.ToString("0.0")</div>
                                            <div class="text-subtle">Telegram : @(org.TelegramConfigure ? "Oui" : "Non")</div>
                                        </td>
                                        <td class="small">
                                            @if (!string.IsNullOrEmpty(org.InvitationAdminEnAttente))
                                            {
                                                <a asp-controller="Compte" asp-action="AccepterInvitation" asp-route-jeton="@org.InvitationAdminEnAttente" class="text-dim">
                                                    Lien en attente
                                                </a>
                                            }
                                            else
                                            {
                                                <span class="text-subtle">Active</span>
                                            }
                                        </td>
                                    </tr>
                                }
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

---
## File: `DevSecOpsSaaS\Views\Shared\_Layout.cshtml`
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    var currentController = ViewContext.RouteData.Values["controller"]?.ToString() ?? "";
    var currentAction = ViewContext.RouteData.Values["action"]?.ToString() ?? "";
}
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>@ViewData["Title"] - DevSecOpsSaaS</title>
    <link rel="stylesheet" href="~/lib/bootstrap/dist/css/bootstrap.min.css" />
    <link rel="stylesheet" href="~/css/site.css" asp-append-version="true" />
</head>
<body>
    @if (ContexteOrg.EstAuthentifieHumain)
    {
        <div class="console-shell">
            <aside class="console-rail">
                <div>
                    <div class="console-brand">
                        <span class="console-brand-dot" aria-hidden="true"></span>
                        <a class="console-brand-name" asp-area="" asp-controller="Home" asp-action="Index">DevSecOpsSaaS</a>
                    </div>

                    @if (ContexteOrg.EstAdmin)
                    {
                        <div class="rail-group-title">Administration</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">Cockpit KPI</a></li>
                            <li><a class="rail-item @(currentController == "Historique" ? "is-active" : "")" asp-area="Admin" asp-controller="Historique" asp-action="Index">Journal d'Audit</a></li>
                            <li><a class="rail-item @(currentController == "Utilisateurs" ? "is-active" : "")" asp-area="Admin" asp-controller="Utilisateurs" asp-action="Index">Utilisateurs</a></li>
                            <li><a class="rail-item @(currentController == "Projets" ? "is-active" : "")" asp-area="Admin" asp-controller="Projets" asp-action="Index">Projets</a></li>
                            <li><a class="rail-item @(currentController == "ClesApi" ? "is-active" : "")" asp-area="Admin" asp-controller="ClesApi" asp-action="Index">Cles Pipeline</a></li>
                            <li><a class="rail-item @(currentController == "Parametres" ? "is-active" : "")" asp-area="Admin" asp-controller="Parametres" asp-action="Index">Scoring et Alertes</a></li>
                        </ul>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <div class="rail-group-title">Ingenierie</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">Vue d'ensemble</a></li>
                            <li><a class="rail-item @(currentController == "Projets" ? "is-active" : "")" asp-area="Dev" asp-controller="Projets" asp-action="Index">Projets affectes</a></li>
                            <li><a class="rail-item @(currentController == "Vulnerabilites" ? "is-active" : "")" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Vulnerabilites</a></li>
                        </ul>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <div class="rail-group-title">Operations SOC</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">Vue d'ensemble</a></li>
                            <li><a class="rail-item @(currentController == "Alertes" ? "is-active" : "")" asp-area="Soc" asp-controller="Alertes" asp-action="Index">Alertes</a></li>
                        </ul>
                    }

                    <div class="rail-group-title">Outils &amp; Compte</div>
                    <ul class="rail-menu">
                        <li><a class="rail-item" href="/swagger" target="_blank">API Swagger</a></li>
                        <li><a class="rail-item @(currentController == "Profil" && currentAction == "Index" ? "is-active" : "")" asp-area="" asp-controller="Profil" asp-action="Index">Profil</a></li>
                        <li><a class="rail-item @(currentController == "Profil" && currentAction == "ChangerMotDePasse" ? "is-active" : "")" asp-area="" asp-controller="Profil" asp-action="ChangerMotDePasse">Mot de passe</a></li>
                    </ul>
                </div>

                <div class="rail-tenant-meta">
                    <strong>Organisation #@ContexteOrg.OrganisationId</strong>
                    <span>Role : @ContexteOrg.Role</span>
                </div>
            </aside>

            <div class="console-workspace">
                <header class="console-header">
                    <div class="console-crumb">
                        <span>DevSecOpsSaaS</span>
                        <span>/</span>
                        <span class="current">@ViewData["Title"]</span>
                    </div>

                    <div class="console-header-actions">
                        <form asp-area="" asp-controller="Compte" asp-action="Deconnexion" method="post" class="m-0">
                            <button type="submit" class="btn-ghost-enterprise">Deconnexion</button>
                        </form>
                    </div>
                </header>

                <main class="console-body" role="main">
                    @RenderBody()
                </main>
            </div>
        </div>
    }
    else
    {
        <div class="auth-shell">
            <header class="auth-header">
                <a class="d-flex align-items-center gap-2" asp-area="" asp-controller="Home" asp-action="Index">
                    <span class="console-brand-dot" aria-hidden="true"></span>
                    <span class="console-brand-name">DevSecOpsSaaS</span>
                </a>
                <div class="d-flex align-items-center gap-2">
                    <a class="btn-ghost-enterprise" href="/swagger" target="_blank">API Swagger</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Connexion</a>
                </div>
            </header>

            <main class="auth-main" role="main">
                @RenderBody()
            </main>
        </div>
    }

    <script src="~/lib/jquery/dist/jquery.min.js"></script>
    <script src="~/lib/bootstrap/dist/js/bootstrap.bundle.min.js"></script>
    <script src="~/js/site.js" asp-append-version="true"></script>
    @await RenderSectionAsync("Scripts", required: false)
</body>
</html>

```

---
## File: `DevSecOpsSaaS\Views\Shared\_Layout.cshtml.css`
```css
/* Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
for details on configuring this project to bundle and minify static web assets. */

a.navbar-brand {
  white-space: normal;
  text-align: center;
  word-break: break-all;
}

a {
  color: #0077cc;
}

.btn-primary {
  color: #fff;
  background-color: #1b6ec2;
  border-color: #1861ac;
}

.nav-pills .nav-link.active, .nav-pills .show > .nav-link {
  color: #fff;
  background-color: #1b6ec2;
  border-color: #1861ac;
}

.border-top {
  border-top: 1px solid #e5e5e5;
}
.border-bottom {
  border-bottom: 1px solid #e5e5e5;
}

.box-shadow {
  box-shadow: 0 .25rem .75rem rgba(0, 0, 0, .05);
}

button.accept-policy {
  font-size: 1rem;
  line-height: inherit;
}

.footer {
  position: absolute;
  bottom: 0;
  width: 100%;
  white-space: nowrap;
  line-height: 60px;
}


```

---
## File: `DevSecOpsSaaS\Views\Shared\_ValidationScriptsPartial.cshtml`
```html
<script src="~/lib/jquery-validation/dist/jquery.validate.min.js"></script>
<script src="~/lib/jquery-validation-unobtrusive/dist/jquery.validate.unobtrusive.min.js"></script>


```

---
## File: `DevSecOpsSaaS\Views\Shared\Error.cshtml`
```html
@model ErrorViewModel
@{
    ViewData["Title"] = "Error";
}

<h1 class="text-danger">Error.</h1>
<h2 class="text-danger">An error occurred while processing your request.</h2>

@if (Model.ShowRequestId)
{
    <p>
        <strong>Request ID:</strong> <code>@Model.RequestId</code>
    </p>
}

<h3>Development Mode</h3>
<p>
    Swapping to <strong>Development</strong> environment will display more detailed information about the error that occurred.
</p>
<p>
    <strong>The Development environment shouldn't be enabled for deployed applications.</strong>
    It can result in displaying sensitive information from exceptions to end users.
    For local debugging, enable the <strong>Development</strong> environment by setting the <strong>ASPNETCORE_ENVIRONMENT</strong> environment variable to <strong>Development</strong>
    and restarting the app.
</p>


```

---
## File: `DevSecOpsSaaS\wwwroot\css\site.css`
```css
:root {
    --bg-canvas: #0A0A0B;
    --bg-rail: #0E0E10;
    --bg-card: #141416;
    --bg-field: #1A1A1E;
    --line-hairline: rgba(255, 255, 255, 0.09);
    --line-strong: rgba(255, 255, 255, 0.18);
    --text-high: #F4F4F6;
    --text-mid: #A6A6B0;
    --text-low: #6E6E78;
    --crimson: #E30613;
    --crimson-hover: #C40510;
    --crimson-tint: rgba(227, 6, 19, 0.14);
    --radius-sm: 6px;
    --radius-md: 10px;
    --radius-lg: 14px;
}

* {
    box-sizing: border-box;
}

html,
body {
    margin: 0;
    padding: 0;
    background-color: var(--bg-canvas);
    color: var(--text-high);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    -webkit-font-smoothing: antialiased;
}

a {
    color: var(--text-high);
    text-decoration: none;
}

a:hover {
    color: #FFFFFF;
}

.text-dim {
    color: var(--text-mid) !important;
}

.text-subtle {
    color: var(--text-low) !important;
}

/* Console Layout */
.console-shell {
    display: flex;
    min-height: 100vh;
    background-color: var(--bg-canvas);
}

.console-rail {
    width: 240px;
    flex-shrink: 0;
    background-color: var(--bg-rail);
    border-right: 1px solid var(--line-hairline);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
}

.console-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px 18px 10px;
    border-bottom: 1px solid var(--line-hairline);
    margin-bottom: 16px;
}

.console-brand-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: var(--crimson);
}

.console-brand-name {
    font-weight: 600;
    font-size: 14.5px;
    letter-spacing: -0.01em;
}

.rail-group-title {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--text-low);
    padding: 12px 10px 6px 10px;
}

.rail-menu {
    list-style: none;
    margin: 0;
    padding: 0;
}

.rail-item {
    display: block;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    font-size: 13px;
    color: var(--text-mid);
    margin-bottom: 2px;
    transition: background-color 0.14s ease, color 0.14s ease;
}

.rail-item:hover {
    background-color: rgba(255, 255, 255, 0.04);
    color: var(--text-high);
}

.rail-item.is-active {
    background-color: var(--crimson-tint);
    color: #FFFFFF;
    font-weight: 500;
}

.rail-tenant-meta {
    border-top: 1px solid var(--line-hairline);
    padding: 14px 10px 4px 10px;
    font-size: 12px;
    color: var(--text-mid);
    display: flex;
    flex-direction: column;
    gap: 2px;
}

.rail-tenant-meta strong {
    color: var(--text-high);
    font-weight: 600;
}

.console-workspace {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
}

.console-header {
    height: 58px;
    padding: 0 28px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.console-crumb {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--text-mid);
}

.console-crumb .current {
    color: var(--text-high);
    font-weight: 500;
}

.console-header-actions {
    display: flex;
    align-items: center;
    gap: 10px;
}

.console-body {
    padding: 28px;
    max-width: 1360px;
    width: 100%;
}

/* Public / Auth Shell */
.auth-shell {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background-color: var(--bg-canvas);
}

.auth-header {
    height: 62px;
    padding: 0 28px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.auth-main {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 36px 20px;
}

.auth-container {
    width: 100%;
    max-width: 440px;
}

.page-heading {
    margin-bottom: 24px;
}

.page-heading h1 {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.02em;
    margin: 0 0 6px 0;
}

.page-heading p {
    font-size: 13.5px;
    color: var(--text-mid);
    margin: 0;
}

/* Cards, Tables & Forms */
.surface-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
}

.surface-card-header {
    padding: 14px 18px;
    border-bottom: 1px solid var(--line-hairline);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.surface-card-title {
    font-size: 14px;
    font-weight: 600;
    margin: 0;
}

.surface-card-body {
    padding: 18px;
}

.table-dark {
    --bs-table-bg: transparent;
    --bs-table-color: var(--text-high);
    --bs-table-border-color: var(--line-hairline);
    --bs-table-hover-bg: rgba(255, 255, 255, 0.03);
    --bs-table-hover-color: #FFFFFF;
}

.table-dark thead th {
    color: var(--text-low);
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    border-bottom-color: var(--line-hairline);
}

.form-label {
    font-size: 12.5px;
    font-weight: 500;
    color: var(--text-mid);
    margin-bottom: 6px;
}

.form-control,
.form-select {
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-sm);
    color: var(--text-high);
    font-size: 13.5px;
    padding: 9px 12px;
}

.form-control:focus,
.form-select:focus {
    background-color: var(--bg-field);
    border-color: var(--crimson);
    color: var(--text-high);
    box-shadow: 0 0 0 2px var(--crimson-tint);
}

/* Buttons */
.btn-primary-enterprise {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background-color: var(--crimson);
    border: 1px solid var(--crimson);
    color: #FFFFFF;
    font-size: 13px;
    font-weight: 500;
    padding: 8px 14px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: background-color 0.14s ease;
}

.btn-primary-enterprise:hover {
    background-color: var(--crimson-hover);
    border-color: var(--crimson-hover);
    color: #FFFFFF;
}

.btn-ghost-enterprise {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background-color: transparent;
    border: 1px solid var(--line-hairline);
    color: var(--text-high);
    font-size: 13px;
    font-weight: 500;
    padding: 7px 13px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: border-color 0.14s ease, background-color 0.14s ease;
}

.btn-ghost-enterprise:hover {
    border-color: var(--line-strong);
    background-color: rgba(255, 255, 255, 0.04);
    color: #FFFFFF;
}

/* Alerts & Meta */
.alert-enterprise-danger {
    background-color: var(--crimson-tint);
    border: 1px solid rgba(227, 6, 19, 0.4);
    color: #FF8A92;
    border-radius: var(--radius-sm);
    padding: 12px 14px;
    font-size: 13px;
    margin-bottom: 16px;
}

.alert-enterprise-success {
    background-color: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--line-strong);
    color: var(--text-high);
    border-radius: var(--radius-sm);
    padding: 14px 16px;
    font-size: 13px;
    margin-bottom: 20px;
}

.meta-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
}

.meta-item-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-low);
    margin-bottom: 3px;
}

.meta-item-value {
    font-size: 13.5px;
    font-weight: 500;
    color: var(--text-high);
}

/* Landing Page */
.auth-main:has(.landing-page) {
    align-items: flex-start;
    padding: 0;
}

.landing-page {
    width: 100%;
    max-width: 1200px;
    margin: 0 auto;
    padding: 56px 24px 80px 24px;
}

.landing-hero {
    display: grid;
    grid-template-columns: 1.15fr 0.85fr;
    gap: 40px;
    align-items: center;
    padding-bottom: 56px;
    border-bottom: 1px solid var(--line-hairline);
}

.landing-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 11.5px;
    font-weight: 500;
    letter-spacing: 0.05em;
    color: var(--text-mid);
    margin-bottom: 16px;
}

.landing-eyebrow-line {
    width: 18px;
    height: 1px;
    background-color: var(--crimson);
}

.landing-title {
    font-size: clamp(28px, 3.8vw, 42px);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.03em;
    margin: 0 0 16px 0;
}

.landing-lead {
    font-size: 15px;
    line-height: 1.65;
    color: var(--text-mid);
    max-width: 540px;
    margin: 0 0 26px 0;
}

.landing-cta-group {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
}

.telemetry-window {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    overflow: hidden;
}

.telemetry-bar {
    padding: 12px 16px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    color: var(--text-mid);
}

.telemetry-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-high);
    font-weight: 500;
}

.telemetry-status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background-color: var(--crimson);
}

.telemetry-body {
    padding: 16px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
}

.telemetry-row {
    display: flex;
    justify-content: space-between;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    margin-bottom: 8px;
}

.telemetry-row:last-child {
    margin-bottom: 0;
}

.telemetry-key {
    color: var(--text-low);
}

.telemetry-val {
    color: var(--text-high);
}

.telemetry-val-critical {
    color: #FF5A65;
    font-weight: 600;
}

.landing-section {
    padding: 52px 0;
    border-bottom: 1px solid var(--line-hairline);
}

.landing-section:last-child {
    border-bottom: 0;
    padding-bottom: 0;
}

.section-header {
    max-width: 620px;
    margin-bottom: 28px;
}

.section-header h2 {
    font-size: 21px;
    font-weight: 600;
    letter-spacing: -0.02em;
    margin: 0 0 8px 0;
}

.section-header p {
    font-size: 13.5px;
    color: var(--text-mid);
    margin: 0;
}

.grid-3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 18px;
}

.feature-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
    padding: 20px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
}

.feature-index {
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--text-low);
    margin-bottom: 10px;
}

.feature-card h3 {
    font-size: 15px;
    font-weight: 600;
    margin: 0 0 8px 0;
}

.feature-card p {
    font-size: 13px;
    color: var(--text-mid);
    margin: 0;
    line-height: 1.6;
}

.feature-meta {
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--line-hairline);
    font-size: 12px;
    color: var(--text-low);
}

.cta-banner {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    padding: 32px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 24px;
}

.interactive-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 24px;
    align-items: start;
}

.control-group {
    margin-bottom: 18px;
}

.control-group:last-child {
    margin-bottom: 0;
}

.control-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
}

.control-value {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12.5px;
    font-weight: 600;
}

.range-enterprise {
    width: 100%;
    accent-color: var(--crimson);
    cursor: pointer;
}

.seg-group {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(76px, 1fr));
    gap: 6px;
}

.seg-btn {
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-sm);
    color: var(--text-mid);
    font-size: 12px;
    font-weight: 500;
    padding: 7px 8px;
    cursor: pointer;
}

.seg-btn.is-selected {
    background-color: var(--crimson-tint);
    border-color: var(--crimson);
    color: #FFFFFF;
}

.sim-output-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    overflow: hidden;
}

.sim-score-banner {
    padding: 20px 24px;
    border-bottom: 1px solid var(--line-hairline);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
}

.sim-score-number {
    font-size: 32px;
    font-weight: 600;
    letter-spacing: -0.03em;
}

.verdict-pill {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 11.5px;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: var(--radius-sm);
}

.verdict-blocked {
    background-color: var(--crimson-tint);
    border: 1px solid rgba(227, 6, 19, 0.45);
    color: #FF5A65;
}

.verdict-passed {
    background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid var(--line-strong);
    color: var(--text-high);
}

.tab-bar {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 4px;
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
    margin-bottom: 20px;
}

.tab-btn {
    background: transparent;
    border: 0;
    border-radius: var(--radius-sm);
    color: var(--text-mid);
    font-size: 12.5px;
    font-weight: 500;
    padding: 8px 14px;
    cursor: pointer;
}

.tab-btn.is-active {
    background-color: rgba(255, 255, 255, 0.08);
    color: var(--text-high);
}

@media (max-width: 960px) {
    .console-shell {
        flex-direction: column;
    }

    .console-rail {
        width: 100%;
        border-right: 0;
        border-bottom: 1px solid var(--line-hairline);
    }

    .landing-hero,
    .grid-3,
    .interactive-grid {
        grid-template-columns: 1fr;
    }

    .cta-banner {
        flex-direction: column;
        align-items: flex-start;
    }
}
/* ==========================================================================
   Unified Dark-Mode Table & Console Theme
   ========================================================================== */

.app-page-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 16px;
    margin-bottom: 24px;
}

.app-page-title {
    font-size: 1.75rem;
    font-weight: 700;
    color: #f4f4f6;
    margin: 0 0 6px 0;
    letter-spacing: -0.02em;
}

.app-page-subtitle {
    color: #a1a1aa;
    font-size: 0.925rem;
    margin: 0;
}

.app-alert-success {
    margin-bottom: 18px;
    padding: 12px 16px;
    border-radius: 8px;
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.35);
    color: #6ee7b7;
    font-size: 0.88rem;
}

.app-filter-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    margin-bottom: 20px;
    padding: 16px 18px;
    background: #141417;
    border: 1px solid #26262c;
    border-radius: 10px;
}

.app-select,
.app-input {
    padding: 8px 12px;
    border-radius: 7px;
    border: 1px solid #32323b;
    background: #1c1c22;
    color: #f4f4f6;
    font-size: 0.85rem;
}

.app-select:focus,
.app-input:focus {
    outline: none;
    border-color: #e30613;
}

.app-table-card {
    background: #141417;
    border: 1px solid #26262c;
    border-radius: 10px;
    overflow-x: auto;
}

.app-table,
table.table-enterprise {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
}

.app-table thead th,
table.table-enterprise thead th {
    text-align: left;
    padding: 14px 18px;
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #9ca3af;
    border-bottom: 1px solid #26262c;
    background: #18181c;
    white-space: nowrap;
}

.app-table tbody td,
table.table-enterprise tbody td {
    padding: 16px 18px;
    border-bottom: 1px solid #202026;
    color: #e4e4e7;
    vertical-align: middle;
    white-space: nowrap;
}

.app-table tbody tr:last-child td,
table.table-enterprise tbody tr:last-child td {
    border-bottom: none;
}

.app-table tbody tr:hover td,
table.table-enterprise tbody tr:hover td {
    background: rgba(255, 255, 255, 0.02);
}

.app-empty-cell {
    text-align: center !important;
    color: #9ca3af !important;
    padding: 32px 18px !important;
}

.app-code {
    color: #e4e4e7;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.82rem;
    background: #1d1d24;
    border: 1px solid #2e2e38;
    padding: 3px 8px;
    border-radius: 5px;
}

.app-repo-link {
    color: #c084fc;
    text-decoration: none;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.84rem;
}

.app-repo-link:hover {
    text-decoration: underline;
}

.app-cve {
    color: #f87171;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.82rem;
    font-weight: 600;
}

.app-badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 6px;
    font-size: 0.78rem;
    font-weight: 600;
    background: #232329;
    color: #e4e4e7;
    border: 1px solid #32323b;
}

.app-badge-danger {
    background: rgba(227, 6, 19, 0.14);
    color: #ff6b74;
    border-color: rgba(227, 6, 19, 0.35);
}

.app-badge-warning {
    background: rgba(245, 158, 11, 0.14);
    color: #fbbf24;
    border-color: rgba(245, 158, 11, 0.35);
}

.app-badge-info {
    background: rgba(59, 130, 246, 0.14);
    color: #93c5fd;
    border-color: rgba(59, 130, 246, 0.35);
}

.app-badge-success {
    background: rgba(16, 185, 129, 0.14);
    color: #6ee7b7;
    border-color: rgba(16, 185, 129, 0.35);
}

.app-btn {
    display: inline-block;
    padding: 7px 14px;
    border-radius: 7px;
    border: 1px solid #34343d;
    background: #1c1c22;
    color: #f4f4f6;
    font-size: 0.84rem;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    transition: background-color 0.15s ease, border-color 0.15s ease;
}

.app-btn:hover {
    background: #26262f;
    border-color: #52525b;
    color: #ffffff;
}

.app-btn-primary {
    background: #e30613;
    border-color: #e30613;
    color: #ffffff;
}

.app-btn-primary:hover {
    background: #c40510;
    border-color: #c40510;
    color: #ffffff;
}

.app-inline-form {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin: 0;
}

```

---
## File: `DevSecOpsSaaS\wwwroot\js\site.js`
```javascript
// Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
// for details on configuring this project to bundle and minify static web assets.

// Write your JavaScript code.


```

---
## File: `README.md`
```
# projet-dotnet


```
