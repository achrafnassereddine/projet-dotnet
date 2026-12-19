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