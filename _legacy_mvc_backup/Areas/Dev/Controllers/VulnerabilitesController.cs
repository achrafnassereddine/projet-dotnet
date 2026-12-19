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
                DepotUrl = v.Projet != null ? v.Projet.DepotUrl : null,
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
            $"{vuln.Projet.Nom} · {vuln.CveId}",
            $"Statut : Ouverte -> EnCoursCorrection ({vuln.Package})",
            projetId: vuln.ProjetId,
            vulnerabiliteId: vuln.VulnerabiliteId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Vulnerabilite {vuln.CveId} passee au statut 'En cours de correction'.";
        return RedirectToAction(nameof(Index), new { projetId = projetIdFiltre, statutId = statutIdFiltre });
    }
}