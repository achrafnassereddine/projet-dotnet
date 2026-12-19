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