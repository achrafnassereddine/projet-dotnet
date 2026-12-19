using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Route("api/soc")]
[Authorize(Roles = nameof(RoleCode.AnalysteSOC))]
public class SocApiController : ControllerBase
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public SocApiController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet("dashboard")]
    public async Task<IActionResult> GetDashboard(CancellationToken cancellationToken)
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

        return Ok(new
        {
            nbAlertesNouvelles = alertes.Count(a => a.StatutAlerte.Code == codeNouvelle),
            nbAlertesEnCours = alertes.Count(a => a.StatutAlerte.Code == codeEnCours),
            nbAlertesResolues = alertes.Count(a => a.StatutAlerte.Code == codeResolue),
            nbFauxPositifs = alertes.Count(a => a.StatutAlerte.Code == codeFauxPositif),
            scoreMaxActif
        });
    }

    [HttpGet("alertes")]
    public async Task<IActionResult> GetAlertes(
        [FromQuery] int? statutAlerteId = null,
        [FromQuery] string? statutCode = null,
        CancellationToken cancellationToken = default)
    {
        var statutsDisponibles = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .OrderBy(s => s.StatutAlerteId)
            .Select(s => new
            {
                value = s.StatutAlerteId,
                code = s.Code,
                text = s.Libelle
            })
            .ToListAsync(cancellationToken);

        int? effectiveStatutId = statutAlerteId;
        if (!effectiveStatutId.HasValue && !string.IsNullOrWhiteSpace(statutCode))
        {
            var match = statutsDisponibles.FirstOrDefault(s =>
                string.Equals(s.code, statutCode.Trim(), StringComparison.OrdinalIgnoreCase));
            effectiveStatutId = match?.value;
        }

        var query = _dbContext.Alertes
            .Include(a => a.StatutAlerte)
            .Include(a => a.PrisEnChargePar)
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Gravite)
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .AsQueryable();

        if (effectiveStatutId.HasValue)
        {
            query = query.Where(a => a.StatutAlerteId == effectiveStatutId.Value);
        }

        var alertesRaw = await query
            .OrderByDescending(a => a.Vulnerabilite.ScoreReel)
            .ThenByDescending(a => a.DateCreation)
            .Select(a => new
            {
                a.AlerteId,
                a.StatutAlerteId,
                StatutCode = a.StatutAlerte.Code,
                StatutLibelle = a.StatutAlerte.Libelle,
                a.DateCreation,
                a.DatePriseEnCharge,
                a.DateCloture,
                a.Commentaire,
                a.NotificationEnvoyee,
                AnalysteAssigneNom = a.PrisEnChargePar != null
                    ? $"{a.PrisEnChargePar.Prenom} {a.PrisEnChargePar.Nom}"
                    : null,
                a.VulnerabiliteId,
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

        var vulnIds = alertesRaw.Select(a => a.VulnerabiliteId).Distinct().ToList();
        var audits = vulnIds.Count == 0
            ? []
            : await _dbContext.JournalAudits
                .Where(j => j.VulnerabiliteId.HasValue && vulnIds.Contains(j.VulnerabiliteId.Value))
                .OrderByDescending(j => j.DateAction)
                .Select(j => new
                {
                    j.JournalAuditId,
                    VulnerabiliteId = j.VulnerabiliteId!.Value,
                    j.ActeurNom,
                    j.Categorie,
                    j.Action,
                    j.Cible,
                    j.Details,
                    j.DateAction
                })
                .ToListAsync(cancellationToken);

        var auditsByVuln = audits
            .GroupBy(a => a.VulnerabiliteId)
            .ToDictionary(
                g => g.Key,
                g => g.Select(a => new
                {
                    journalAuditId = a.JournalAuditId,
                    acteurNom = a.ActeurNom,
                    categorie = a.Categorie,
                    action = a.Action,
                    cible = a.Cible,
                    details = a.Details,
                    dateAction = a.DateAction
                }).ToList());

        var alertes = alertesRaw.Select(a => new
        {
            alerteId = a.AlerteId,
            statutAlerteId = a.StatutAlerteId,
            statutCode = a.StatutCode,
            statutLibelle = a.StatutLibelle,
            dateCreation = a.DateCreation,
            datePriseEnCharge = a.DatePriseEnCharge,
            dateCloture = a.DateCloture,
            commentaire = a.Commentaire,
            notificationEnvoyee = a.NotificationEnvoyee,
            analysteAssigneNom = a.AnalysteAssigneNom,
            vulnerabiliteId = a.VulnerabiliteId,
            cveId = a.CveId,
            titreVulnerabilite = a.TitreVulnerabilite,
            package = a.Package,
            scoreBrut = a.ScoreBrut,
            scoreReel = a.ScoreReel,
            graviteCode = a.GraviteCode,
            projetNom = a.ProjetNom,
            projetExposeInternet = a.ProjetExposeInternet,
            historique = auditsByVuln.TryGetValue(a.VulnerabiliteId, out var hist) ? hist : []
        }).ToList();

        return Ok(new
        {
            statutAlerteIdFiltre = effectiveStatutId,
            statutsDisponibles,
            alertes
        });
    }

    [HttpPost("alertes/{id:int}/prendre-en-charge")]
    public async Task<IActionResult> PrendreEnCharge(
        int id,
        [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] PrendreEnChargeRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Unauthorized(new { message = "Session analyste invalide." });
        }

        var alerte = await _dbContext.Alertes
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .FirstOrDefaultAsync(a => a.AlerteId == id, cancellationToken);

        if (alerte is null)
        {
            return NotFound(new { message = $"Alerte #{id} introuvable." });
        }

        string codeEnCours = StatutAlerteCode.EnCours.ToString();
        var statutEnCours = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .FirstAsync(s => s.Code == codeEnCours, cancellationToken);

        DateTime maintenant = DateTime.UtcNow;
        alerte.StatutAlerteId = statutEnCours.StatutAlerteId;
        alerte.DatePriseEnCharge ??= maintenant;
        alerte.PrisEnChargeParId = _contexteOrganisation.UtilisateurId.Value;

        if (!string.IsNullOrWhiteSpace(request?.Commentaire))
        {
            alerte.Commentaire = request.Commentaire.Trim();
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

        return Ok(new
        {
            message = $"Alerte #{alerte.AlerteId} prise en charge (statut : {statutEnCours.Libelle}).",
            alerteId = alerte.AlerteId,
            statutAlerteId = statutEnCours.StatutAlerteId,
            statutCode = statutEnCours.Code,
            statutLibelle = statutEnCours.Libelle
        });
    }

    [HttpPost("alertes/{id:int}/cloturer")]
    public async Task<IActionResult> Cloturer(
        int id,
        [FromBody] CloturerAlerteRequest request,
        CancellationToken cancellationToken = default)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Unauthorized(new { message = "Session analyste invalide." });
        }

        var alerte = await _dbContext.Alertes
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .FirstOrDefaultAsync(a => a.AlerteId == id, cancellationToken);

        if (alerte is null)
        {
            return NotFound(new { message = $"Alerte #{id} introuvable." });
        }

        var statutCible = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(s => s.StatutAlerteId == request.NouveauStatutAlerteId, cancellationToken);

        if (statutCible is null)
        {
            return BadRequest(new { message = "Statut d'alerte invalide." });
        }

        bool estCloture = string.Equals(statutCible.Code, StatutAlerteCode.Resolue.ToString(), StringComparison.OrdinalIgnoreCase)
                       || string.Equals(statutCible.Code, StatutAlerteCode.FauxPositif.ToString(), StringComparison.OrdinalIgnoreCase);

        if (!estCloture)
        {
            return BadRequest(new
            {
                message = "La clôture n'est autorisée que vers les statuts 'Résolue' ou 'FauxPositif'."
            });
        }

        DateTime maintenant = DateTime.UtcNow;
        alerte.StatutAlerteId = statutCible.StatutAlerteId;
        alerte.DatePriseEnCharge ??= maintenant;
        alerte.DateCloture = maintenant;
        alerte.PrisEnChargeParId = _contexteOrganisation.UtilisateurId.Value;

        if (!string.IsNullOrWhiteSpace(request.Commentaire))
        {
            alerte.Commentaire = request.Commentaire.Trim();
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

        return Ok(new
        {
            message = $"Alerte #{alerte.AlerteId} clôturée avec le statut '{statutCible.Libelle}'.",
            alerteId = alerte.AlerteId,
            statutAlerteId = statutCible.StatutAlerteId,
            statutCode = statutCible.Code,
            statutLibelle = statutCible.Libelle
        });
    }

    [HttpPost("alertes/bulk-action")]
    public async Task<IActionResult> BulkAction(
        [FromBody] BulkAlerteActionRequest request,
        CancellationToken cancellationToken = default)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Unauthorized(new { message = "Session analyste invalide." });
        }

        var ids = (request.AlerteIds ?? [])
            .Where(i => i > 0)
            .Distinct()
            .Take(100)
            .ToList();

        if (ids.Count == 0)
        {
            return BadRequest(new { message = "Sélectionnez au moins une alerte." });
        }

        string action = (request.Action ?? string.Empty).Trim();
        bool isTake = string.Equals(action, "PrendreEnCharge", StringComparison.OrdinalIgnoreCase);
        bool isResolue = string.Equals(action, StatutAlerteCode.Resolue.ToString(), StringComparison.OrdinalIgnoreCase);
        bool isFauxPositif = string.Equals(action, StatutAlerteCode.FauxPositif.ToString(), StringComparison.OrdinalIgnoreCase);

        if (!isTake && !isResolue && !isFauxPositif)
        {
            return BadRequest(new { message = "Action groupée non reconnue." });
        }

        string targetCode = isTake
            ? StatutAlerteCode.EnCours.ToString()
            : isResolue
                ? StatutAlerteCode.Resolue.ToString()
                : StatutAlerteCode.FauxPositif.ToString();

        var statutCible = await _dbContext.StatutAlertes
            .IgnoreQueryFilters()
            .FirstAsync(s => s.Code == targetCode, cancellationToken);

        var alertes = await _dbContext.Alertes
            .Include(a => a.StatutAlerte)
            .Include(a => a.Vulnerabilite)
                .ThenInclude(v => v.Projet)
            .Where(a => ids.Contains(a.AlerteId))
            .ToListAsync(cancellationToken);

        if (alertes.Count == 0)
        {
            return NotFound(new { message = "Aucune alerte accessible dans la sélection." });
        }

        DateTime maintenant = DateTime.UtcNow;
        string? note = string.IsNullOrWhiteSpace(request.Commentaire) ? null : request.Commentaire.Trim();
        var updated = new List<(int AlerteId, string CveId, string ProjetNom, int ProjetId, int VulnerabiliteId)>();
        int skipped = 0;

        foreach (var alerte in alertes)
        {
            bool estDejaCloturee =
                string.Equals(alerte.StatutAlerte.Code, StatutAlerteCode.Resolue.ToString(), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(alerte.StatutAlerte.Code, StatutAlerteCode.FauxPositif.ToString(), StringComparison.OrdinalIgnoreCase);

            if (estDejaCloturee)
            {
                skipped++;
                continue;
            }

            alerte.StatutAlerteId = statutCible.StatutAlerteId;
            alerte.DatePriseEnCharge ??= maintenant;
            alerte.PrisEnChargeParId = _contexteOrganisation.UtilisateurId.Value;

            if (!isTake)
            {
                alerte.DateCloture = maintenant;
            }

            if (note is not null)
            {
                alerte.Commentaire = note;
            }

            updated.Add((alerte.AlerteId, alerte.Vulnerabilite.CveId, alerte.Vulnerabilite.Projet.Nom, alerte.Vulnerabilite.ProjetId, alerte.VulnerabiliteId));
        }

        if (updated.Count > 0)
        {
            await _dbContext.SaveChangesAsync(cancellationToken);

            foreach (var u in updated)
            {
                string auditAction = isTake
                    ? "ALERTE_PRISE_EN_CHARGE_LOT"
                    : $"ALERTE_CLOTUREE_{statutCible.Code.ToUpperInvariant()}_LOT";

                await _auditService.EnregistrerAsync(
                    "ALERTE_SOC",
                    auditAction,
                    $"Alerte #{u.AlerteId} ({u.CveId})",
                    $"Traitement groupé : {statutCible.Libelle} | Projet : {u.ProjetNom} | Note : {note ?? "Aucune"}",
                    projetId: u.ProjetId,
                    vulnerabiliteId: u.VulnerabiliteId,
                    cancellationToken: cancellationToken);
            }
        }

        return Ok(new
        {
            updatedCount = updated.Count,
            skippedCount = skipped,
            message = skipped > 0
                ? $"{updated.Count} alerte(s) mise(s) à jour ({skipped} déjà clôturée(s) ignorée(s))."
                : $"{updated.Count} alerte(s) passée(s) au statut '{statutCible.Libelle}'."
        });
    }

    public class PrendreEnChargeRequest
    {
        [StringLength(2000, ErrorMessage = "Le commentaire ne peut pas dépasser 2000 caractères.")]
        public string? Commentaire { get; set; }
    }

    public class CloturerAlerteRequest
    {
        [Required(ErrorMessage = "Le nouveau statut de l'alerte est obligatoire.")]
        [Range(1, int.MaxValue, ErrorMessage = "Statut d'alerte invalide.")]
        public int NouveauStatutAlerteId { get; set; }

        [StringLength(2000, ErrorMessage = "Le commentaire ne peut pas dépasser 2000 caractères.")]
        public string? Commentaire { get; set; }
    }

    public class BulkAlerteActionRequest
    {
        [Required]
        public List<int> AlerteIds { get; set; } = new();

        [Required]
        public string Action { get; set; } = string.Empty;

        [StringLength(2000, ErrorMessage = "Le commentaire ne peut pas dépasser 2000 caractères.")]
        public string? Commentaire { get; set; }
    }
}