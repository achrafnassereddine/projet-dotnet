using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Route("api/dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
public class DevApiController : ControllerBase
{
    private readonly DevSecOpsContext _dbContext;
    private readonly AuditService _auditService;

    public DevApiController(DevSecOpsContext dbContext, AuditService auditService)
    {
        _dbContext = dbContext;
        _auditService = auditService;
    }

    [HttpGet("dashboard")]
    public async Task<IActionResult> GetDashboard(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();

        var dto = new
        {
            nbProjetsAffectes = await _dbContext.Projets
                .CountAsync(cancellationToken),
            nbVulnerabilitesOuvertes = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeOuverte, cancellationToken),
            nbVulnerabilitesEnCours = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeEnCours, cancellationToken),
            nbVulnerabilitesCorrigees = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeCorrigee, cancellationToken)
        };

        return Ok(dto);
    }

    [HttpGet("projets")]
    public async Task<IActionResult> GetProjets(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Analyses)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new
            {
                projetId = p.ProjetId,
                nom = p.Nom,
                depotUrl = p.DepotUrl,
                criticiteLibelle = p.Criticite.Libelle,
                exposeInternet = p.ExposeInternet,
                nbOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte),
                nbEnCours = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeEnCours),
                derniereAnalyseDate = p.Analyses
                    .OrderByDescending(a => a.DateAnalyse)
                    .Select(a => (DateTime?)a.DateAnalyse)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        return Ok(projets);
    }

    [HttpGet("vulnerabilites")]
    public async Task<IActionResult> GetVulnerabilites(
        [FromQuery] int? projetId = null,
        [FromQuery] int? statutId = null,
        [FromQuery] string? statutCode = null,
        CancellationToken cancellationToken = default)
    {
        if (projetId.HasValue)
        {
            bool projetAccessible = await _dbContext.Projets
                .AnyAsync(p => p.ProjetId == projetId.Value, cancellationToken);

            if (!projetAccessible)
            {
                return StatusCode(StatusCodes.Status403Forbidden, new
                {
                    message = "Acces refuse a ce projet."
                });
            }
        }

        var projetsAffectes = await _dbContext.Projets
            .OrderBy(p => p.Nom)
            .Select(p => new
            {
                value = p.ProjetId,
                text = p.Nom
            })
            .ToListAsync(cancellationToken);

        var statutsDisponibles = await _dbContext.StatutVulnerabilites
            .IgnoreQueryFilters()
            .OrderBy(s => s.StatutVulnerabiliteId)
            .Select(s => new
            {
                value = s.StatutVulnerabiliteId,
                code = s.Code,
                text = s.Libelle
            })
            .ToListAsync(cancellationToken);

        int? effectiveStatutId = statutId;
        if (!effectiveStatutId.HasValue && !string.IsNullOrWhiteSpace(statutCode))
        {
            var match = statutsDisponibles.FirstOrDefault(s =>
                string.Equals(s.code, statutCode.Trim(), StringComparison.OrdinalIgnoreCase));
            effectiveStatutId = match?.value;
        }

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

        if (effectiveStatutId.HasValue)
        {
            query = query.Where(v => v.StatutVulnerabiliteId == effectiveStatutId.Value);
        }

        var vulnsRaw = await query
            .OrderByDescending(v => v.ScoreReel)
            .ThenByDescending(v => v.DatePremiereDetection)
            .Select(v => new
            {
                v.VulnerabiliteId,
                v.ProjetId,
                ProjetNom = v.Projet.Nom,
                v.CveId,
                v.Titre,
                v.Package,
                v.Fichier,
                v.Ligne,
                v.ScoreBrut,
                v.ScoreReel,
                GraviteCode = v.Gravite.Code,
                GraviteLibelle = v.Gravite.Libelle,
                v.StatutVulnerabiliteId,
                StatutCode = v.StatutVulnerabilite.Code,
                StatutLibelle = v.StatutVulnerabilite.Libelle,
                v.DatePremiereDetection,
                v.Recommandation,
                OutilDetection = v.AnalyseDetectee != null ? v.AnalyseDetectee.Outil : null,
                DepotUrl = v.Projet != null ? v.Projet.DepotUrl : null,
                BrancheDetection = v.AnalyseDetectee != null ? v.AnalyseDetectee.Branche : null,
                CommitShaDetection = v.AnalyseDetectee != null ? v.AnalyseDetectee.CommitSha : null
            })
            .ToListAsync(cancellationToken);

        var vulnIds = vulnsRaw.Select(v => v.VulnerabiliteId).ToList();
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

        var vulnerabilites = vulnsRaw.Select(v => new
        {
            vulnerabiliteId = v.VulnerabiliteId,
            projetId = v.ProjetId,
            projetNom = v.ProjetNom,
            cveId = v.CveId,
            titre = v.Titre,
            package = v.Package,
            fichier = v.Fichier,
            ligne = v.Ligne,
            scoreBrut = v.ScoreBrut,
            scoreReel = v.ScoreReel,
            graviteCode = v.GraviteCode,
            graviteLibelle = v.GraviteLibelle,
            statutVulnerabiliteId = v.StatutVulnerabiliteId,
            statutCode = v.StatutCode,
            statutLibelle = v.StatutLibelle,
            datePremiereDetection = v.DatePremiereDetection,
            recommandation = v.Recommandation,
            outilDetection = v.OutilDetection,
            depotUrl = v.DepotUrl,
            brancheDetection = v.BrancheDetection,
            commitShaDetection = v.CommitShaDetection,
            historique = auditsByVuln.TryGetValue(v.VulnerabiliteId, out var hist) ? hist : []
        }).ToList();

        return Ok(new
        {
            projetIdFiltre = projetId,
            statutIdFiltre = effectiveStatutId,
            projetsAffectes,
            statutsDisponibles,
            vulnerabilites
        });
    }

    [HttpPost("vulnerabilites/{id:int}/passer-en-cours")]
    public async Task<IActionResult> PasserEnCours(int id, CancellationToken cancellationToken)
    {
        var vuln = await _dbContext.Vulnerabilites
            .Include(v => v.StatutVulnerabilite)
            .Include(v => v.Projet)
            .FirstOrDefaultAsync(v => v.VulnerabiliteId == id, cancellationToken);

        if (vuln is null)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new
            {
                message = "Vulnerabilite introuvable ou hors de votre organisation."
            });
        }

        if (string.Equals(vuln.StatutVulnerabilite.Code, StatutVulnerabiliteCode.Corrigee.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            return BadRequest(new
            {
                message = "Une vulnerabilite deja corrigee ne peut pas repasser en cours de correction."
            });
        }

        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        var statutEnCours = await _dbContext.StatutVulnerabilites
            .IgnoreQueryFilters()
            .FirstAsync(s => s.Code == codeEnCours, cancellationToken);

        if (vuln.StatutVulnerabiliteId == statutEnCours.StatutVulnerabiliteId)
        {
            return Ok(new
            {
                message = $"La vulnerabilite {vuln.CveId} est deja en cours de correction.",
                vulnerabiliteId = vuln.VulnerabiliteId,
                statutVulnerabiliteId = statutEnCours.StatutVulnerabiliteId,
                statutCode = statutEnCours.Code,
                statutLibelle = statutEnCours.Libelle
            });
        }

        string ancienCode = vuln.StatutVulnerabilite.Code;
        vuln.StatutVulnerabiliteId = statutEnCours.StatutVulnerabiliteId;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "VULNERABILITE",
            "VULN_PRISE_EN_CHARGE",
            $"{vuln.Projet.Nom} · {vuln.CveId}",
            $"Statut : {ancienCode} -> {codeEnCours} ({vuln.Package})",
            projetId: vuln.ProjetId,
            vulnerabiliteId: vuln.VulnerabiliteId,
            cancellationToken: cancellationToken);

        return Ok(new
        {
            message = $"Vulnerabilite {vuln.CveId} passee au statut '{statutEnCours.Libelle}'.",
            vulnerabiliteId = vuln.VulnerabiliteId,
            statutVulnerabiliteId = statutEnCours.StatutVulnerabiliteId,
            statutCode = statutEnCours.Code,
            statutLibelle = statutEnCours.Libelle
        });
    }
}