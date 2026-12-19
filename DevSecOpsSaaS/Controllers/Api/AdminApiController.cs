using System.ComponentModel.DataAnnotations;
using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers.Api;

[ApiController]
[Authorize(Roles = nameof(RoleCode.Admin))]
[IgnoreAntiforgeryToken]
[Route("api/admin")]
public class AdminApiController : ControllerBase
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;
    private readonly CleApiService _cleApiService;
    private readonly InvitationService _invitationService;
    private readonly ScoringService _scoringService;
    private readonly INotificateur _notificateur;

    public AdminApiController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService,
        CleApiService cleApiService,
        InvitationService invitationService,
        ScoringService scoringService,
        INotificateur notificateur)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
        _cleApiService = cleApiService;
        _invitationService = invitationService;
        _scoringService = scoringService;
        _notificateur = notificateur;
    }

    private IActionResult SessionInvalide() =>
        Unauthorized(new { message = "Authentification requise ou session organisation expir\u00E9e." });

    // ------------------------------------------------------------------
    // 1. DASHBOARD & CSV EXPORT
    // ------------------------------------------------------------------
    [HttpGet("dashboard")]
    public async Task<IActionResult> GetDashboard(CancellationToken cancellationToken)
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

        var corrigeesAvecDates = corrigees
            .Where(v => v.DateCorrection.HasValue && v.DateCorrection.Value >= v.DatePremiereDetection)
            .ToList();

        double? mttrHeures = corrigeesAvecDates.Count > 0
            ? Math.Round(corrigeesAvecDates.Average(v => (v.DateCorrection!.Value - v.DatePremiereDetection).TotalHours), 1)
            : null;

        int nbCritiquesInternet = ouvertes.Count(v => v.Gravite.Code == codeCritique && v.Projet.ExposeInternet);
        decimal penalite = ouvertes.Sum(v => v.ScoreReel * (v.Projet.ExposeInternet ? 1.5m : 1.0m))
            + enCours.Sum(v => v.ScoreReel * 0.5m);
        int postureScore = Math.Max(0, Math.Min(100, (int)Math.Round(100m - (penalite / 3m))));

        var actives = ouvertes.Concat(enCours).ToList();
        decimal moyBrut = actives.Count > 0 ? Math.Round(actives.Average(v => v.ScoreBrut), 2) : 0m;
        decimal moyReel = actives.Count > 0 ? Math.Round(actives.Average(v => v.ScoreReel), 2) : 0m;

        var activesInternet = actives.Where(v => v.Projet.ExposeInternet).ToList();
        var activesInterne = actives.Where(v => !v.Projet.ExposeInternet).ToList();
        decimal moyReelInternet = activesInternet.Count > 0 ? Math.Round(activesInternet.Average(v => v.ScoreReel), 2) : 0m;
        decimal moyReelInterne = activesInterne.Count > 0 ? Math.Round(activesInterne.Average(v => v.ScoreReel), 2) : 0m;

        var parOutil = vulns
            .GroupBy(v => string.IsNullOrWhiteSpace(v.AnalyseDetectee?.Outil) ? "Autre" : v.AnalyseDetectee.Outil)
            .OrderByDescending(g => g.Count())
            .ToDictionary(g => g.Key, g => g.Count());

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

        return Ok(vm);
    }

    [HttpGet("dashboard/export-csv")]
    public async Task<IActionResult> ExportVulnerabilitesCsv(CancellationToken cancellationToken)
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

    // ------------------------------------------------------------------
    // 2. PROJETS
    // ------------------------------------------------------------------
    [HttpGet("projets")]
    public async Task<IActionResult> GetProjets(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeDeveloppeur = RoleCode.Developpeur.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Utilisateurs)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new
            {
                projetId = p.ProjetId,
                nom = p.Nom,
                depotUrl = p.DepotUrl,
                criticiteId = p.CriticiteId,
                criticiteCode = p.Criticite.Code,
                criticiteLibelle = p.Criticite.Libelle,
                exposeInternet = p.ExposeInternet,
                nbDeveloppeurs = p.Utilisateurs.Count,
                developpeursSelectionnesIds = p.Utilisateurs.Select(u => u.UtilisateurId).ToList(),
                nbVulnerabilitesOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte)
            })
            .ToListAsync(cancellationToken);

        var criticites = await _dbContext.NiveauCriticites
            .IgnoreQueryFilters()
            .OrderBy(c => c.CriticiteId)
            .Select(c => new { id = c.CriticiteId, libelle = c.Libelle, code = c.Code })
            .ToListAsync(cancellationToken);

        var developpeurs = await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => u.EstActif && u.Role.Code == codeDeveloppeur)
            .OrderBy(u => u.Nom)
            .ThenBy(u => u.Prenom)
            .Select(u => new { id = u.UtilisateurId, label = $"{u.Prenom} {u.Nom} ({u.Email})" })
            .ToListAsync(cancellationToken);

        return Ok(new { projets, criticites, developpeurs });
    }

    [HttpPost("projets")]
    public async Task<IActionResult> CreateProjet(
        [FromBody] ProjetSaveRequest request,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
            return SessionInvalide();

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(request.DeveloppeursSelectionnesIds, cancellationToken);

        var projet = new Projet
        {
            Nom = request.Nom.Trim(),
            DepotUrl = request.DepotUrl.Trim(),
            CriticiteId = request.CriticiteId,
            ExposeInternet = request.ExposeInternet,
            DateCreation = DateTime.UtcNow,
            OrganisationId = _contexteOrganisation.OrganisationId.Value
        };

        foreach (var dev in developpeursValides)
            projet.Utilisateurs.Add(dev);

        _dbContext.Projets.Add(projet);
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_CREE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        return StatusCode(StatusCodes.Status201Created, new
        {
            projetId = projet.ProjetId,
            message = $"Projet '{projet.Nom}' cr\u00E9\u00E9 avec succ\u00E8s."
        });
    }

    [HttpPut("projets/{id:int}")]
    public async Task<IActionResult> UpdateProjet(
        int id,
        [FromBody] ProjetSaveRequest request,
        CancellationToken cancellationToken)
    {
        var projet = await _dbContext.Projets
            .Include(p => p.Utilisateurs)
            .FirstOrDefaultAsync(p => p.ProjetId == id, cancellationToken);

        if (projet is null)
            return NotFound(new { message = $"Projet #{id} introuvable." });

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(request.DeveloppeursSelectionnesIds, cancellationToken);

        projet.Nom = request.Nom.Trim();
        projet.DepotUrl = request.DepotUrl.Trim();
        projet.CriticiteId = request.CriticiteId;
        projet.ExposeInternet = request.ExposeInternet;

        projet.Utilisateurs.Clear();
        foreach (var dev in developpeursValides)
            projet.Utilisateurs.Add(dev);

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_MODIFIE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        return Ok(new { projetId = projet.ProjetId, message = $"Projet '{projet.Nom}' mis \u00E0 jour." });
    }

    private async Task<List<Utilisateur>> ObtenirDeveloppeursOrganisationAsync(
        IEnumerable<int>? idsSelectionnes,
        CancellationToken cancellationToken)
    {
        var idsSet = idsSelectionnes?.Distinct().ToHashSet() ?? new HashSet<int>();
        if (idsSet.Count == 0) return new List<Utilisateur>();

        string codeDeveloppeur = RoleCode.Developpeur.ToString();
        return await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => idsSet.Contains(u.UtilisateurId) && u.EstActif && u.Role.Code == codeDeveloppeur)
            .ToListAsync(cancellationToken);
    }

    // ------------------------------------------------------------------
    // 3. CLES API CI/CD
    // ------------------------------------------------------------------
    [HttpGet("cles-api")]
    public async Task<IActionResult> GetClesApi(CancellationToken cancellationToken)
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
            .Select(p => new { id = p.ProjetId, nom = p.Nom })
            .ToListAsync(cancellationToken);

        return Ok(new { cles, projets });
    }

    [HttpPost("cles-api")]
    public async Task<IActionResult> CreateCleApi(
        [FromBody] CreateCleApiRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            var resultat = await _cleApiService.GenererCleAsync(request.ProjetId, request.Nom.Trim(), cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "CLE_API_CREEE",
                $"{resultat.CleEntite.Nom} ({resultat.CleEntite.Prefixe}...)",
                $"Projet ID #{request.ProjetId}",
                projetId: request.ProjetId,
                cancellationToken: cancellationToken);

            return StatusCode(StatusCodes.Status201Created, new
            {
                cleEnClair = resultat.CleEnClair,
                clePipelineId = resultat.CleEntite.ClePipelineId,
                nom = resultat.CleEntite.Nom,
                prefixe = resultat.CleEntite.Prefixe,
                message = $"Cl\u00E9 '{resultat.CleEntite.Nom}' g\u00E9n\u00E9r\u00E9e. Copiez-la maintenant : elle ne sera plus affich\u00E9e en clair."
            });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new { message = ex.Message });
        }
    }

    [HttpPost("cles-api/{id:int}/revoquer")]
    public async Task<IActionResult> RevokeCleApi(int id, CancellationToken cancellationToken)
    {
        var cleInfo = await _dbContext.ClePipelines
            .Include(c => c.Projet)
            .FirstOrDefaultAsync(c => c.ClePipelineId == id, cancellationToken);

        bool revoquee = await _cleApiService.RevoquerCleAsync(id, cancellationToken);
        if (!revoquee || cleInfo is null)
            return NotFound(new { message = "Cl\u00E9 introuvable." });

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "CLE_API_REVOQUEE",
            $"{cleInfo.Nom} ({cleInfo.Prefixe}...)",
            $"Projet : {cleInfo.Projet.Nom}",
            projetId: cleInfo.ProjetId,
            cancellationToken: cancellationToken);

        return Ok(new { message = "Cl\u00E9 de pipeline r\u00E9voqu\u00E9e. Tout appel CI/CD utilisant cette cl\u00E9 sera rejet\u00E9 (401)." });
    }

    // ------------------------------------------------------------------
    // 4. UTILISATEURS & INVITATIONS
    // ------------------------------------------------------------------
    [HttpGet("utilisateurs")]
    public async Task<IActionResult> GetUtilisateurs(CancellationToken cancellationToken)
    {
        var roles = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .OrderBy(r => r.RoleId)
            .Select(r => new { id = r.RoleId, libelle = r.Libelle, code = r.Code })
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

        return Ok(new
        {
            currentUtilisateurId = _contexteOrganisation.UtilisateurId,
            utilisateurs,
            invitations,
            roles
        });
    }

    [HttpPost("utilisateurs/inviter")]
    public async Task<IActionResult> InviteUtilisateur(
        [FromBody] InviteUserRequest request,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue || !_contexteOrganisation.UtilisateurId.HasValue)
            return SessionInvalide();

        try
        {
            var invitation = await _invitationService.CreerInvitationAsync(
                _contexteOrganisation.OrganisationId.Value,
                _contexteOrganisation.UtilisateurId.Value,
                request.Email,
                request.RoleId,
                cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "INVITATION_EMISE",
                invitation.Email,
                $"Role ID #{invitation.RoleId} | Expiration {invitation.DateExpiration:dd/MM/yyyy}",
                cancellationToken: cancellationToken);

            return StatusCode(StatusCodes.Status201Created, new
            {
                invitationId = invitation.InvitationId,
                email = invitation.Email,
                jeton = invitation.Jeton,
                dateExpiration = invitation.DateExpiration,
                message = $"Invitation cr\u00E9\u00E9e pour {invitation.Email}."
            });
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return BadRequest(new { message = ex.Message });
        }
    }

    [HttpPost("utilisateurs/{id:int}/basculer-actif")]
    public async Task<IActionResult> ToggleUtilisateurActif(int id, CancellationToken cancellationToken)
    {
        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == id, cancellationToken);

        if (utilisateur is null)
            return NotFound(new { message = "Utilisateur introuvable." });

        if (_contexteOrganisation.UtilisateurId == utilisateur.UtilisateurId && utilisateur.EstActif)
        {
            return BadRequest(new { message = "Vous ne pouvez pas d\u00E9sactiver votre propre compte administrateur." });
        }

        utilisateur.EstActif = !utilisateur.EstActif;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            utilisateur.EstActif ? "COMPTE_ACTIVE" : "COMPTE_DESACTIVE",
            $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
            $"Nouveau statut : {(utilisateur.EstActif ? "Actif" : "Inactif")}",
            cancellationToken: cancellationToken);

        return Ok(new
        {
            utilisateurId = utilisateur.UtilisateurId,
            estActif = utilisateur.EstActif,
            message = $"Statut de {utilisateur.Email} mis \u00E0 jour ({(utilisateur.EstActif ? "Actif" : "Inactif")})."
        });
    }

    // ------------------------------------------------------------------
    // 5. PARAMETRES SCORING & ALERTES
    // ------------------------------------------------------------------
    [HttpGet("parametres")]
    public async Task<IActionResult> GetParametres(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
            return SessionInvalide();

        var p = await _scoringService.ObtenirOuCreerParametresAsync(_contexteOrganisation.OrganisationId.Value, cancellationToken);
        return Ok(new ParametreScoringViewModel
        {
            FacteurFaible = p.FacteurFaible,
            FacteurMoyenne = p.FacteurMoyenne,
            FacteurHaute = p.FacteurHaute,
            FacteurCritique = p.FacteurCritique,
            FacteurInternet = p.FacteurInternet,
            FacteurInterne = p.FacteurInterne,
            SeuilAlerte = p.SeuilAlerte,
            TelegramChatId = p.TelegramChatId
        });
    }

    [HttpPut("parametres")]
    public async Task<IActionResult> SaveParametres(
        [FromBody] ParametreScoringViewModel model,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
            return SessionInvalide();

        var paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        paramsEntite.FacteurFaible = model.FacteurFaible;
        paramsEntite.FacteurMoyenne = model.FacteurMoyenne;
        paramsEntite.FacteurHaute = model.FacteurHaute;
        paramsEntite.FacteurCritique = model.FacteurCritique;
        paramsEntite.FacteurInternet = model.FacteurInternet;
        paramsEntite.FacteurInterne = model.FacteurInterne;
        paramsEntite.SeuilAlerte = model.SeuilAlerte;
        paramsEntite.TelegramChatId = string.IsNullOrWhiteSpace(model.TelegramChatId) ? null : model.TelegramChatId.Trim();

        _dbContext.Attach(paramsEntite);
        _dbContext.Entry(paramsEntite).State = EntityState.Modified;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORING_MODIFIE",
            "Parametres de scoring & alertes",
            $"SeuilAlerte={model.SeuilAlerte:0.00} | FacteurCritique={model.FacteurCritique:0.00} | FacteurInternet={model.FacteurInternet:0.00}",
            cancellationToken: cancellationToken);

        return Ok(new { message = "Param\u00E8tres de scoring et d\u2019alerte enregistr\u00E9s.", parametres = model });
    }

    [HttpPost("parametres/recalculer")]
    public async Task<IActionResult> RecalculerScores(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
            return SessionInvalide();

        int nbMisesAJour = await _scoringService.RecalculerScoresOrganisationAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORES_RECALCULES",
            "Toutes les vulnerabilites",
            $"{nbMisesAJour} vulnerabilite(s) recalculee(s)",
            cancellationToken: cancellationToken);

        return Ok(new
        {
            nbMisesAJour,
            message = $"Recalcul termin\u00E9 : {nbMisesAJour} vuln\u00E9rabilit\u00E9(s) mise(s) \u00E0 jour."
        });
    }

    [HttpPost("parametres/tester-telegram")]
    public async Task<IActionResult> TesterTelegram(
        [FromBody] TestTelegramRequest? request,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
            return SessionInvalide();

        int orgId = _contexteOrganisation.OrganisationId.Value;

        var org = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .AsNoTracking()
            .FirstOrDefaultAsync(o => o.OrganisationId == orgId, cancellationToken);

        var paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(orgId, cancellationToken);
        string? chatId = !string.IsNullOrWhiteSpace(request?.TelegramChatId)
            ? request.TelegramChatId.Trim()
            : paramsEntite.TelegramChatId;

        var (ok, message) = await _notificateur.TesterConnexionAsync(
            chatId,
            cancellationToken,
            org?.TelegramBotToken,
            org?.Nom);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            ok ? "TEST_TELEGRAM_OK" : "TEST_TELEGRAM_ECHEC",
            string.IsNullOrWhiteSpace(chatId) ? "(Chat ID absent)" : chatId,
            message,
            cancellationToken: cancellationToken);

        return Ok(new { ok, message });
    }

    // ------------------------------------------------------------------
    // 6. HISTORIQUE AUDIT & CSV EXPORT
    // ------------------------------------------------------------------
    [HttpGet("historique")]
    public async Task<IActionResult> GetHistorique(
        [FromQuery] string? categorie = null,
        [FromQuery] string? recherche = null,
        CancellationToken cancellationToken = default)
    {
        var query = _dbContext.JournalAudits.AsQueryable();

        if (!string.IsNullOrWhiteSpace(categorie))
            query = query.Where(j => j.Categorie == categorie);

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

        return Ok(new { categorieFiltre = categorie, rechercheFiltre = recherche, evenements });
    }

    [HttpGet("historique/export-csv")]
    public async Task<IActionResult> ExportHistoriqueCsv(CancellationToken cancellationToken)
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

    // ------------------------------------------------------------------
    // REQUEST DTOS
    // ------------------------------------------------------------------
    public class ProjetSaveRequest
    {
        [Required(ErrorMessage = "Le nom du projet est obligatoire.")]
        [StringLength(150)]
        public string Nom { get; set; } = string.Empty;

        [Required(ErrorMessage = "L'URL du d\u00E9p\u00F4t est obligatoire.")]
        [Url(ErrorMessage = "URL de d\u00E9p\u00F4t invalide.")]
        [StringLength(500)]
        public string DepotUrl { get; set; } = string.Empty;

        [Required]
        [Range(1, int.MaxValue, ErrorMessage = "Veuillez s\u00E9lectionner un niveau de criticit\u00E9.")]
        public int CriticiteId { get; set; }

        public bool ExposeInternet { get; set; }
        public List<int> DeveloppeursSelectionnesIds { get; set; } = new();
    }

    public class CreateCleApiRequest
    {
        [Required(ErrorMessage = "Le libell\u00E9 de la cl\u00E9 est obligatoire.")]
        [StringLength(120)]
        public string Nom { get; set; } = string.Empty;

        [Range(1, int.MaxValue, ErrorMessage = "Le projet cible est obligatoire.")]
        public int ProjetId { get; set; }
    }

    public class InviteUserRequest
    {
        [Required(ErrorMessage = "L'email du collaborateur est obligatoire.")]
        [EmailAddress]
        [StringLength(256)]
        public string Email { get; set; } = string.Empty;

        [Range(1, int.MaxValue, ErrorMessage = "Veuillez s\u00E9lectionner un r\u00F4le valide.")]
        public int RoleId { get; set; }
    }

    public class TestTelegramRequest
    {
        [StringLength(100)]
        public string? TelegramChatId { get; set; }
    }
}