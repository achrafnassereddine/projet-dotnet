using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/organisations")]
public class OrganisationsApiController : ControllerBase
{
    private const string OwnerCookieName = "saas_owner_session";
    private const string OwnerKeyHeader = "X-Owner-Key";
    private const string ProtectorPurpose = "DevSecOpsSaaS.TelegramBotToken.v1";

    private readonly DevSecOpsContext _dbContext;
    private readonly IConfiguration _configuration;
    private readonly IDataProtector _tokenProtector;
    private readonly AuditService _auditService;

    public OrganisationsApiController(
        DevSecOpsContext dbContext,
        IConfiguration configuration,
        IDataProtectionProvider dataProtectionProvider,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _configuration = configuration;
        _tokenProtector = dataProtectionProvider.CreateProtector(ProtectorPurpose);
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> GetAll(CancellationToken cancellationToken)
    {
        if (VerifierAccesOwner() is { } erreurAuth) return erreurAuth;

        DateTime maintenant = DateTime.UtcNow;
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeAdmin = RoleCode.Admin.ToString();

        var roleAdmin = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(r => r.Code == codeAdmin, cancellationToken);

        int roleAdminId = roleAdmin?.RoleId ?? -1;

        var items = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .OrderByDescending(o => o.OrganisationId)
            .Select(o => new OrganisationApiDto
            {
                OrganisationId = o.OrganisationId,
                Nom = o.Nom,
                DateCreation = o.DateCreation,
                EmailAdmin = o.Utilisateurs
                    .Where(u => u.RoleId == roleAdminId)
                    .OrderBy(u => u.UtilisateurId)
                    .Select(u => u.Email)
                    .FirstOrDefault()
                    ?? o.Invitations
                        .Where(i => i.RoleId == roleAdminId && !i.EstUtilisee)
                        .OrderByDescending(i => i.DateExpiration)
                        .Select(i => i.Email)
                        .FirstOrDefault(),
                TelegramBotTokenConfigured = !string.IsNullOrWhiteSpace(o.TelegramBotToken),
                TelegramChatId = o.ParametreScoring != null ? o.ParametreScoring.TelegramChatId : null,
                TelegramConfigure = o.ParametreScoring != null && !string.IsNullOrWhiteSpace(o.ParametreScoring.TelegramChatId),
                SeuilAlerte = o.ParametreScoring != null ? o.ParametreScoring.SeuilAlerte : 8.00m,
                FacteurFaible = o.ParametreScoring != null ? o.ParametreScoring.FacteurFaible : 1.00m,
                FacteurMoyenne = o.ParametreScoring != null ? o.ParametreScoring.FacteurMoyenne : 1.50m,
                FacteurHaute = o.ParametreScoring != null ? o.ParametreScoring.FacteurHaute : 2.00m,
                FacteurCritique = o.ParametreScoring != null ? o.ParametreScoring.FacteurCritique : 2.50m,
                FacteurInternet = o.ParametreScoring != null ? o.ParametreScoring.FacteurInternet : 1.50m,
                FacteurInterne = o.ParametreScoring != null ? o.ParametreScoring.FacteurInterne : 1.00m,
                NbUtilisateurs = o.Utilisateurs.Count,
                NbProjets = o.Projets.Count,
                NbClesActives = o.Projets.SelectMany(p => p.ClePipelines).Count(c => !c.EstRevoquee),
                NbVulnerabilitesOuvertes = o.Projets.SelectMany(p => p.Vulnerabilites)
                    .Count(v => v.StatutVulnerabilite.Code == codeOuverte),
                InvitationAdminEnAttente = o.Invitations
                    .Where(i => !i.EstUtilisee && i.DateExpiration > maintenant)
                    .Select(i => i.Jeton)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        foreach (var item in items)
        {
            if (!string.IsNullOrEmpty(item.InvitationAdminEnAttente))
            {
                item.LienActivation = Url.Action(
                    "AccepterInvitation",
                    "Compte",
                    new { area = "", jeton = item.InvitationAdminEnAttente },
                    Request.Scheme) ?? $"/Compte/AccepterInvitation?jeton={item.InvitationAdminEnAttente}";
            }
        }

        return Ok(items);
    }

    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateOrganisationRequest request,
        CancellationToken cancellationToken)
    {
        if (VerifierAccesOwner() is { } erreurAuth) return erreurAuth;

        string nomOrg = request.NomOrganisation.Trim();
        string emailAdmin = request.EmailAdmin.Trim().ToLowerInvariant();

        bool orgExiste = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .AnyAsync(o => o.Nom.ToLower() == nomOrg.ToLower(), cancellationToken);
        if (orgExiste)
            return Conflict(new { message = "Une organisation porte deja ce nom." });

        bool emailExiste = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(u => u.Email.ToLower() == emailAdmin, cancellationToken);
        if (emailExiste)
            return Conflict(new { message = "Cet email est deja associe a un compte existant." });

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
            return BadRequest(new { message = "Aucun compte Admin de reference n'existe encore en base pour l'emission d'invitation." });

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            var organisation = new Organisation
            {
                Nom = nomOrg,
                DateCreation = DateTime.UtcNow,
                TelegramBotToken = string.IsNullOrWhiteSpace(request.TelegramBotToken)
                    ? null
                    : _tokenProtector.Protect(request.TelegramBotToken.Trim())
            };
            _dbContext.Organisations.Add(organisation);
            await _dbContext.SaveChangesAsync(cancellationToken);

            var scoring = new ParametreScoring
            {
                OrganisationId = organisation.OrganisationId,
                FacteurFaible = request.FacteurFaible,
                FacteurMoyenne = request.FacteurMoyenne,
                FacteurHaute = request.FacteurHaute,
                FacteurCritique = request.FacteurCritique,
                FacteurInternet = request.FacteurInternet,
                FacteurInterne = request.FacteurInterne,
                SeuilAlerte = request.SeuilAlerte,
                TelegramChatId = string.IsNullOrWhiteSpace(request.TelegramChatId)
                    ? null
                    : request.TelegramChatId.Trim()
            };
            _dbContext.ParametreScorings.Add(scoring);

            string jetonUnique = $"inv_org_{Guid.NewGuid():N}";
            _dbContext.Invitations.Add(new Invitation
            {
                Email = emailAdmin,
                RoleId = roleAdmin.RoleId,
                Jeton = jetonUnique,
                DateExpiration = DateTime.UtcNow.AddDays(7),
                EstUtilisee = false,
                OrganisationId = organisation.OrganisationId,
                InviteParId = inviteParId
            });

            await _dbContext.SaveChangesAsync(cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "TENANT_PROVISIONNE",
                organisation.Nom,
                $"Invitation Admin generee pour {emailAdmin} via API",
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

            return StatusCode(StatusCodes.Status201Created, new OrganisationApiDto
            {
                OrganisationId = organisation.OrganisationId,
                Nom = organisation.Nom,
                DateCreation = organisation.DateCreation,
                EmailAdmin = emailAdmin,
                TelegramBotTokenConfigured = !string.IsNullOrWhiteSpace(organisation.TelegramBotToken),
                TelegramChatId = scoring.TelegramChatId,
                TelegramConfigure = !string.IsNullOrWhiteSpace(scoring.TelegramChatId),
                SeuilAlerte = scoring.SeuilAlerte,
                FacteurFaible = scoring.FacteurFaible,
                FacteurMoyenne = scoring.FacteurMoyenne,
                FacteurHaute = scoring.FacteurHaute,
                FacteurCritique = scoring.FacteurCritique,
                FacteurInternet = scoring.FacteurInternet,
                FacteurInterne = scoring.FacteurInterne,
                InvitationAdminEnAttente = jetonUnique,
                LienActivation = lienActivation
            });
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }

    [HttpPut("{id:int}")]
    public async Task<IActionResult> Update(
        int id,
        [FromBody] UpdateOrganisationRequest request,
        CancellationToken cancellationToken)
    {
        if (VerifierAccesOwner() is { } erreurAuth) return erreurAuth;

        var organisation = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .Include(o => o.ParametreScoring)
            .FirstOrDefaultAsync(o => o.OrganisationId == id, cancellationToken);

        if (organisation is null)
            return NotFound(new { message = $"Organisation #{id} introuvable." });

        string nomOrg = request.NomOrganisation.Trim();
        bool doublon = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .AnyAsync(o => o.OrganisationId != id && o.Nom.ToLower() == nomOrg.ToLower(), cancellationToken);
        if (doublon)
            return Conflict(new { message = "Une autre organisation porte deja ce nom." });

        organisation.Nom = nomOrg;
        if (!string.IsNullOrWhiteSpace(request.TelegramBotToken))
        {
            organisation.TelegramBotToken = _tokenProtector.Protect(request.TelegramBotToken.Trim());
        }

        var scoring = organisation.ParametreScoring;
        if (scoring is null)
        {
            scoring = new ParametreScoring { OrganisationId = organisation.OrganisationId };
            _dbContext.ParametreScorings.Add(scoring);
        }

        scoring.FacteurFaible = request.FacteurFaible;
        scoring.FacteurMoyenne = request.FacteurMoyenne;
        scoring.FacteurHaute = request.FacteurHaute;
        scoring.FacteurCritique = request.FacteurCritique;
        scoring.FacteurInternet = request.FacteurInternet;
        scoring.FacteurInterne = request.FacteurInterne;
        scoring.SeuilAlerte = request.SeuilAlerte;
        scoring.TelegramChatId = string.IsNullOrWhiteSpace(request.TelegramChatId)
            ? null
            : request.TelegramChatId.Trim();

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "TENANT_MODIFIE",
            organisation.Nom,
            $"SeuilAlerte={scoring.SeuilAlerte:0.00} | ChatId={(scoring.TelegramChatId ?? "null")}",
            organisation.OrganisationId,
            null,
            "SaaS Owner",
            cancellationToken: cancellationToken);

        return Ok(new OrganisationApiDto
        {
            OrganisationId = organisation.OrganisationId,
            Nom = organisation.Nom,
            DateCreation = organisation.DateCreation,
            EmailAdmin = request.EmailAdmin,
            TelegramBotTokenConfigured = !string.IsNullOrWhiteSpace(organisation.TelegramBotToken),
            TelegramChatId = scoring.TelegramChatId,
            TelegramConfigure = !string.IsNullOrWhiteSpace(scoring.TelegramChatId),
            SeuilAlerte = scoring.SeuilAlerte,
            FacteurFaible = scoring.FacteurFaible,
            FacteurMoyenne = scoring.FacteurMoyenne,
            FacteurHaute = scoring.FacteurHaute,
            FacteurCritique = scoring.FacteurCritique,
            FacteurInternet = scoring.FacteurInternet,
            FacteurInterne = scoring.FacteurInterne
        });
    }

    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id, CancellationToken cancellationToken)
    {
        if (VerifierAccesOwner() is { } erreurAuth) return erreurAuth;

        var organisation = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(o => o.OrganisationId == id, cancellationToken);

        if (organisation is null)
            return NotFound(new { message = $"Organisation #{id} introuvable." });

        string nom = organisation.Nom;
        _dbContext.Organisations.Remove(organisation);

        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            return Conflict(new
            {
                message = "Suppression impossible : des projets, utilisateurs ou journaux d'audit dependent encore de cette organisation."
            });
        }

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "TENANT_SUPPRIME",
            nom,
            $"Organisation #{id} supprimee via API",
            null,
            null,
            "SaaS Owner",
            cancellationToken: cancellationToken);

        return NoContent();
    }

    private IActionResult? VerifierAccesOwner()
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                message = "SaasOwner:MasterKey n'est pas configure dans user-secrets."
            });
        }

        if (Request.Headers.TryGetValue(OwnerKeyHeader, out var headerValues))
        {
            string? provided = headerValues.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(provided) && ComparerTempsConstant(provided, masterKey))
                return null;
        }

        if (Request.Cookies.TryGetValue(OwnerCookieName, out string? cookieVal)
            && !string.IsNullOrWhiteSpace(cookieVal)
            && ComparerTempsConstant(cookieVal, CalculerSignatureOwner(masterKey)))
        {
            return null;
        }

        return Unauthorized(new
        {
            message = "Authentification SaaS Owner requise : fournissez l'en-tete X-Owner-Key ou connectez-vous sur /owner/login."
        });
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

    public class CreateOrganisationRequest
    {
        [Required(ErrorMessage = "Le nom de l'organisation est obligatoire.")]
        [StringLength(150)]
        public string NomOrganisation { get; set; } = string.Empty;

        [Required(ErrorMessage = "L'adresse email du premier Admin est obligatoire.")]
        [EmailAddress(ErrorMessage = "Adresse email invalide.")]
        [StringLength(180)]
        public string EmailAdmin { get; set; } = string.Empty;

        public string? TelegramBotToken { get; set; }
        public string? TelegramChatId { get; set; }

        [Range(0.01, 100.0)]
        public decimal SeuilAlerte { get; set; } = 8.00m;

        [Range(0.10, 10.0)] public decimal FacteurFaible { get; set; } = 1.00m;
        [Range(0.10, 10.0)] public decimal FacteurMoyenne { get; set; } = 1.50m;
        [Range(0.10, 10.0)] public decimal FacteurHaute { get; set; } = 2.00m;
        [Range(0.10, 10.0)] public decimal FacteurCritique { get; set; } = 2.50m;
        [Range(0.10, 10.0)] public decimal FacteurInternet { get; set; } = 1.50m;
        [Range(0.10, 10.0)] public decimal FacteurInterne { get; set; } = 1.00m;
    }

    public class UpdateOrganisationRequest
    {
        [Required(ErrorMessage = "Le nom de l'organisation est obligatoire.")]
        [StringLength(150)]
        public string NomOrganisation { get; set; } = string.Empty;

        public string? EmailAdmin { get; set; }
        public string? TelegramBotToken { get; set; }
        public string? TelegramChatId { get; set; }

        [Range(0.01, 100.0)]
        public decimal SeuilAlerte { get; set; } = 8.00m;

        [Range(0.10, 10.0)] public decimal FacteurFaible { get; set; } = 1.00m;
        [Range(0.10, 10.0)] public decimal FacteurMoyenne { get; set; } = 1.50m;
        [Range(0.10, 10.0)] public decimal FacteurHaute { get; set; } = 2.00m;
        [Range(0.10, 10.0)] public decimal FacteurCritique { get; set; } = 2.50m;
        [Range(0.10, 10.0)] public decimal FacteurInternet { get; set; } = 1.50m;
        [Range(0.10, 10.0)] public decimal FacteurInterne { get; set; } = 1.00m;
    }

    public class OrganisationApiDto
    {
        public int OrganisationId { get; set; }
        public string Nom { get; set; } = string.Empty;
        public DateTime DateCreation { get; set; }
        public string? EmailAdmin { get; set; }
        public bool TelegramBotTokenConfigured { get; set; }
        public string? TelegramChatId { get; set; }
        public bool TelegramConfigure { get; set; }
        public decimal SeuilAlerte { get; set; }
        public decimal FacteurFaible { get; set; }
        public decimal FacteurMoyenne { get; set; }
        public decimal FacteurHaute { get; set; }
        public decimal FacteurCritique { get; set; }
        public decimal FacteurInternet { get; set; }
        public decimal FacteurInterne { get; set; }
        public int NbUtilisateurs { get; set; }
        public int NbProjets { get; set; }
        public int NbClesActives { get; set; }
        public int NbVulnerabilitesOuvertes { get; set; }
        public string? InvitationAdminEnAttente { get; set; }
        public string? LienActivation { get; set; }
    }
}