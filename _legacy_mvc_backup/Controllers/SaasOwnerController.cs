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

[AllowAnonymous]
public class SaasOwnerController : Controller
{
    private const string OwnerCookieName = "saas_owner_session";
    private readonly DevSecOpsContext _dbContext;
    private readonly IConfiguration _configuration;
    private const string ProtectorPurpose = "DevSecOpsSaaS.TelegramBotToken.v1";
    private readonly AuditService _auditService;
    private readonly IDataProtector _tokenProtector;

    public SaasOwnerController(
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
                DateCreation = DateTime.UtcNow,
                TelegramBotToken = string.IsNullOrWhiteSpace(nouveauTenant.TelegramBotToken) ? null : _tokenProtector.Protect(nouveauTenant.TelegramBotToken.Trim())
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
        public string? TelegramBotToken { get; set; }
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

