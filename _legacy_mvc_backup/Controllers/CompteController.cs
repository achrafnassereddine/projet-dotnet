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