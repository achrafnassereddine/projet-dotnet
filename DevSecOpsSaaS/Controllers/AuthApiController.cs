using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/auth")]
public class AuthApiController : ControllerBase
{
    private readonly DevSecOpsContext _dbContext;
    private readonly JwtService _jwtService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public AuthApiController(
        DevSecOpsContext dbContext,
        JwtService jwtService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _jwtService = jwtService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet("me")]
    public async Task<IActionResult> Me(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.EstAuthentifieHumain
            || !_contexteOrganisation.UtilisateurId.HasValue
            || !_contexteOrganisation.OrganisationId.HasValue)
        {
            return Ok(new { authenticated = false, user = (object?)null });
        }

        int userId = _contexteOrganisation.UtilisateurId.Value;
        int orgId = _contexteOrganisation.OrganisationId.Value;

        var utilisateur = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == userId && u.EstActif, cancellationToken);

        if (utilisateur is null)
        {
            return Ok(new { authenticated = false, user = (object?)null });
        }

        string? organisationNom = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .Where(o => o.OrganisationId == orgId)
            .Select(o => o.Nom)
            .FirstOrDefaultAsync(cancellationToken);

        return Ok(new
        {
            authenticated = true,
            user = MapUser(utilisateur, organisationNom)
        });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(
        [FromBody] LoginRequest request,
        CancellationToken cancellationToken)
    {
        string emailNormalise = request.Email.Trim().ToLowerInvariant();

        var utilisateur = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.Email.ToLower() == emailNormalise, cancellationToken);

        bool motDePasseValide = utilisateur is not null
            && utilisateur.EstActif
            && !string.IsNullOrWhiteSpace(utilisateur.MotDePasseHash)
            && utilisateur.MotDePasseHash.StartsWith("$2")
            && BCrypt.Net.BCrypt.Verify(request.MotDePasse, utilisateur.MotDePasseHash);

        if (!motDePasseValide || utilisateur is null)
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "CONNEXION_ECHOUEE",
                emailNormalise,
                "Tentative de connexion echouee via API React (identifiants invalides ou compte desactive).",
                utilisateur?.OrganisationId,
                utilisateur?.UtilisateurId,
                emailNormalise,
                cancellationToken: cancellationToken);

            return Unauthorized(new { message = "Identifiants invalides ou compte desactive." });
        }

        DeposerCookieJwt(utilisateur, utilisateur.Role.Code);

        string? organisationNom = await _dbContext.Organisations
            .IgnoreQueryFilters()
            .Where(o => o.OrganisationId == utilisateur.OrganisationId)
            .Select(o => o.Nom)
            .FirstOrDefaultAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "AUTHENTIFICATION",
            "CONNEXION_REUSSIE",
            $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
            $"Role : {utilisateur.Role.Libelle} (via SPA)",
            utilisateur.OrganisationId,
            utilisateur.UtilisateurId,
            $"{utilisateur.Prenom} {utilisateur.Nom}",
            cancellationToken: cancellationToken);

        return Ok(new
        {
            authenticated = true,
            user = MapUser(utilisateur, organisationNom)
        });
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        if (_contexteOrganisation.EstAuthentifieHumain)
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "DECONNEXION",
                $"Utilisateur #{_contexteOrganisation.UtilisateurId}",
                $"Role : {_contexteOrganisation.Role} (via SPA)",
                cancellationToken: cancellationToken);
        }

        Response.Cookies.Delete(_jwtService.NomCookie, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = Request.IsHttps
        });

        return Ok(new { authenticated = false });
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

    private static object MapUser(Utilisateur u, string? organisationNom)
    {
        string roleCode = Enum.TryParse<RoleCode>(u.Role.Code, ignoreCase: true, out var parsed)
            ? parsed.ToString()
            : u.Role.Code;

        return new
        {
            utilisateurId = u.UtilisateurId,
            organisationId = u.OrganisationId,
            organisationNom = organisationNom ?? string.Empty,
            email = u.Email,
            prenom = u.Prenom,
            nom = u.Nom,
            role = roleCode,
            roleLibelle = u.Role.Libelle
        };
    }

    public class LoginRequest
    {
        [Required(ErrorMessage = "L'adresse email est obligatoire.")]
        [EmailAddress(ErrorMessage = "Adresse email invalide.")]
        public string Email { get; set; } = string.Empty;

        [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
        public string MotDePasse { get; set; } = string.Empty;
    }
}