using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Compte;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace DevSecOpsSaaS.Controllers.Api;

[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/invitations")]
public class InvitationApiController : ControllerBase
{
    private readonly InvitationService _invitationService;
    private readonly JwtService _jwtService;
    private readonly AuditService _auditService;

    public InvitationApiController(
        InvitationService invitationService,
        JwtService jwtService,
        AuditService auditService)
    {
        _invitationService = invitationService;
        _jwtService = jwtService;
        _auditService = auditService;
    }

    [HttpGet("{jeton}")]
    public async Task<IActionResult> Verify(string jeton, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(jeton))
            return BadRequest(new { message = "Jeton d'invitation manquant." });

        var invitation = await _invitationService.ObtenirInvitationValideAsync(jeton, cancellationToken);
        if (invitation is null)
            return NotFound(new { message = "Ce lien d'invitation est invalide, expire ou a deja ete utilise." });

        return Ok(new
        {
            jeton = invitation.Jeton,
            email = invitation.Email,
            nomOrganisation = invitation.Organisation.Nom,
            libelleRole = invitation.Role.Libelle,
            dateExpiration = invitation.DateExpiration
        });
    }

    [HttpPost("accept")]
    public async Task<IActionResult> Accept(
        [FromBody] AcceptInvitationRequest request,
        CancellationToken cancellationToken)
    {
        var invitation = await _invitationService.ObtenirInvitationValideAsync(request.Jeton, cancellationToken);
        if (invitation is null)
            return NotFound(new { message = "Ce lien d'invitation est invalide, expire ou a deja ete utilise." });

        var vm = new AccepterInvitationViewModel
        {
            Jeton = invitation.Jeton,
            Email = invitation.Email,
            NomOrganisation = invitation.Organisation.Nom,
            LibelleRole = invitation.Role.Libelle,
            Prenom = request.Prenom,
            Nom = request.Nom,
            Telephone = request.Telephone,
            MotDePasse = request.MotDePasse,
            ConfirmationMotDePasse = request.ConfirmationMotDePasse
        };

        try
        {
            var (utilisateur, codeRole) = await _invitationService.AccepterInvitationAsync(vm, cancellationToken);

            string jwt = _jwtService.GenererJeton(utilisateur, codeRole);
            Response.Cookies.Append(_jwtService.NomCookie, jwt, new CookieOptions
            {
                HttpOnly = true,
                Secure = Request.IsHttps,
                SameSite = SameSiteMode.Strict,
                Expires = DateTimeOffset.UtcNow.AddMinutes(_jwtService.DureeMinutes)
            });

            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "INVITATION_ACCEPTEE",
                $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
                $"Compte active avec le role {invitation.Role.Libelle} (via SPA)",
                utilisateur.OrganisationId,
                utilisateur.UtilisateurId,
                $"{utilisateur.Prenom} {utilisateur.Nom}",
                cancellationToken: cancellationToken);

            string canonicalRole = Enum.TryParse<RoleCode>(codeRole, ignoreCase: true, out var parsed)
                ? parsed.ToString()
                : codeRole;

            return Ok(new
            {
                authenticated = true,
                message = $"Bienvenue dans {invitation.Organisation.Nom} !",
                user = new
                {
                    utilisateurId = utilisateur.UtilisateurId,
                    organisationId = utilisateur.OrganisationId,
                    organisationNom = invitation.Organisation.Nom,
                    email = utilisateur.Email,
                    prenom = utilisateur.Prenom,
                    nom = utilisateur.Nom,
                    role = canonicalRole,
                    roleLibelle = invitation.Role.Libelle
                }
            });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new { message = ex.Message });
        }
    }

    public class AcceptInvitationRequest
    {
        [Required]
        public string Jeton { get; set; } = string.Empty;

        [Required(ErrorMessage = "Le prenom est obligatoire.")]
        [StringLength(100)]
        public string Prenom { get; set; } = string.Empty;

        [Required(ErrorMessage = "Le nom est obligatoire.")]
        [StringLength(100)]
        public string Nom { get; set; } = string.Empty;

        [Phone(ErrorMessage = "Numero de telephone invalide.")]
        [StringLength(30)]
        public string? Telephone { get; set; }

        [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
        [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
        public string MotDePasse { get; set; } = string.Empty;

        [Required]
        [Compare(nameof(MotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
        public string ConfirmationMotDePasse { get; set; } = string.Empty;
    }
}