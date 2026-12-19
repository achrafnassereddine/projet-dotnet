using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers.Api;

[ApiController]
[Authorize]
[IgnoreAntiforgeryToken]
[Route("api/profil")]
public class ProfilApiController : ControllerBase
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;

    public ProfilApiController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
    }

    [HttpGet]
    public async Task<IActionResult> Get(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
            return Unauthorized();

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
            return NotFound(new { message = "Utilisateur introuvable." });

        return Ok(new
        {
            email = utilisateur.Email,
            nomOrganisation = utilisateur.Organisation.Nom,
            libelleRole = utilisateur.Role.Libelle,
            dateCreation = utilisateur.DateCreation,
            prenom = utilisateur.Prenom,
            nom = utilisateur.Nom,
            telephone = utilisateur.Telephone
        });
    }

    [HttpPut]
    public async Task<IActionResult> Update(
        [FromBody] UpdateProfilRequest request,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
            return Unauthorized();

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
            return NotFound(new { message = "Utilisateur introuvable." });

        utilisateur.Prenom = request.Prenom.Trim();
        utilisateur.Nom = request.Nom.Trim();
        utilisateur.Telephone = string.IsNullOrWhiteSpace(request.Telephone) ? null : request.Telephone.Trim();

        await _dbContext.SaveChangesAsync(cancellationToken);

        return Ok(new
        {
            message = "Profil mis a jour avec succes.",
            profil = new
            {
                email = utilisateur.Email,
                nomOrganisation = utilisateur.Organisation.Nom,
                libelleRole = utilisateur.Role.Libelle,
                dateCreation = utilisateur.DateCreation,
                prenom = utilisateur.Prenom,
                nom = utilisateur.Nom,
                telephone = utilisateur.Telephone
            }
        });
    }

    [HttpPost("mot-de-passe")]
    public async Task<IActionResult> ChangePassword(
        [FromBody] ChangePasswordRequest request,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
            return Unauthorized();

        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
            return NotFound(new { message = "Utilisateur introuvable." });

        if (!utilisateur.MotDePasseHash.StartsWith("$2")
            || !BCrypt.Net.BCrypt.Verify(request.MotDePasseActuel, utilisateur.MotDePasseHash))
        {
            return BadRequest(new { message = "Le mot de passe actuel est incorrect." });
        }

        utilisateur.MotDePasseHash = BCrypt.Net.BCrypt.HashPassword(request.NouveauMotDePasse);
        await _dbContext.SaveChangesAsync(cancellationToken);

        return Ok(new { message = "Mot de passe modifie avec succes." });
    }

    public class UpdateProfilRequest
    {
        [Required(ErrorMessage = "Le prenom est obligatoire.")]
        [StringLength(100)]
        public string Prenom { get; set; } = string.Empty;

        [Required(ErrorMessage = "Le nom est obligatoire.")]
        [StringLength(100)]
        public string Nom { get; set; } = string.Empty;

        [Phone(ErrorMessage = "Numero de telephone invalide.")]
        [StringLength(30)]
        public string? Telephone { get; set; }
    }

    public class ChangePasswordRequest
    {
        [Required(ErrorMessage = "Le mot de passe actuel est obligatoire.")]
        public string MotDePasseActuel { get; set; } = string.Empty;

        [Required(ErrorMessage = "Le nouveau mot de passe est obligatoire.")]
        [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
        public string NouveauMotDePasse { get; set; } = string.Empty;

        [Required]
        [Compare(nameof(NouveauMotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
        public string ConfirmationNouveauMotDePasse { get; set; } = string.Empty;
    }
}