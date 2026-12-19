using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Profil;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers;

[Authorize]
public class ProfilController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;

    public ProfilController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        var vm = new ProfilViewModel
        {
            Email = utilisateur.Email,
            NomOrganisation = utilisateur.Organisation.Nom,
            LibelleRole = utilisateur.Role.Libelle,
            DateCreation = utilisateur.DateCreation,
            Prenom = utilisateur.Prenom,
            Nom = utilisateur.Nom,
            Telephone = utilisateur.Telephone
        };

        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> MettreAJour(ProfilViewModel model, CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        var utilisateur = await _dbContext.Utilisateurs
            .Include(u => u.Organisation)
            .Include(u => u.Role)
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        model.Email = utilisateur.Email;
        model.NomOrganisation = utilisateur.Organisation.Nom;
        model.LibelleRole = utilisateur.Role.Libelle;
        model.DateCreation = utilisateur.DateCreation;

        if (!ModelState.IsValid)
        {
            return View("Index", model);
        }

        utilisateur.Prenom = model.Prenom.Trim();
        utilisateur.Nom = model.Nom.Trim();
        utilisateur.Telephone = string.IsNullOrWhiteSpace(model.Telephone) ? null : model.Telephone.Trim();

        await _dbContext.SaveChangesAsync(cancellationToken);
        TempData["Succes"] = "Profil mis a jour avec succes.";
        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public IActionResult ChangerMotDePasse()
    {
        return View(new ChangerMotDePasseViewModel());
    }

    [HttpPost]
    public async Task<IActionResult> ChangerMotDePasse(
        ChangerMotDePasseViewModel model,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            return View(model);
        }

        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == _contexteOrganisation.UtilisateurId.Value, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        if (!utilisateur.MotDePasseHash.StartsWith("$2")
            || !BCrypt.Net.BCrypt.Verify(model.MotDePasseActuel, utilisateur.MotDePasseHash))
        {
            ModelState.AddModelError(nameof(model.MotDePasseActuel), "Le mot de passe actuel est incorrect.");
            return View(model);
        }

        utilisateur.MotDePasseHash = BCrypt.Net.BCrypt.HashPassword(model.NouveauMotDePasse);
        await _dbContext.SaveChangesAsync(cancellationToken);

        TempData["Succes"] = "Mot de passe modifie avec succes.";
        return RedirectToAction(nameof(Index));
    }
}