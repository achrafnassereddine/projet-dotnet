using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class ProjetsController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public ProjetsController(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Utilisateurs)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new ProjetListeItemViewModel
            {
                ProjetId = p.ProjetId,
                Nom = p.Nom,
                DepotUrl = p.DepotUrl,
                CriticiteCode = p.Criticite.Code,
                CriticiteLibelle = p.Criticite.Libelle,
                ExposeInternet = p.ExposeInternet,
                NbDeveloppeurs = p.Utilisateurs.Count,
                NbVulnerabilitesOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte)
            })
            .ToListAsync(cancellationToken);

        return View(projets);
    }

    [HttpGet]
    public async Task<IActionResult> Creer(CancellationToken cancellationToken)
    {
        var vm = await HydraterFormulaireAsync(new ProjetFormViewModel(), cancellationToken);
        return View("Formulaire", vm);
    }

    [HttpPost]
    public async Task<IActionResult> Creer(ProjetFormViewModel model, CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            var vmInvalide = await HydraterFormulaireAsync(model, cancellationToken);
            return View("Formulaire", vmInvalide);
        }

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(
            model.DeveloppeursSelectionnesIds,
            cancellationToken);

        var projet = new Projet
        {
            Nom = model.Nom.Trim(),
            DepotUrl = model.DepotUrl.Trim(),
            CriticiteId = model.CriticiteId,
            ExposeInternet = model.ExposeInternet,
            DateCreation = DateTime.UtcNow,
            OrganisationId = _contexteOrganisation.OrganisationId.Value
        };

        foreach (var dev in developpeursValides)
        {
            projet.Utilisateurs.Add(dev);
        }

        _dbContext.Projets.Add(projet);
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_CREE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Projet '{projet.Nom}' cree avec succes.";
        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public async Task<IActionResult> Modifier(int id, CancellationToken cancellationToken)
    {
        var projet = await _dbContext.Projets
            .Include(p => p.Utilisateurs)
            .FirstOrDefaultAsync(p => p.ProjetId == id, cancellationToken);

        if (projet is null)
        {
            return NotFound();
        }

        var vm = new ProjetFormViewModel
        {
            ProjetId = projet.ProjetId,
            Nom = projet.Nom,
            DepotUrl = projet.DepotUrl,
            CriticiteId = projet.CriticiteId,
            ExposeInternet = projet.ExposeInternet,
            DeveloppeursSelectionnesIds = projet.Utilisateurs.Select(u => u.UtilisateurId).ToList()
        };

        vm = await HydraterFormulaireAsync(vm, cancellationToken);
        return View("Formulaire", vm);
    }

    [HttpPost]
    public async Task<IActionResult> Modifier(int id, ProjetFormViewModel model, CancellationToken cancellationToken)
    {
        if (id != model.ProjetId && model.ProjetId.HasValue)
        {
            return BadRequest();
        }

        var projet = await _dbContext.Projets
            .Include(p => p.Utilisateurs)
            .FirstOrDefaultAsync(p => p.ProjetId == id, cancellationToken);

        if (projet is null)
        {
            return NotFound();
        }

        model.ProjetId = projet.ProjetId;

        if (!ModelState.IsValid)
        {
            var vmInvalide = await HydraterFormulaireAsync(model, cancellationToken);
            return View("Formulaire", vmInvalide);
        }

        var developpeursValides = await ObtenirDeveloppeursOrganisationAsync(
            model.DeveloppeursSelectionnesIds,
            cancellationToken);

        projet.Nom = model.Nom.Trim();
        projet.DepotUrl = model.DepotUrl.Trim();
        projet.CriticiteId = model.CriticiteId;
        projet.ExposeInternet = model.ExposeInternet;

        projet.Utilisateurs.Clear();
        foreach (var dev in developpeursValides)
        {
            projet.Utilisateurs.Add(dev);
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "PROJET_MODIFIE",
            projet.Nom,
            $"Exposition Internet: {(projet.ExposeInternet ? "Oui" : "Non")} | {developpeursValides.Count} dev(s) affecte(s)",
            projetId: projet.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Projet '{projet.Nom}' mis a jour.";
        return RedirectToAction(nameof(Index));
    }

    private async Task<List<Utilisateur>> ObtenirDeveloppeursOrganisationAsync(
        IEnumerable<int> idsSelectionnes,
        CancellationToken cancellationToken)
    {
        var idsSet = idsSelectionnes?.Distinct().ToHashSet() ?? new HashSet<int>();
        if (idsSet.Count == 0)
        {
            return new List<Utilisateur>();
        }

        string codeDeveloppeur = RoleCode.Developpeur.ToString();

        return await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => idsSet.Contains(u.UtilisateurId)
                        && u.EstActif
                        && u.Role.Code == codeDeveloppeur)
            .ToListAsync(cancellationToken);
    }

    private async Task<ProjetFormViewModel> HydraterFormulaireAsync(
        ProjetFormViewModel vm,
        CancellationToken cancellationToken)
    {
        vm.CriticitesDisponibles = await _dbContext.NiveauCriticites
            .IgnoreQueryFilters()
            .OrderBy(c => c.CriticiteId)
            .Select(c => new SelectListItem
            {
                Value = c.CriticiteId.ToString(),
                Text = c.Libelle
            })
            .ToListAsync(cancellationToken);

        string codeDeveloppeur = RoleCode.Developpeur.ToString();

        vm.DeveloppeursDisponibles = await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .Where(u => u.EstActif && u.Role.Code == codeDeveloppeur)
            .OrderBy(u => u.Nom)
            .ThenBy(u => u.Prenom)
            .Select(u => new SelectListItem
            {
                Value = u.UtilisateurId.ToString(),
                Text = $"{u.Prenom} {u.Nom} ({u.Email})"
            })
            .ToListAsync(cancellationToken);

        return vm;
    }
}