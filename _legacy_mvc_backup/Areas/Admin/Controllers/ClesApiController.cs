using DevSecOpsSaaS.Data;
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
public class ClesApiController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly CleApiService _cleApiService;
    private readonly AuditService _auditService;

    public ClesApiController(
        DevSecOpsContext dbContext,
        CleApiService cleApiService,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _cleApiService = cleApiService;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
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
            .Select(p => new SelectListItem
            {
                Value = p.ProjetId.ToString(),
                Text = p.Nom
            })
            .ToListAsync(cancellationToken);

        ViewBag.NouvelleCleForm = new CreerCleApiViewModel { ProjetsDisponibles = projets };
        ViewBag.ProjetsDisponibles = projets;
        return View(cles);
    }

    [HttpPost]
    public async Task<IActionResult> Creer(CreerCleApiViewModel model, CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
        {
            TempData["Erreur"] = "Veuillez renseigner un nom de cle et selectionner un projet valide.";
            return RedirectToAction(nameof(Index));
        }

        try
        {
            var resultat = await _cleApiService.GenererCleAsync(model.ProjetId, model.Nom, cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "CLE_API_CREEE",
                $"{resultat.CleEntite.Nom} ({resultat.CleEntite.Prefixe}...)",
                $"Projet ID #{model.ProjetId}",
                projetId: model.ProjetId,
                cancellationToken: cancellationToken);

            TempData["CleGenereeUneFois"] = resultat.CleEnClair;
            TempData["Succes"] = $"Cle '{resultat.CleEntite.Nom}' generee. Copiez-la maintenant : elle ne sera plus affichee en clair.";
            return RedirectToAction(nameof(Index));
        }
        catch (KeyNotFoundException ex)
        {
            TempData["Erreur"] = ex.Message;
            return RedirectToAction(nameof(Index));
        }
    }

    [HttpPost]
    public async Task<IActionResult> Revoquer(int id, CancellationToken cancellationToken)
    {
        var cleInfo = await _dbContext.ClePipelines
            .Include(c => c.Projet)
            .FirstOrDefaultAsync(c => c.ClePipelineId == id, cancellationToken);

        bool revoquee = await _cleApiService.RevoquerCleAsync(id, cancellationToken);
        if (!revoquee || cleInfo is null)
        {
            return NotFound();
        }

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "CLE_API_REVOQUEE",
            $"{cleInfo.Nom} ({cleInfo.Prefixe}...)",
            $"Projet : {cleInfo.Projet.Nom}",
            projetId: cleInfo.ProjetId,
            cancellationToken: cancellationToken);

        TempData["Succes"] = "Cle de pipeline revoquee. Tout appel CI/CD utilisant cette cle sera rejete (401).";
        return RedirectToAction(nameof(Index));
    }
}