using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class ParametresController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ScoringService _scoringService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public ParametresController(
        DevSecOpsContext dbContext,
        ScoringService scoringService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _scoringService = scoringService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        ParametreScoring paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        ParametreScoringViewModel vm = MapperVersViewModel(paramsEntite);
        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> Enregistrer(
        ParametreScoringViewModel model,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            return View("Index", model);
        }

        ParametreScoring paramsEntite = await _scoringService.ObtenirOuCreerParametresAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        paramsEntite.FacteurFaible = model.FacteurFaible;
        paramsEntite.FacteurMoyenne = model.FacteurMoyenne;
        paramsEntite.FacteurHaute = model.FacteurHaute;
        paramsEntite.FacteurCritique = model.FacteurCritique;
        paramsEntite.FacteurInternet = model.FacteurInternet;
        paramsEntite.FacteurInterne = model.FacteurInterne;
        paramsEntite.SeuilAlerte = model.SeuilAlerte;
        paramsEntite.TelegramChatId = string.IsNullOrWhiteSpace(model.TelegramChatId)
            ? null
            : model.TelegramChatId.Trim();

        _dbContext.Attach(paramsEntite);
        _dbContext.Entry(paramsEntite).State = EntityState.Modified;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORING_MODIFIE",
            "Parametres de scoring & alertes",
            $"SeuilAlerte={model.SeuilAlerte:0.00} | FacteurCritique={model.FacteurCritique:0.00} | FacteurInternet={model.FacteurInternet:0.00}",
            cancellationToken: cancellationToken);

        TempData["Succes"] = "Parametres de scoring et d'alerte enregistres.";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> Recalculer(CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue)
        {
            return Challenge();
        }

        int nbMisesAJour = await _scoringService.RecalculerScoresOrganisationAsync(
            _contexteOrganisation.OrganisationId.Value,
            cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            "SCORES_RECALCULES",
            "Toutes les vulnerabilites",
            $"{nbMisesAJour} vulnerabilite(s) recalculee(s)",
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Recalcul termine : {nbMisesAJour} vulnerabilite(s) mise(s) a jour.";
        return RedirectToAction(nameof(Index));
    }

    private static ParametreScoringViewModel MapperVersViewModel(ParametreScoring p) => new()
    {
        FacteurFaible = p.FacteurFaible,
        FacteurMoyenne = p.FacteurMoyenne,
        FacteurHaute = p.FacteurHaute,
        FacteurCritique = p.FacteurCritique,
        FacteurInternet = p.FacteurInternet,
        FacteurInterne = p.FacteurInterne,
        SeuilAlerte = p.SeuilAlerte,
        TelegramChatId = p.TelegramChatId
    };
}