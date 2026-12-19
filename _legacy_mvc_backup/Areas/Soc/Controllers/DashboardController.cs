using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Soc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Soc.Controllers;

[Area("Soc")]
[Authorize(Roles = nameof(RoleCode.AnalysteSOC))]
public class DashboardController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public DashboardController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeNouvelle = StatutAlerteCode.Nouvelle.ToString();
        string codeEnCours = StatutAlerteCode.EnCours.ToString();
        string codeResolue = StatutAlerteCode.Resolue.ToString();
        string codeFauxPositif = StatutAlerteCode.FauxPositif.ToString();

        var alertes = await _dbContext.Alertes
            .Include(a => a.StatutAlerte)
            .Include(a => a.Vulnerabilite)
            .ToListAsync(cancellationToken);

        decimal scoreMaxActif = alertes
            .Where(a => a.StatutAlerte.Code == codeNouvelle || a.StatutAlerte.Code == codeEnCours)
            .Select(a => (decimal?)a.Vulnerabilite.ScoreReel)
            .Max() ?? 0m;

        var vm = new SocDashboardViewModel
        {
            NbAlertesNouvelles = alertes.Count(a => a.StatutAlerte.Code == codeNouvelle),
            NbAlertesEnCours = alertes.Count(a => a.StatutAlerte.Code == codeEnCours),
            NbAlertesResolues = alertes.Count(a => a.StatutAlerte.Code == codeResolue),
            NbFauxPositifs = alertes.Count(a => a.StatutAlerte.Code == codeFauxPositif),
            ScoreMaxActif = scoreMaxActif
        };

        return View(vm);
    }
}