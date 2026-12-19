using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Dev;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Dev.Controllers;

[Area("Dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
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
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();
        string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();

        var vm = new DevDashboardViewModel
        {
            NbProjetsAffectes = await _dbContext.Projets
                .CountAsync(cancellationToken),

            NbVulnerabilitesOuvertes = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeOuverte, cancellationToken),

            NbVulnerabilitesEnCours = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeEnCours, cancellationToken),

            NbVulnerabilitesCorrigees = await _dbContext.Vulnerabilites
                .CountAsync(v => v.StatutVulnerabilite.Code == codeCorrigee, cancellationToken)
        };

        return View(vm);
    }
}