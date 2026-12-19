using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Dev;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Dev.Controllers;

[Area("Dev")]
[Authorize(Roles = nameof(RoleCode.Developpeur))]
public class ProjetsController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public ProjetsController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
        string codeEnCours = StatutVulnerabiliteCode.EnCoursCorrection.ToString();

        var projets = await _dbContext.Projets
            .Include(p => p.Criticite)
            .Include(p => p.Analyses)
            .Include(p => p.Vulnerabilites)
                .ThenInclude(v => v.StatutVulnerabilite)
            .OrderBy(p => p.Nom)
            .Select(p => new DevProjetItemViewModel
            {
                ProjetId = p.ProjetId,
                Nom = p.Nom,
                DepotUrl = p.DepotUrl,
                CriticiteLibelle = p.Criticite.Libelle,
                ExposeInternet = p.ExposeInternet,
                NbOuvertes = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeOuverte),
                NbEnCours = p.Vulnerabilites.Count(v => v.StatutVulnerabilite.Code == codeEnCours),
                DerniereAnalyseDate = p.Analyses
                    .OrderByDescending(a => a.DateAnalyse)
                    .Select(a => (DateTime?)a.DateAnalyse)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        return View(projets);
    }
}