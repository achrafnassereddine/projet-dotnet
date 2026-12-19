using System.Text;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class HistoriqueController : Controller
{
    private readonly DevSecOpsContext _dbContext;

    public HistoriqueController(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    [HttpGet]
    public async Task<IActionResult> Index(
        string? categorie = null,
        string? recherche = null,
        CancellationToken cancellationToken = default)
    {
        var query = _dbContext.JournalAudits.AsQueryable();

        if (!string.IsNullOrWhiteSpace(categorie))
        {
            query = query.Where(j => j.Categorie == categorie);
        }

        if (!string.IsNullOrWhiteSpace(recherche))
        {
            string terme = recherche.Trim().ToLower();
            query = query.Where(j =>
                j.ActeurNom.ToLower().Contains(terme) ||
                j.Cible.ToLower().Contains(terme) ||
                j.Action.ToLower().Contains(terme) ||
                (j.Details != null && j.Details.ToLower().Contains(terme)));
        }

        var evenements = await query
            .OrderByDescending(j => j.DateAction)
            .Take(250)
            .Select(j => new AuditLogItemViewModel
            {
                JournalAuditId = j.JournalAuditId,
                ActeurNom = j.ActeurNom,
                Categorie = j.Categorie,
                Action = j.Action,
                Cible = j.Cible,
                Details = j.Details,
                DateAction = j.DateAction
            })
            .ToListAsync(cancellationToken);

        var vm = new HistoriqueAuditViewModel
        {
            CategorieFiltre = categorie,
            RechercheFiltre = recherche,
            Evenements = evenements
        };

        return View(vm);
    }

    [HttpGet]
    public async Task<IActionResult> ExporterCsv(CancellationToken cancellationToken)
    {
        var logs = await _dbContext.JournalAudits
            .OrderByDescending(j => j.DateAction)
            .ToListAsync(cancellationToken);

        var sb = new StringBuilder();
        sb.AppendLine("DateUTC;Categorie;Action;Acteur;Cible;Details");

        foreach (var l in logs)
        {
            string cibleClean = l.Cible.Replace(";", ",");
            string detailsClean = (l.Details ?? "").Replace(";", ",").Replace("\r", " ").Replace("\n", " ");
            sb.AppendLine($"{l.DateAction:yyyy-MM-dd HH:mm:ss};{l.Categorie};{l.Action};{l.ActeurNom};{cibleClean};{detailsClean}");
        }

        byte[] bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        return File(bytes, "text/csv; charset=utf-8", $"DevSecOps_JournalAudit_{DateTime.UtcNow:yyyyMMdd_HHmm}.csv");
    }
}