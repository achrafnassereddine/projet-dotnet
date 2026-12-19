using System.Security.Cryptography;
using System.Text;
using DevSecOpsSaaS.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Controllers.Api;

[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/owner/historique")]
public class OwnerHistoriqueApiController : ControllerBase
{
    private const string OwnerCookieName = "saas_owner_session";
    private const string OwnerKeyHeader = "X-Owner-Key";

    private readonly DevSecOpsContext _dbContext;
    private readonly IConfiguration _configuration;

    public OwnerHistoriqueApiController(
        DevSecOpsContext dbContext,
        IConfiguration configuration)
    {
        _dbContext = dbContext;
        _configuration = configuration;
    }

    [HttpGet]
    public async Task<IActionResult> Get(
        [FromQuery] string? categorie = null,
        [FromQuery] string? recherche = null,
        CancellationToken cancellationToken = default)
    {
        if (VerifierAccesOwner() is { } erreurAuth) return erreurAuth;

        var query = _dbContext.JournalAudits
            .IgnoreQueryFilters()
            .Include(j => j.Organisation)
            .AsQueryable();

        if (!string.IsNullOrWhiteSpace(categorie))
            query = query.Where(j => j.Categorie == categorie);

        if (!string.IsNullOrWhiteSpace(recherche))
        {
            string terme = recherche.Trim().ToLower();
            query = query.Where(j =>
                j.ActeurNom.ToLower().Contains(terme) ||
                j.Cible.ToLower().Contains(terme) ||
                j.Action.ToLower().Contains(terme) ||
                (j.Details != null && j.Details.ToLower().Contains(terme)));
        }

        var entrees = await query
            .OrderByDescending(j => j.DateAction)
            .Take(200)
            .Select(j => new
            {
                journalAuditId = j.JournalAuditId,
                organisationId = j.OrganisationId,
                organisationNom = j.Organisation != null ? j.Organisation.Nom : "Plateforme",
                acteurNom = j.ActeurNom,
                categorie = j.Categorie,
                action = j.Action,
                cible = j.Cible,
                details = j.Details,
                dateAction = j.DateAction
            })
            .ToListAsync(cancellationToken);

        return Ok(new { evenements = entrees });
    }

    private IActionResult? VerifierAccesOwner()
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { message = "SaasOwner:MasterKey non configure." });

        if (Request.Headers.TryGetValue(OwnerKeyHeader, out var headerValues))
        {
            string? provided = headerValues.FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(provided) && ComparerTempsConstant(provided, masterKey))
                return null;
        }

        if (Request.Cookies.TryGetValue(OwnerCookieName, out string? cookieVal)
            && !string.IsNullOrWhiteSpace(cookieVal)
            && ComparerTempsConstant(cookieVal, CalculerSignatureOwner(masterKey)))
        {
            return null;
        }

        return Unauthorized(new { message = "Authentification SaaS Owner requise." });
    }

    private static string CalculerSignatureOwner(string masterKey)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"DevSecOpsSaaS.Owner::{masterKey}"));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool ComparerTempsConstant(string a, string b)
    {
        byte[] ba = Encoding.UTF8.GetBytes(a);
        byte[] bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}