using System.Security.Claims;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Services;

public class AuditService
{
    private readonly DevSecOpsContext _dbContext;
    private readonly ContexteOrganisation _contexte;
    private readonly IHttpContextAccessor _httpContextAccessor;

    public AuditService(
        DevSecOpsContext dbContext,
        ContexteOrganisation contexte,
        IHttpContextAccessor httpContextAccessor)
    {
        _dbContext = dbContext;
        _contexte = contexte;
        _httpContextAccessor = httpContextAccessor;
    }

    public async Task EnregistrerAsync(
        string categorie,
        string action,
        string cible,
        string? details = null,
        int? organisationId = null,
        int? utilisateurId = null,
        string? acteurNom = null,
        int? projetId = null,
        int? vulnerabiliteId = null,
        CancellationToken cancellationToken = default)
    {
        int? orgIdEffectif = organisationId ?? _contexte.OrganisationId;
        int? userIdEffectif = utilisateurId ?? _contexte.UtilisateurId;

        string acteurEffectif = !string.IsNullOrWhiteSpace(acteurNom)
            ? acteurNom.Trim()
            : ResoudreActeurCourant();

        var entree = new JournalAudit
        {
            OrganisationId = orgIdEffectif,
            UtilisateurId = userIdEffectif,
            ProjetId = projetId,
            VulnerabiliteId = vulnerabiliteId,
            ActeurNom = acteurEffectif.Length > 150 ? acteurEffectif[..150] : acteurEffectif,
            Categorie = categorie.Length > 50 ? categorie[..50] : categorie,
            Action = action.Length > 100 ? action[..100] : action,
            Cible = cible.Length > 200 ? cible[..200] : cible,
            Details = details is null ? null : (details.Length > 1000 ? details[..1000] : details),
            DateAction = DateTime.UtcNow
        };

        _dbContext.JournalAudits.Add(entree);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    private string ResoudreActeurCourant()
    {
        var user = _httpContextAccessor.HttpContext?.User;
        if (user?.Identity?.IsAuthenticated == true)
        {
            string? email = user.FindFirst(ClaimTypes.Email)?.Value
                ?? user.FindFirst("email")?.Value;
            if (!string.IsNullOrWhiteSpace(email))
            {
                return email;
            }

            if (_contexte.UtilisateurId.HasValue)
            {
                return $"Utilisateur #{_contexte.UtilisateurId.Value}";
            }
        }

        return "Systeme";
    }
}