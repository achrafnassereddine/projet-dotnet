using System.Security.Claims;
using DevSecOpsSaaS.Models.Enums;

namespace DevSecOpsSaaS.Services;

public class ContexteOrganisation
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public ContexteOrganisation(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    private ClaimsPrincipal? User => _httpContextAccessor.HttpContext?.User;

    private string? TrouverClaim(params string[] noms)
    {
        if (User == null)
        {
            return null;
        }

        foreach (var nom in noms)
        {
            var claim = User.Claims.FirstOrDefault(c =>
                string.Equals(c.Type, nom, StringComparison.OrdinalIgnoreCase));
            if (claim != null && !string.IsNullOrWhiteSpace(claim.Value))
            {
                return claim.Value;
            }
        }

        return null;
    }

    public int? OrganisationId
    {
        get
        {
            string? val = TrouverClaim("orgId", "OrganisationId", "organisationId", "organisation_id", "org_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int OrganisationIdCourante => OrganisationId ?? 0;

    public int? UtilisateurId
    {
        get
        {
            string? val = TrouverClaim(ClaimTypes.NameIdentifier, "sub", "UtilisateurId", "utilisateurId", "utilisateur_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int? ProjetIdPipeline
    {
        get
        {
            string? val = TrouverClaim("ProjetId", "projetId", "projet_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public int? ClePipelineId
    {
        get
        {
            string? val = TrouverClaim("ClePipelineId", "clePipelineId", "cle_pipeline_id");
            return int.TryParse(val, out int id) && id > 0 ? id : null;
        }
    }

    public RoleCode? Role
    {
        get
        {
            string? val = TrouverClaim(ClaimTypes.Role, "role");
            return Enum.TryParse<RoleCode>(val, ignoreCase: true, out var role) ? role : null;
        }
    }

    public bool EstAuthentifieHumain =>
        User?.Identity?.IsAuthenticated == true
        && OrganisationId.HasValue
        && UtilisateurId.HasValue
        && Role.HasValue;

    public bool EstAdmin => EstAuthentifieHumain && Role == RoleCode.Admin;
    public bool EstDeveloppeur => EstAuthentifieHumain && Role == RoleCode.Developpeur;
    public bool EstAnalysteSoc => EstAuthentifieHumain && Role == RoleCode.AnalysteSOC;
}