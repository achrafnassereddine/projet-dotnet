using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using DevSecOpsSaaS.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DevSecOpsSaaS.Security;

public class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
    public const string SchemeName = "ApiKey";
}

public class ApiKeyAuthenticationHandler : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    private const string FailureReasonItemKey = "__ApiKeyAuthFailure";
    private readonly DevSecOpsContext _dbContext;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        DevSecOpsContext dbContext)
        : base(options, logger, encoder)
    {
        _dbContext = dbContext;
    }

    private AuthenticateResult FailWithReason(string message)
    {
        Context.Items[FailureReasonItemKey] = message;
        return AuthenticateResult.Fail(message);
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
        {
            return FailWithReason("En-t\u00EAte Authorization manquant.");
        }

        string? headerValue = authHeaderValues.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(headerValue)
            || !headerValue.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return FailWithReason("Format Authorization attendu : Bearer <cle_api>.");
        }

        string rawApiKey = headerValue["Bearer ".Length..].Trim();
        if (string.IsNullOrWhiteSpace(rawApiKey))
        {
            return FailWithReason("Cl\u00E9 API vide.");
        }

        string hashCle = CalculerSha256Hex(rawApiKey);

        // IgnoreQueryFilters car aucun cookie JWT humain n'est present lors d'un appel pipeline CI/CD
        var cleInfo = await _dbContext.ClePipelines
            .IgnoreQueryFilters()
            .Where(c => c.HashCle == hashCle && !c.EstRevoquee)
            .Select(c => new
            {
                c.ClePipelineId,
                c.ProjetId,
                c.Projet.OrganisationId,
                c.Projet.Nom
            })
            .FirstOrDefaultAsync(Context.RequestAborted);

        if (cleInfo is null)
        {
            return FailWithReason("Cl\u00E9 API invalide ou r\u00E9voqu\u00E9e.");
        }

        var claims = new List<Claim>
        {
            new("clePipelineId", cleInfo.ClePipelineId.ToString()),
            new("projetId", cleInfo.ProjetId.ToString()),
            new("orgId", cleInfo.OrganisationId.ToString()),
            new("authType", ApiKeyAuthenticationOptions.SchemeName)
        };

        var identity = new ClaimsIdentity(claims, ApiKeyAuthenticationOptions.SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, ApiKeyAuthenticationOptions.SchemeName);

        return AuthenticateResult.Success(ticket);
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        string reason = Context.Items.TryGetValue(FailureReasonItemKey, out var value)
            && value is string msg
            && !string.IsNullOrWhiteSpace(msg)
            ? msg
            : "Cl\u00E9 API pipeline manquante, invalide ou r\u00E9voqu\u00E9e.";

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.ContentType = "application/json; charset=utf-8";
        Response.Headers.WWWAuthenticate = "Bearer realm=\"DevSecOpsSaaS CI/CD\"";
        await Response.WriteAsJsonAsync(new { message = reason });
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        Response.ContentType = "application/json; charset=utf-8";
        await Response.WriteAsJsonAsync(new
        {
            message = "Acc\u00E8s refus\u00E9 : cette cl\u00E9 API n\u2019est pas autoris\u00E9e pour cette ressource."
        });
    }

    public static string CalculerSha256Hex(string valeur)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(valeur));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}