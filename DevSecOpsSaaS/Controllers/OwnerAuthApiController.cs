using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace DevSecOpsSaaS.Controllers;

[ApiController]
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/owner/auth")]
public class OwnerAuthApiController : ControllerBase
{
    private const string OwnerCookieName = "saas_owner_session";
    private readonly IConfiguration _configuration;
    private readonly AuditService _auditService;

    public OwnerAuthApiController(
        IConfiguration configuration,
        AuditService auditService)
    {
        _configuration = configuration;
        _auditService = auditService;
    }

    [HttpGet("status")]
    public IActionResult Status()
    {
        return Ok(new { authenticated = EstProprietaireAuthentifie() });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(
        [FromBody] OwnerLoginRequest request,
        CancellationToken cancellationToken)
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                message = "SaasOwner:MasterKey n'est pas configure dans user-secrets."
            });
        }

        if (!ComparerTempsConstant(request.MasterKey.Trim(), masterKey))
        {
            await _auditService.EnregistrerAsync(
                "AUTHENTIFICATION",
                "OWNER_LOGIN_ECHOUE",
                "Portail SaaS Owner (API)",
                "Tentative d'authentification avec cle maitre invalide.",
                null,
                null,
                "Inconnu",
                cancellationToken: cancellationToken);

            return Unauthorized(new { message = "Cle maitre proprietaire invalide." });
        }

        Response.Cookies.Append(OwnerCookieName, CalculerSignatureOwner(masterKey), new CookieOptions
        {
            HttpOnly = true,
            Secure = Request.IsHttps,
            SameSite = SameSiteMode.Strict,
            Expires = DateTimeOffset.UtcNow.AddHours(4)
        });

        await _auditService.EnregistrerAsync(
            "AUTHENTIFICATION",
            "OWNER_LOGIN_REUSSI",
            "Portail SaaS Owner (API)",
            "Connexion authentifiee via MasterKey.",
            null,
            null,
            "SaaS Owner",
            cancellationToken: cancellationToken);

        return Ok(new { authenticated = true });
    }

    [HttpPost("logout")]
    public IActionResult Logout()
    {
        Response.Cookies.Delete(OwnerCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = Request.IsHttps,
            SameSite = SameSiteMode.Strict
        });

        return Ok(new { authenticated = false });
    }

    private bool EstProprietaireAuthentifie()
    {
        string? masterKey = _configuration["SaasOwner:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
            return false;

        if (!Request.Cookies.TryGetValue(OwnerCookieName, out string? cookieVal)
            || string.IsNullOrWhiteSpace(cookieVal))
            return false;

        return ComparerTempsConstant(cookieVal, CalculerSignatureOwner(masterKey));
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

    public class OwnerLoginRequest
    {
        [Required(ErrorMessage = "La cle maitre est obligatoire.")]
        public string MasterKey { get; set; } = string.Empty;
    }
}