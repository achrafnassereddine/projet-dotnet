using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using DevSecOpsSaaS.Models;
using Microsoft.AspNetCore.DataProtection;

namespace DevSecOpsSaaS.Services;

public class TelegramNotifier : INotificateur
{
    private const string ProtectorPurpose = "DevSecOpsSaaS.TelegramBotToken.v1";

    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IDataProtector _tokenProtector;
    private readonly ILogger<TelegramNotifier> _logger;

    public TelegramNotifier(
        HttpClient httpClient,
        IConfiguration configuration,
        IDataProtectionProvider dataProtectionProvider,
        ILogger<TelegramNotifier> logger)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _tokenProtector = dataProtectionProvider.CreateProtector(ProtectorPurpose);
        _logger = logger;
    }

    private string? ResolveBotToken(string? telegramBotToken)
    {
        string? rawToken = null;
        if (!string.IsNullOrWhiteSpace(telegramBotToken))
        {
            string trimmedToken = telegramBotToken.Trim();
            try
            {
                rawToken = _tokenProtector.Unprotect(trimmedToken);
            }
            catch (CryptographicException)
            {
                // Retrocompatibilite avec les jetons existants non chiffres en base
                rawToken = trimmedToken;
            }
        }

        return !string.IsNullOrWhiteSpace(rawToken)
            ? rawToken
            : _configuration["Telegram:BotToken"]?.Trim();
    }

    private static async Task<string?> TryExtractTelegramDescriptionAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        try
        {
            string body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (string.IsNullOrWhiteSpace(body)) return null;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("description", out var desc))
            {
                return desc.GetString();
            }
        }
        catch (JsonException)
        {
            return null;
        }
        return null;
    }

    public async Task<bool> EnvoyerAlerteAsync(
        Alerte alerte,
        Vulnerabilite vulnerabilite,
        Projet projet,
        string? telegramChatId,
        CancellationToken cancellationToken = default,
        string? telegramBotToken = null)
    {
        if (string.IsNullOrWhiteSpace(telegramChatId))
        {
            _logger.LogInformation(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : aucun TelegramChatId configure.",
                alerte.AlerteId);
            return false;
        }

        string? botToken = ResolveBotToken(telegramBotToken);
        if (string.IsNullOrWhiteSpace(botToken))
        {
            _logger.LogWarning(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : Telegram:BotToken absent.",
                alerte.AlerteId);
            return false;
        }

        string projetNom = WebUtility.HtmlEncode(projet.Nom);
        string exposition = projet.ExposeInternet
            ? "Expos\u00E9 sur Internet (Surface externe)"
            : "R\u00E9seau interne uniquement";
        string cveId = WebUtility.HtmlEncode(vulnerabilite.CveId);
        string titre = WebUtility.HtmlEncode(vulnerabilite.Titre);
        string composant = string.IsNullOrWhiteSpace(vulnerabilite.Package)
            ? "Non sp\u00E9cifi\u00E9"
            : WebUtility.HtmlEncode(vulnerabilite.Package);

        string? localisation = null;
        if (!string.IsNullOrWhiteSpace(vulnerabilite.Fichier))
        {
            string fichierEncode = WebUtility.HtmlEncode(vulnerabilite.Fichier.Trim());
            localisation = vulnerabilite.Ligne is > 0
                ? $"{fichierEncode}:{vulnerabilite.Ligne}"
                : fichierEncode;
        }

        string? remediation = !string.IsNullOrWhiteSpace(vulnerabilite.Recommandation)
            ? WebUtility.HtmlEncode(vulnerabilite.Recommandation.Trim())
            : null;

        string sep = new string('\u2501', 22);
        string message =
            $"\uD83D\uDEA8 <b>ALERTE S\u00C9CURIT\u00C9 SOC \u2014 #{alerte.AlerteId}</b>\n" +
            $"{sep}\n\n" +
            $"\uD83C\uDFE2 <b>Actif applicatif :</b> {projetNom}\n" +
            $"\uD83D\uDD12 <b>Exposition :</b> {exposition}\n" +
            $"\uD83C\uDF10 <b>Vuln\u00E9rabilit\u00E9 :</b> <code>{cveId}</code>\n" +
            $"\uD83D\uDCCB <b>Intitul\u00E9 :</b> {titre}\n" +
            $"\uD83D\uDCE6 <b>Composant impact\u00E9 :</b> <code>{composant}</code>\n" +
            (localisation is not null ? $"\uD83D\uDCCD <b>Localisation :</b> <code>{localisation}</code>\n" : string.Empty) +
            (remediation is not null ? $"\uD83D\uDD27 <b>Rem\u00E9diation :</b> {remediation}\n" : string.Empty) +
            $"\n\uD83D\uDCCA <b>Criticit\u00E9 pond\u00E9r\u00E9e :</b> <b>{vulnerabilite.ScoreReel:0.00}</b> <i>(CVSS brut : {vulnerabilite.ScoreBrut:0.00})</i>\n" +
            $"\u26D4 <b>D\u00E9cision CI/CD :</b> Pipeline bloqu\u00E9 \u2014 Rem\u00E9diation requise\n\n" +
            $"\uD83D\uDC49 <i>Consultez la console DevSecOpsSaaS pour qualifier et traiter l\u2019alerte.</i>";

        string url = $"/bot{botToken}/sendMessage";

        try
        {
            var payload = new
            {
                chat_id = telegramChatId.Trim(),
                text = message,
                parse_mode = "HTML",
                disable_web_page_preview = true
            };

            using var response = await _httpClient.PostAsJsonAsync(url, payload, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                string? desc = await TryExtractTelegramDescriptionAsync(response, cancellationToken);
                _logger.LogWarning(
                    "Echec HTTP ({StatusCode}) lors de l'envoi Telegram pour l'alerte {AlerteId} : {Desc}",
                    (int)response.StatusCode,
                    alerte.AlerteId,
                    desc ?? "aucun detail");
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            _logger.LogWarning(
                ex,
                "Erreur reseau ou delai expire lors de l'envoi Telegram pour l'alerte {AlerteId}.",
                alerte.AlerteId);
            return false;
        }
    }

    public async Task<(bool Ok, string Message)> TesterConnexionAsync(
        string? telegramChatId,
        CancellationToken cancellationToken = default,
        string? telegramBotToken = null,
        string? organisationNom = null)
    {
        if (string.IsNullOrWhiteSpace(telegramChatId))
        {
            return (false, "Aucun Telegram Chat ID configur\u00E9 pour cette organisation.");
        }

        string? botToken = ResolveBotToken(telegramBotToken);
        if (string.IsNullOrWhiteSpace(botToken))
        {
            return (false, "Aucun Bot Token Telegram configur\u00E9 (ni pour l\u2019organisation, ni dans Telegram:BotToken).");
        }

        string orgEncode = WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(organisationNom) ? "Organisation" : organisationNom.Trim());
        string horodatage = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'");
        string message =
            $"\u2705 <b>Test de notification DevSecOpsSaaS r\u00E9ussi</b>\n\n" +
            $"\uD83D\uDEE1\uFE0F <b>Organisation :</b> {orgEncode}\n" +
            $"\uD83D\uDCCA <b>Canal :</b> Op\u00E9rationnel pour les alertes SOC\n" +
            $"<i>Envoy\u00E9 le {horodatage}</i>";

        try
        {
            var payload = new
            {
                chat_id = telegramChatId.Trim(),
                text = message,
                parse_mode = "HTML",
                disable_web_page_preview = true
            };

            using var response = await _httpClient.PostAsJsonAsync($"/bot{botToken}/sendMessage", payload, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                string? desc = await TryExtractTelegramDescriptionAsync(response, cancellationToken);
                string detail = string.IsNullOrWhiteSpace(desc) ? $"HTTP {(int)response.StatusCode}" : $"HTTP {(int)response.StatusCode} : {desc}";
                return (false, $"Telegram a refus\u00E9 le message de test ({detail}).");
            }

            return (true, "Message de test envoy\u00E9 avec succ\u00E8s sur Telegram.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            _logger.LogWarning(ex, "Erreur lors du test de connexion Telegram.");
            return (false, "Impossible de joindre l\u2019API Telegram (erreur r\u00E9seau ou d\u00E9lai d\u00E9pass\u00E9).");
        }
    }
}