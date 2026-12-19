## Services\ScoringService.cs
```csharp
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public record ResultatScoring(decimal ScoreReel, bool DepasseSeuil);

public class ScoringService
{
    private readonly DevSecOpsContext _dbContext;

    public ScoringService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<ParametreScoring> ObtenirOuCreerParametresAsync(
        int organisationId,
        CancellationToken cancellationToken = default)
    {
        var parametres = await _dbContext.ParametreScorings
            .IgnoreQueryFilters()
            .FirstOrDefaultAsync(p => p.OrganisationId == organisationId, cancellationToken);

        if (parametres is not null)
        {
            return parametres;
        }

        parametres = new ParametreScoring
        {
            OrganisationId = organisationId,
            FacteurFaible = 1.00m,
            FacteurMoyenne = 1.50m,
            FacteurHaute = 2.00m,
            FacteurCritique = 2.50m,
            FacteurInternet = 1.50m,
            FacteurInterne = 1.00m,
            SeuilAlerte = 8.00m,
            TelegramChatId = null
        };

        _dbContext.ParametreScorings.Add(parametres);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return parametres;
    }

    public ResultatScoring CalculerScore(
        decimal scoreBrut,
        GraviteCode gravite,
        bool exposeInternet,
        ParametreScoring parametres)
    {
        decimal facteurGravite = gravite switch
        {
            GraviteCode.Faible => parametres.FacteurFaible,
            GraviteCode.Moyenne => parametres.FacteurMoyenne,
            GraviteCode.Haute => parametres.FacteurHaute,
            GraviteCode.Critique => parametres.FacteurCritique,
            _ => parametres.FacteurFaible
        };

        decimal facteurExposition = exposeInternet
            ? parametres.FacteurInternet
            : parametres.FacteurInterne;

        decimal scoreCalcule = Math.Round(
            scoreBrut * facteurGravite * facteurExposition,
            2,
            MidpointRounding.AwayFromZero);

        bool depasseSeuil = scoreCalcule >= parametres.SeuilAlerte;
        return new ResultatScoring(scoreCalcule, depasseSeuil);
    }

    public async Task<int> RecalculerScoresOrganisationAsync(
        int organisationId,
        CancellationToken cancellationToken = default)
    {
        var parametres = await ObtenirOuCreerParametresAsync(organisationId, cancellationToken);

        var gravitesById = await _dbContext.NiveauGravites
            .IgnoreQueryFilters()
            .ToDictionaryAsync(g => g.GraviteId, g => g.Code, cancellationToken);

        var vulnerabilites = await _dbContext.Vulnerabilites
            .IgnoreQueryFilters()
            .Include(v => v.Projet)
            .Where(v => v.Projet.OrganisationId == organisationId)
            .ToListAsync(cancellationToken);

        foreach (var vuln in vulnerabilites)
        {
            string codeGravite = gravitesById.TryGetValue(vuln.GraviteId, out string? code)
                ? code
                : GraviteCode.Faible.ToString();

            Enum.TryParse<GraviteCode>(codeGravite, ignoreCase: true, out GraviteCode graviteEnum);

            var resultat = CalculerScore(
                vuln.ScoreBrut,
                graviteEnum,
                vuln.Projet.ExposeInternet,
                parametres);

            vuln.ScoreReel = resultat.ScoreReel;
        }

        return await _dbContext.SaveChangesAsync(cancellationToken);
    }
}
```

## Services\TelegramNotifier.cs
```csharp
using System.Net.Http.Json;
using DevSecOpsSaaS.Models;

namespace DevSecOpsSaaS.Services;

public class TelegramNotifier : INotificateur
{
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly ILogger<TelegramNotifier> _logger;

    public TelegramNotifier(
        HttpClient httpClient,
        IConfiguration configuration,
        ILogger<TelegramNotifier> logger)
    {
        _httpClient = httpClient;
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<bool> EnvoyerAlerteAsync(
        Alerte alerte,
        Vulnerabilite vulnerabilite,
        Projet projet,
        string? telegramChatId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(telegramChatId))
        {
            _logger.LogInformation(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : aucun TelegramChatId configure.",
                alerte.AlerteId);
            return false;
        }

        string? botToken = _configuration["Telegram:BotToken"];
        if (string.IsNullOrWhiteSpace(botToken))
        {
            _logger.LogWarning(
                "Notification Telegram ignoree pour l'alerte {AlerteId} : Telegram:BotToken absent.",
                alerte.AlerteId);
            return false;
        }

        string message =
            $"[DevSecOpsSaaS - Alerte SOC #{alerte.AlerteId}]\n" +
            $"Projet : {projet.Nom} (Expose Internet : {(projet.ExposeInternet ? "Oui" : "Non")})\n" +
            $"Faille : {vulnerabilite.CveId} - {vulnerabilite.Titre}\n" +
            $"Package : {vulnerabilite.Package}\n" +
            $"Score reel : {vulnerabilite.ScoreReel:0.00} (Brut : {vulnerabilite.ScoreBrut:0.00})";

        string url = $"/bot{botToken}/sendMessage";

        try
        {
            var payload = new
            {
                chat_id = telegramChatId.Trim(),
                text = message,
                disable_web_page_preview = true
            };

            using var response = await _httpClient.PostAsJsonAsync(url, payload, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Echec HTTP ({StatusCode}) lors de l'envoi Telegram pour l'alerte {AlerteId}.",
                    (int)response.StatusCode,
                    alerte.AlerteId);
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
}
```

## ViewModels\Admin\.gitkeep
```

```

## ViewModels\Admin\AdminViewModels.cs
```csharp
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Admin;

public class AdminDashboardViewModel
{
    public int NbUtilisateursActifs { get; set; }
    public int NbInvitationsEnAttente { get; set; }
    public int NbProjets { get; set; }
    public int NbClesActives { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
    public int NbVulnerabilitesEnCours { get; set; }
    public int NbVulnerabilitesCorrigees { get; set; }
    public int NbAlertesNouvelles { get; set; }

    // Executive KPIs
    public int ScorePostureSecurite { get; set; }
    public double? MttrHeures { get; set; }
    public int NbCritiquesExposeesInternet { get; set; }
    public int NbAnalysesTotal { get; set; }

    // Chart.js Data
    public decimal MoyenneScoreBrut { get; set; }
    public decimal MoyenneScoreReel { get; set; }
    public decimal MoyenneScoreReelInternet { get; set; }
    public decimal MoyenneScoreReelInterne { get; set; }

    public Dictionary<string, int> RepartitionParOutil { get; set; } = new();
    public List<TopProjetRisqueItem> TopProjetsRisques { get; set; } = new();
    public List<AuditLogItemViewModel> DerniersEvenements { get; set; } = new();
}

public class TopProjetRisqueItem
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbOuvertes { get; set; }
    public decimal ScoreReelMax { get; set; }
    public DateTime? DernierScan { get; set; }
}

public class AuditLogItemViewModel
{
    public int JournalAuditId { get; set; }
    public string ActeurNom { get; set; } = string.Empty;
    public string Categorie { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Cible { get; set; } = string.Empty;
    public string? Details { get; set; }
    public DateTime DateAction { get; set; }
}

public class HistoriqueAuditViewModel
{
    public string? CategorieFiltre { get; set; }
    public string? RechercheFiltre { get; set; }
    public List<AuditLogItemViewModel> Evenements { get; set; } = new();
}

public class UtilisateurItemViewModel
{
    public int UtilisateurId { get; set; }
    public string NomComplet { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string? Telephone { get; set; }
    public int RoleId { get; set; }
    public string RoleLibelle { get; set; } = string.Empty;
    public bool EstActif { get; set; }
    public DateTime DateCreation { get; set; }
}

public class InvitationItemViewModel
{
    public int InvitationId { get; set; }
    public string Email { get; set; } = string.Empty;
    public string RoleLibelle { get; set; } = string.Empty;
    public string Jeton { get; set; } = string.Empty;
    public DateTime DateExpiration { get; set; }
    public bool EstUtilisee { get; set; }
}

public class GestionUtilisateursViewModel
{
    public List<UtilisateurItemViewModel> Utilisateurs { get; set; } = new();
    public List<InvitationItemViewModel> Invitations { get; set; } = new();
    public CreerInvitationViewModel NouvelleInvitation { get; set; } = new();
    public List<SelectListItem> RolesDisponibles { get; set; } = new();
}

public class CreerInvitationViewModel
{
    [Required(ErrorMessage = "L'email du collaborateur est obligatoire.")]
    [EmailAddress]
    [StringLength(256)]
    [Display(Name = "Email a inviter")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le role est obligatoire.")]
    [Range(1, int.MaxValue, ErrorMessage = "Veuillez selectionner un role valide.")]
    [Display(Name = "Role attribue")]
    public int RoleId { get; set; }
}

public class ProjetFormViewModel
{
    public int? ProjetId { get; set; }

    [Required(ErrorMessage = "Le nom du projet est obligatoire.")]
    [StringLength(150)]
    [Display(Name = "Nom du projet")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "L'URL du depot est obligatoire.")]
    [Url(ErrorMessage = "URL de depot invalide.")]
    [StringLength(500)]
    [Display(Name = "URL du depot Git")]
    public string DepotUrl { get; set; } = string.Empty;

    [Required(ErrorMessage = "La criticite metier est obligatoire.")]
    [Range(1, int.MaxValue, ErrorMessage = "Veuillez selectionner un niveau de criticite.")]
    [Display(Name = "Criticite metier")]
    public int CriticiteId { get; set; }

    [Display(Name = "Expose sur Internet")]
    public bool ExposeInternet { get; set; }

    [Display(Name = "Developpeurs affectes")]
    public List<int> DeveloppeursSelectionnesIds { get; set; } = new();

    public List<SelectListItem> CriticitesDisponibles { get; set; } = new();
    public List<SelectListItem> DeveloppeursDisponibles { get; set; } = new();
}

public class ProjetListeItemViewModel
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string DepotUrl { get; set; } = string.Empty;
    public string CriticiteCode { get; set; } = string.Empty;
    public string CriticiteLibelle { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbDeveloppeurs { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
}

public class CreerCleApiViewModel
{
    [Required(ErrorMessage = "Le libelle de la cle est obligatoire.")]
    [StringLength(120)]
    [Display(Name = "Nom de la cle (ex: GitHub Actions Main)")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le projet cible est obligatoire.")]
    [Range(1, int.MaxValue)]
    [Display(Name = "Projet")]
    public int ProjetId { get; set; }

    public List<SelectListItem> ProjetsDisponibles { get; set; } = new();
}

public class CleApiItemViewModel
{
    public int ClePipelineId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string Prefixe { get; set; } = string.Empty;
    public string ProjetNom { get; set; } = string.Empty;
    public bool EstRevoquee { get; set; }
    public DateTime DateCreation { get; set; }
    public DateTime? DerniereUtilisation { get; set; }
}

public class ParametreScoringViewModel
{
    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Faible")]
    public decimal FacteurFaible { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Moyenne")]
    public decimal FacteurMoyenne { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Haute")]
    public decimal FacteurHaute { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Criticite Critique")]
    public decimal FacteurCritique { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Exposition Internet")]
    public decimal FacteurInternet { get; set; }

    [Required]
    [Range(0.1, 10.0)]
    [Display(Name = "Facteur Application Interne")]
    public decimal FacteurInterne { get; set; }

    [Required]
    [Range(0.0, 100.0)]
    [Display(Name = "Seuil d'alerte SOC / Blocage CI")]
    public decimal SeuilAlerte { get; set; }

    [StringLength(100)]
    [Display(Name = "Telegram Chat ID (optionnel)")]
    public string? TelegramChatId { get; set; }
}
```

## ViewModels\Compte\.gitkeep
```

```

## ViewModels\Compte\CompteViewModels.cs
```csharp
using System.ComponentModel.DataAnnotations;

namespace DevSecOpsSaaS.ViewModels.Compte;

public class InscriptionOrganisationViewModel
{
    [Required(ErrorMessage = "Le nom de l'organisation est obligatoire.")]
    [StringLength(150, MinimumLength = 2)]
    [Display(Name = "Nom de l'organisation")]
    public string NomOrganisation { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Required(ErrorMessage = "L'adresse email est obligatoire.")]
    [EmailAddress(ErrorMessage = "Format d'email invalide.")]
    [StringLength(256)]
    [Display(Name = "Email professionnel")]
    public string Email { get; set; } = string.Empty;

    [Phone(ErrorMessage = "Numero de telephone invalide.")]
    [StringLength(30)]
    [Display(Name = "Telephone (optionnel)")]
    public string? Telephone { get; set; }

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Le mot de passe doit contenir au moins 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    [Required(ErrorMessage = "La confirmation du mot de passe est obligatoire.")]
    [Compare(nameof(MotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le mot de passe")]
    public string ConfirmationMotDePasse { get; set; } = string.Empty;
}

public class ConnexionViewModel
{
    [Required(ErrorMessage = "L'email est obligatoire.")]
    [EmailAddress]
    [Display(Name = "Adresse email")]
    public string Email { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    public string? ReturnUrl { get; set; }
}

public class AccepterInvitationViewModel
{
    [Required]
    public string Jeton { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string NomOrganisation { get; set; } = string.Empty;

    public string LibelleRole { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Phone]
    [StringLength(30)]
    [Display(Name = "Telephone (optionnel)")]
    public string? Telephone { get; set; }

    [Required(ErrorMessage = "Le mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe")]
    public string MotDePasse { get; set; } = string.Empty;

    [Required]
    [Compare(nameof(MotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le mot de passe")]
    public string ConfirmationMotDePasse { get; set; } = string.Empty;
}
```

## ViewModels\Dev\.gitkeep
```

```

## ViewModels\Dev\DevViewModels.cs
```csharp
using System.ComponentModel.DataAnnotations;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Dev;

public class DevDashboardViewModel
{
    public int NbProjetsAffectes { get; set; }
    public int NbVulnerabilitesOuvertes { get; set; }
    public int NbVulnerabilitesEnCours { get; set; }
    public int NbVulnerabilitesCorrigees { get; set; }
}

public class DevProjetItemViewModel
{
    public int ProjetId { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string DepotUrl { get; set; } = string.Empty;
    public string CriticiteLibelle { get; set; } = string.Empty;
    public bool ExposeInternet { get; set; }
    public int NbOuvertes { get; set; }
    public int NbEnCours { get; set; }
    public DateTime? DerniereAnalyseDate { get; set; }
}

public class DevVulnerabiliteItemViewModel
{
    public int VulnerabiliteId { get; set; }
    public int ProjetId { get; set; }
    public string ProjetNom { get; set; } = string.Empty;
    public string CveId { get; set; } = string.Empty;
    public string Titre { get; set; } = string.Empty;
    public string Package { get; set; } = string.Empty;
    public string? Fichier { get; set; }
    public int? Ligne { get; set; }
    public decimal ScoreBrut { get; set; }
    public decimal ScoreReel { get; set; }
    public string GraviteCode { get; set; } = string.Empty;
    public string GraviteLibelle { get; set; } = string.Empty;
    public int StatutVulnerabiliteId { get; set; }
    public string StatutCode { get; set; } = string.Empty;
    public string StatutLibelle { get; set; } = string.Empty;
    public DateTime DatePremiereDetection { get; set; }
    public string? Recommandation { get; set; }
    public string? OutilDetection { get; set; }
    public string? BrancheDetection { get; set; }
    public string? CommitShaDetection { get; set; }
    public List<AuditLogItemViewModel> Historique { get; set; } = new();
}

public class DevVulnerabilitesListeViewModel
{
    public int? ProjetIdFiltre { get; set; }
    public int? StatutIdFiltre { get; set; }
    public List<SelectListItem> ProjetsAffectes { get; set; } = new();
    public List<SelectListItem> StatutsDisponibles { get; set; } = new();
    public List<DevVulnerabiliteItemViewModel> Vulnerabilites { get; set; } = new();
}

public class ChangerStatutVulnerabiliteViewModel
{
    [Required]
    public int VulnerabiliteId { get; set; }

    [Required]
    [Range(1, int.MaxValue)]
    public int NouveauStatutVulnerabiliteId { get; set; }
}
```

## ViewModels\Profil\.gitkeep
```

```

## ViewModels\Profil\ProfilViewModels.cs
```csharp
using System.ComponentModel.DataAnnotations;

namespace DevSecOpsSaaS.ViewModels.Profil;

public class ProfilViewModel
{
    public string Email { get; set; } = string.Empty;
    public string NomOrganisation { get; set; } = string.Empty;
    public string LibelleRole { get; set; } = string.Empty;
    public DateTime DateCreation { get; set; }

    [Required(ErrorMessage = "Le prenom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Prenom")]
    public string Prenom { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nom est obligatoire.")]
    [StringLength(100)]
    [Display(Name = "Nom")]
    public string Nom { get; set; } = string.Empty;

    [Phone(ErrorMessage = "Numero de telephone invalide.")]
    [StringLength(30)]
    [Display(Name = "Telephone")]
    public string? Telephone { get; set; }
}

public class ChangerMotDePasseViewModel
{
    [Required(ErrorMessage = "Le mot de passe actuel est obligatoire.")]
    [DataType(DataType.Password)]
    [Display(Name = "Mot de passe actuel")]
    public string MotDePasseActuel { get; set; } = string.Empty;

    [Required(ErrorMessage = "Le nouveau mot de passe est obligatoire.")]
    [StringLength(100, MinimumLength = 10, ErrorMessage = "Minimum 10 caracteres.")]
    [DataType(DataType.Password)]
    [Display(Name = "Nouveau mot de passe")]
    public string NouveauMotDePasse { get; set; } = string.Empty;

    [Required]
    [Compare(nameof(NouveauMotDePasse), ErrorMessage = "Les mots de passe ne correspondent pas.")]
    [DataType(DataType.Password)]
    [Display(Name = "Confirmer le nouveau mot de passe")]
    public string ConfirmationNouveauMotDePasse { get; set; } = string.Empty;
}
```

## ViewModels\Soc\.gitkeep
```

```

## ViewModels\Soc\SocViewModels.cs
```csharp
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace DevSecOpsSaaS.ViewModels.Soc;

public class SocDashboardViewModel
{
    public int NbAlertesNouvelles { get; set; }
    public int NbAlertesEnCours { get; set; }
    public int NbAlertesResolues { get; set; }
    public int NbFauxPositifs { get; set; }
    public decimal ScoreMaxActif { get; set; }
}

public class SocAlerteItemViewModel
{
    public int AlerteId { get; set; }
    public int StatutAlerteId { get; set; }
    public string StatutCode { get; set; } = string.Empty;
    public string StatutLibelle { get; set; } = string.Empty;
    public DateTime DateCreation { get; set; }
    public DateTime? DatePriseEnCharge { get; set; }
    public DateTime? DateCloture { get; set; }
    public string? Commentaire { get; set; }
    public bool NotificationEnvoyee { get; set; }
    public string? AnalysteAssigneNom { get; set; }

    public int VulnerabiliteId { get; set; }
    public string CveId { get; set; } = string.Empty;
    public string TitreVulnerabilite { get; set; } = string.Empty;
    public string Package { get; set; } = string.Empty;
    public decimal ScoreBrut { get; set; }
    public decimal ScoreReel { get; set; }
    public string GraviteCode { get; set; } = string.Empty;
    public string ProjetNom { get; set; } = string.Empty;
    public bool ProjetExposeInternet { get; set; }
}

public class SocAlertesListeViewModel
{
    public int? StatutAlerteIdFiltre { get; set; }
    public List<SelectListItem> StatutsDisponibles { get; set; } = new();
    public List<SocAlerteItemViewModel> Alertes { get; set; } = new();
}

public class TraiterAlerteViewModel
{
    [Required]
    public int AlerteId { get; set; }

    [Required(ErrorMessage = "Le nouveau statut de l'alerte est obligatoire.")]
    [Range(1, int.MaxValue)]
    public int NouveauStatutAlerteId { get; set; }

    [StringLength(2000, ErrorMessage = "Le commentaire ne peut pas depasser 2000 caracteres.")]
    [Display(Name = "Commentaire d'investigation / justification")]
    public string? Commentaire { get; set; }
}
```

## Views\_ViewImports.cshtml
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
```

## Views\_ViewStart.cshtml
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}
```

## Views\Compte\.gitkeep
```

```

## Views\Compte\AccepterInvitation.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Compte.AccepterInvitationViewModel
@{
    ViewData["Title"] = "Invitation";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>Activation du compte</h1>
        <p>Finalisez votre acces collaborateur.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            @if (ViewBag.ErreurInvitation is string err)
            {
                <div class="alert-enterprise-danger">@err</div>
                <a asp-action="Connexion" class="btn-ghost-enterprise">Retour a la connexion</a>
            }
            else
            {
                <div class="meta-grid">
                    <div>
                        <div class="meta-item-label">Organisation</div>
                        <div class="meta-item-value">@Model.NomOrganisation</div>
                    </div>
                    <div>
                        <div class="meta-item-label">Role</div>
                        <div class="meta-item-value">@Model.LibelleRole</div>
                    </div>
                    <div>
                        <div class="meta-item-label">Identifiant</div>
                        <div class="meta-item-value">@Model.Email</div>
                    </div>
                </div>

                <form asp-action="AccepterInvitation" method="post">
                    <input type="hidden" asp-for="Jeton" />

                    @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                    {
                        <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                    }

                    <div class="row g-3 mb-3">
                        <div class="col-md-6">
                            <label asp-for="Prenom" class="form-label"></label>
                            <input asp-for="Prenom" class="form-control" />
                            <span asp-validation-for="Prenom" class="text-danger small"></span>
                        </div>
                        <div class="col-md-6">
                            <label asp-for="Nom" class="form-label"></label>
                            <input asp-for="Nom" class="form-control" />
                            <span asp-validation-for="Nom" class="text-danger small"></span>
                        </div>
                    </div>

                    <div class="mb-3">
                        <label asp-for="Telephone" class="form-label"></label>
                        <input asp-for="Telephone" class="form-control" />
                        <span asp-validation-for="Telephone" class="text-danger small"></span>
                    </div>

                    <div class="row g-3 mb-4">
                        <div class="col-md-6">
                            <label asp-for="MotDePasse" class="form-label"></label>
                            <input asp-for="MotDePasse" class="form-control" />
                            <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                        </div>
                        <div class="col-md-6">
                            <label asp-for="ConfirmationMotDePasse" class="form-label"></label>
                            <input asp-for="ConfirmationMotDePasse" class="form-control" />
                            <span asp-validation-for="ConfirmationMotDePasse" class="text-danger small"></span>
                        </div>
                    </div>

                    <button type="submit" class="btn-primary-enterprise w-100">Activer le compte</button>
                </form>
            }
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Views\Compte\AccesRefuse.cshtml
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "Acces refuse";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>403 - Acces refuse</h1>
        <p>Votre role courant ne vous permet pas d'acceder a cette section de la plateforme.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <div class="meta-grid mb-4" style="grid-template-columns: repeat(2, minmax(0, 1fr));">
                <div>
                    <div class="meta-item-label">Role actif</div>
                    <div class="meta-item-value">@(ContexteOrg.Role?.ToString() ?? "Non authentifie")</div>
                </div>
                <div>
                    <div class="meta-item-label">Organisation</div>
                    <div class="meta-item-value">@(ContexteOrg.OrganisationId.HasValue ? $"#{ContexteOrg.OrganisationId}" : "Aucune")</div>
                </div>
            </div>

            <div class="d-flex flex-wrap gap-2">
                @if (ContexteOrg.EstAdmin)
                {
                    <a asp-area="Admin" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Console Administration</a>
                }
                else if (ContexteOrg.EstDeveloppeur)
                {
                    <a asp-area="Dev" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Espace Developpeur</a>
                }
                else if (ContexteOrg.EstAnalysteSoc)
                {
                    <a asp-area="Soc" asp-controller="Dashboard" asp-action="Index" class="btn-primary-enterprise">Console SOC</a>
                }
                <a asp-area="" asp-controller="Home" asp-action="Index" class="btn-ghost-enterprise">Retour a l'accueil</a>
            </div>
        </div>
    </div>
</div>
```

## Views\Compte\Connexion.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Compte.ConnexionViewModel
@{
    ViewData["Title"] = "Connexion";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Connexion</h1>
        <p>Accedez a votre console de gouvernance DevSecOps.</p>
    </div>

    @if (TempData["Info"] is string infoMsg)
    {
        <div class="alert-enterprise-danger">@infoMsg</div>
    }

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="Connexion" method="post">
                <input type="hidden" asp-for="ReturnUrl" />

                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-3">
                    <label asp-for="Email" class="form-label"></label>
                    <input asp-for="Email" class="form-control" autocomplete="username" placeholder="nom@entreprise.com" />
                    <span asp-validation-for="Email" class="text-danger small"></span>
                </div>

                <div class="mb-4">
                    <label asp-for="MotDePasse" class="form-label"></label>
                    <input asp-for="MotDePasse" class="form-control" autocomplete="current-password" placeholder="••••••••••••" />
                    <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Continuer</button>
            </form>
        </div>
    </div>

    <div class="d-flex justify-content-between align-items-center mt-3 px-1 small text-subtle">
        <span>Nouveau client entreprise ?</span>
        <a asp-controller="SaasOwner" asp-action="Index" class="text-dim">Portail Proprietaire SaaS</a>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Views\Compte\InscriptionOrganisation.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Compte.InscriptionOrganisationViewModel
@{
    ViewData["Title"] = "Nouvelle organisation";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>Creer une organisation</h1>
        <p>Initialisez un environnement isole et son compte administrateur principal.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="InscriptionOrganisation" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-3">
                    <label asp-for="NomOrganisation" class="form-label"></label>
                    <input asp-for="NomOrganisation" class="form-control" placeholder="Ex. Atlas CyberOps" />
                    <span asp-validation-for="NomOrganisation" class="text-danger small"></span>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label asp-for="Prenom" class="form-label"></label>
                        <input asp-for="Prenom" class="form-control" />
                        <span asp-validation-for="Prenom" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6">
                        <label asp-for="Nom" class="form-label"></label>
                        <input asp-for="Nom" class="form-control" />
                        <span asp-validation-for="Nom" class="text-danger small"></span>
                    </div>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-7">
                        <label asp-for="Email" class="form-label"></label>
                        <input asp-for="Email" class="form-control" placeholder="admin@entreprise.com" />
                        <span asp-validation-for="Email" class="text-danger small"></span>
                    </div>
                    <div class="col-md-5">
                        <label asp-for="Telephone" class="form-label"></label>
                        <input asp-for="Telephone" class="form-control" />
                        <span asp-validation-for="Telephone" class="text-danger small"></span>
                    </div>
                </div>

                <div class="row g-3 mb-4">
                    <div class="col-md-6">
                        <label asp-for="MotDePasse" class="form-label"></label>
                        <input asp-for="MotDePasse" class="form-control" />
                        <span asp-validation-for="MotDePasse" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6">
                        <label asp-for="ConfirmationMotDePasse" class="form-label"></label>
                        <input asp-for="ConfirmationMotDePasse" class="form-control" />
                        <span asp-validation-for="ConfirmationMotDePasse" class="text-danger small"></span>
                    </div>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Creer l'organisation</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Views\Home\Index.cshtml
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "DevSecOpsSaaS — Gouvernance & Scoring Applicatif";
}

<div class="landing-page">
    <section class="landing-hero">
        <div>
            <div class="landing-eyebrow">
                <span class="landing-eyebrow-line" aria-hidden="true"></span>
                <span>ARCHITECTURE MULTI-TENANT · .NET 10</span>
            </div>

            <h1 class="landing-title">
                Priorisez les vulnérabilités selon l'exposition réelle de vos systèmes.
            </h1>

            <p class="landing-lead">
                Centralisez les rapports issus de vos pipelines CI/CD, appliquez des pondérations métier par organisation et coordonnez la remédiation développeur et la réponse SOC sur un socle unifié.
            </p>

            <div class="landing-cta-group">
                @if (ContexteOrg.EstAuthentifieHumain)
                {
                    if (ContexteOrg.EstAdmin)
                    {
                        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">Console Administration</a>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">Espace Développeur</a>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">Console SOC</a>
                    }
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Mon profil</a>
                }
                else
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                }
            </div>
        </div>

        <div class="telemetry-window" aria-label="Pipeline de traitement DevSecOpsSaaS">
            <div class="telemetry-bar">
                <span>POST /api/rapports</span>
                <span class="telemetry-status">
                    <span class="telemetry-status-dot" aria-hidden="true"></span>
                    Transaction SQL Server
                </span>
            </div>
            <div class="telemetry-body">
                <div class="telemetry-row">
                    <span class="telemetry-key">01 · Authentification</span>
                    <span class="telemetry-val">Bearer ApiKey · SHA-256 vérifié</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">02 · Déduplication</span>
                    <span class="telemetry-val">(ProjetId, CveId, Package)</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">03 · Scoring Pondéré</span>
                    <span class="telemetry-val">ScoreBrut × FacteurGravité × Exposition</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">04 · Détection Correction</span>
                    <span class="telemetry-val">Absente du build → Statut Corrigée</span>
                </div>
                <div class="telemetry-row">
                    <span class="telemetry-key">05 · Escalade SOC</span>
                    <span class="telemetry-val-critical">ScoreRéel ≥ SeuilAlerte → Alerte</span>
                </div>
            </div>
        </div>
    </section>

    <section class="landing-section" id="simulateur-scoring">
        <div class="section-header">
            <h2>Simulateur interactif de calcul de risque</h2>
            <p>Testez en direct l'impact de la gravité, de l'exposition Internet et du seuil d'alerte sur le score réel et le statut bloquant d'un rapport CI/CD.</p>
        </div>

        <div class="interactive-grid">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h3 class="surface-card-title">Paramètres de la vulnérabilité &amp; du projet</h3>
                </div>
                <div class="surface-card-body">
                    <div class="control-group">
                        <div class="control-header">
                            <label class="form-label m-0" for="simScoreBrut">Score brut (CVSS)</label>
                            <span class="control-value" id="simScoreBrutVal">9.8</span>
                        </div>
                        <input type="range" id="simScoreBrut" class="range-enterprise" min="0" max="10" step="0.1" value="9.8" />
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <span class="form-label m-0">Gravité &amp; multiplicateur</span>
                            <span class="control-value" id="simGraviteFactorVal">× 2.50</span>
                        </div>
                        <div class="seg-group" role="group" aria-label="Gravité">
                            <button type="button" class="seg-btn" data-gravite="Faible" data-factor="1.00">Faible (1.00)</button>
                            <button type="button" class="seg-btn" data-gravite="Moyenne" data-factor="1.50">Moyenne (1.50)</button>
                            <button type="button" class="seg-btn" data-gravite="Haute" data-factor="2.00">Haute (2.00)</button>
                            <button type="button" class="seg-btn is-selected" data-gravite="Critique" data-factor="2.50">Critique (2.50)</button>
                        </div>
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <span class="form-label m-0">Exposition réseau du projet</span>
                            <span class="control-value" id="simExpoFactorVal">× 1.50</span>
                        </div>
                        <div class="seg-group" role="group" aria-label="Exposition">
                            <button type="button" class="seg-btn" data-expo="Interne" data-factor="1.00">Réseau interne (1.00)</button>
                            <button type="button" class="seg-btn is-selected" data-expo="Internet" data-factor="1.50">Exposé Internet (1.50)</button>
                        </div>
                    </div>

                    <div class="control-group">
                        <div class="control-header">
                            <label class="form-label m-0" for="simSeuil">Seuil d'alerte organisation</label>
                            <span class="control-value" id="simSeuilVal">8.00</span>
                        </div>
                        <input type="range" id="simSeuil" class="range-enterprise" min="1" max="25" step="0.5" value="8.0" />
                    </div>
                </div>
            </div>

            <div class="sim-output-card">
                <div class="sim-score-banner">
                    <div>
                        <div class="meta-item-label">Score réel calculé</div>
                        <div class="sim-score-number" id="simScoreReel">36.75</div>
                    </div>
                    <span class="verdict-pill verdict-blocked" id="simVerdictBadge">BLOQUANT · ALERTE SOC</span>
                </div>

                <div class="surface-card-body">
                    <div class="meta-grid mb-3">
                        <div>
                            <div class="meta-item-label">Formule</div>
                            <div class="meta-item-value small" id="simFormuleText">9.8 × 2.50 × 1.50</div>
                        </div>
                        <div>
                            <div class="meta-item-label">Alerte SOC</div>
                            <div class="meta-item-value small" id="simAlerteText">Générée (Nouvelle)</div>
                        </div>
                        <div>
                            <div class="meta-item-label">Seuil cible</div>
                            <div class="meta-item-value small" id="simSeuilCompare">≥ 8.00</div>
                        </div>
                    </div>

                    <div class="meta-item-label mb-1">Aperçu réponse RapportResultatDto</div>
                    <pre class="m-0 p-3 rounded text-dim small" style="background-color: var(--bg-field); border: 1px solid var(--line-hairline); overflow-x: auto;" id="simJsonPreview"></pre>
                </div>
            </div>
        </div>
    </section>

    <section class="landing-section" id="architecture">
        <div class="section-header">
            <h2>Mécanismes internes &amp; garanties de sécurité</h2>
            <p>Explorez les piliers techniques qui encadrent chaque couche de la plateforme.</p>
        </div>

        <div class="tab-bar" role="tablist" aria-label="Piliers techniques">
            <button type="button" class="tab-btn is-active" data-tab="tab-ingestion">Ingestion &amp; Scoring</button>
            <button type="button" class="tab-btn" data-tab="tab-securite">Authentification &amp; Isolation</button>
            <button type="button" class="tab-btn" data-tab="tab-roles">Parcours Admin, Dev &amp; SOC</button>
        </div>

        <div class="grid-3" id="tab-ingestion">
            <article class="feature-card">
                <div>
                    <div class="feature-index">TRANSACTION UNIQUE</div>
                    <h3>Ingestion atomique EF Core</h3>
                    <p>Chaque rapport crée une entité Analyse, déduplique les entrées sur (ProjetId, CveId, Package) et valide l'ensemble des changements en une seule transaction.</p>
                </div>
                <div class="feature-meta">BeginTransactionAsync · Commit / Rollback</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">CYCLE DE VIE CVE</div>
                    <h3>Réouverture et clôture auto</h3>
                    <p>Une vulnérabilité corrigée qui réapparaît est repassée à Ouverte ; toute faille active absente du rapport courant passe à Corrigée avec DateCorrection.</p>
                </div>
                <div class="feature-meta">Suivi continu entre builds</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">NOTIFICATION RÉSILIENTE</div>
                    <h3>Alertes &amp; Telegram non bloquants</h3>
                    <p>Lorsqu'une vulnérabilité dépasse SeuilAlerte, une alerte est créée et TelegramNotifier tente l'envoi via HttpClient sans jamais faire échouer l'ingestion.</p>
                </div>
                <div class="feature-meta">Timeout maîtrisé · NotificationEnvoyee</div>
            </article>
        </div>

        <div class="grid-3 d-none" id="tab-securite">
            <article class="feature-card">
                <div>
                    <div class="feature-index">SESSION UTILISATEUR</div>
                    <h3>JWT signé &amp; Cookie HttpOnly</h3>
                    <p>Les jetons HMAC-SHA256 contiennent sub, role et orgId, sont stockés dans un cookie HttpOnly SameSite=Strict et protègent les redirections via Url.IsLocalUrl.</p>
                </div>
                <div class="feature-meta">BCrypt · Anti-CSRF global</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">PIPELINES CI/CD</div>
                    <h3>Clés API hachées SHA-256</h3>
                    <p>Les clés pipeline sont affichées une seule fois à la création, stockées sous forme d'empreinte SHA-256 et vérifiées avec contrôle immédiat de EstRevoquee.</p>
                </div>
                <div class="feature-meta">Schéma ApiKey · ProjetId déduit</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">CLOISONNEMENT DONNÉES</div>
                    <h3>Filtres globaux multi-tenant</h3>
                    <p>Le contexte d'organisation provient exclusivement des claims authentifiés et s'applique aux requêtes EF Core, incluant l'affectation développeur.</p>
                </div>
                <div class="feature-meta">Prévention cross-tenant &amp; anti-IDOR</div>
            </article>
        </div>

        <div class="grid-3 d-none" id="tab-roles">
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE ADMIN</div>
                    <h3>Gouvernance &amp; paramétrage</h3>
                    <p>Gestion des utilisateurs et invitations à usage unique, affectation des développeurs aux projets, clés pipeline et recalcul global des scores.</p>
                </div>
                <div class="feature-meta">/Admin/Dashboard</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE DÉVELOPPEUR</div>
                    <h3>Remédiation sur périmètre</h3>
                    <p>Accès limité aux projets affectés, filtrage par projet et statut, et transition des vulnérabilités ouvertes vers EnCoursCorrection.</p>
                </div>
                <div class="feature-meta">/Dev/Vulnerabilites</div>
            </article>
            <article class="feature-card">
                <div>
                    <div class="feature-index">RÔLE ANALYSTE SOC</div>
                    <h3>Investigation &amp; clôture</h3>
                    <p>File d'alertes filtrable par statut, prise en charge horodatée (EnCours) et clôture commentée en Résolue ou Faux positif.</p>
                </div>
                <div class="feature-meta">/Soc/Alertes</div>
            </article>
        </div>
    </section>

    <section class="landing-section">
        <div class="cta-banner">
            <div>
                <h2>Prêt à structurer votre gouvernance DevSecOps ?</h2>
                <p>Connectez-vous à votre console dédiée ou accédez au portail de provisionnement SaaS Owner.</p>
            </div>
            <div class="landing-cta-group">
                @if (ContexteOrg.EstAuthentifieHumain)
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Accéder à mon profil</a>
                }
                else
                {
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                }
            </div>
        </div>
    </section>
</div>

@section Scripts {
    <script>
        (function () {
            const scoreInput = document.getElementById("simScoreBrut");
            const seuilInput = document.getElementById("simSeuil");
            const graviteBtns = document.querySelectorAll("[data-gravite]");
            const expoBtns = document.querySelectorAll("[data-expo]");

            if (scoreInput && seuilInput) {
                let graviteFactor = 2.50;
                let graviteLabel = "Critique";
                let expoFactor = 1.50;
                let expoLabel = "Internet";

                function updateSimulation() {
                    const brut = parseFloat(scoreInput.value) || 0;
                    const seuil = parseFloat(seuilInput.value) || 8.0;
                    const reel = Math.round(brut * graviteFactor * expoFactor * 100) / 100;
                    const bloquant = reel >= seuil;

                    document.getElementById("simScoreBrutVal").textContent = brut.toFixed(1);
                    document.getElementById("simGraviteFactorVal").textContent = "× " + graviteFactor.toFixed(2);
                    document.getElementById("simExpoFactorVal").textContent = "× " + expoFactor.toFixed(2);
                    document.getElementById("simSeuilVal").textContent = seuil.toFixed(2);
                    document.getElementById("simScoreReel").textContent = reel.toFixed(2);
                    document.getElementById("simFormuleText").textContent =
                        `${brut.toFixed(1)} × ${graviteFactor.toFixed(2)} × ${expoFactor.toFixed(2)}`;
                    document.getElementById("simSeuilCompare").textContent = `≥ ${seuil.toFixed(2)}`;

                    const badge = document.getElementById("simVerdictBadge");
                    const alerteText = document.getElementById("simAlerteText");
                    if (bloquant) {
                        badge.textContent = "BLOQUANT · ALERTE SOC";
                        badge.className = "verdict-pill verdict-blocked";
                        alerteText.textContent = "Générée (Nouvelle)";
                    } else {
                        badge.textContent = "NON BLOQUANT · SUIVI";
                        badge.className = "verdict-pill verdict-passed";
                        alerteText.textContent = "Aucune";
                    }

                    const payload = {
                        outil: "Trivy",
                        gravite: graviteLabel,
                        exposition: expoLabel,
                        scoreBrut: brut,
                        scoreReel: reel,
                        bloquant: bloquant
                    };
                    document.getElementById("simJsonPreview").textContent = JSON.stringify(payload, null, 2);
                }

                scoreInput.addEventListener("input", updateSimulation);
                seuilInput.addEventListener("input", updateSimulation);

                graviteBtns.forEach(btn => {
                    btn.addEventListener("click", () => {
                        graviteBtns.forEach(b => b.classList.remove("is-selected"));
                        btn.classList.add("is-selected");
                        graviteFactor = parseFloat(btn.dataset.factor);
                        graviteLabel = btn.dataset.gravite;
                        updateSimulation();
                    });
                });

                expoBtns.forEach(btn => {
                    btn.addEventListener("click", () => {
                        expoBtns.forEach(b => b.classList.remove("is-selected"));
                        btn.classList.add("is-selected");
                        expoFactor = parseFloat(btn.dataset.factor);
                        expoLabel = btn.dataset.expo;
                        updateSimulation();
                    });
                });

                updateSimulation();
            }

            const tabBtns = document.querySelectorAll("[data-tab]");
            const tabPanels = ["tab-ingestion", "tab-securite", "tab-roles"];
            tabBtns.forEach(btn => {
                btn.addEventListener("click", () => {
                    tabBtns.forEach(b => b.classList.remove("is-active"));
                    btn.classList.add("is-active");
                    const targetId = btn.dataset.tab;
                    tabPanels.forEach(id => {
                        const panel = document.getElementById(id);
                        if (panel) {
                            panel.classList.toggle("d-none", id !== targetId);
                        }
                    });
                });
            });
        })();
    </script>
}
```

## Views\Home\Privacy.cshtml
```html
@{
    ViewData["Title"] = "Privacy Policy";
}
<h1>@ViewData["Title"]</h1>

<p>Use this page to detail your site's privacy policy.</p>

```

## Views\Profil\.gitkeep
```

```

## Views\Profil\ChangerMotDePasse.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Profil.ChangerMotDePasseViewModel
@{
    ViewData["Title"] = "Mot de passe";
}

<div style="max-width: 480px;">
    <div class="page-heading">
        <h1>Mot de passe</h1>
        <p>Renouvelez votre secret d'authentification.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ChangerMotDePasse" method="post">
                <div class="mb-3">
                    <label asp-for="MotDePasseActuel" class="form-label"></label>
                    <input asp-for="MotDePasseActuel" class="form-control" />
                    <span asp-validation-for="MotDePasseActuel" class="text-danger small"></span>
                </div>

                <div class="mb-3">
                    <label asp-for="NouveauMotDePasse" class="form-label"></label>
                    <input asp-for="NouveauMotDePasse" class="form-control" />
                    <span asp-validation-for="NouveauMotDePasse" class="text-danger small"></span>
                </div>

                <div class="mb-4">
                    <label asp-for="ConfirmationNouveauMotDePasse" class="form-label"></label>
                    <input asp-for="ConfirmationNouveauMotDePasse" class="form-control" />
                    <span asp-validation-for="ConfirmationNouveauMotDePasse" class="text-danger small"></span>
                </div>

                <div class="d-flex justify-content-between align-items-center">
                    <a asp-action="Index" class="btn-ghost-enterprise">Annuler</a>
                    <button type="submit" class="btn-primary-enterprise">Mettre a jour</button>
                </div>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Views\Profil\Index.cshtml
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    ViewData["Title"] = "Accueil";
}

<div class="auth-container-wide">
    <div class="page-heading">
        <h1>DevSecOpsSaaS</h1>
        <p>Plateforme multi-tenant de centralisation des vulnérabilités, calcul de score pondéré et supervision SOC.</p>
    </div>

    <div class="surface-card mb-4">
        <div class="surface-card-body">
            <div class="meta-grid mb-4">
                <div>
                    <div class="meta-item-label">Architecture</div>
                    <div class="meta-item-value">ASP.NET Core MVC &amp; REST API</div>
                </div>
                <div>
                    <div class="meta-item-label">Isolation</div>
                    <div class="meta-item-value">Multi-Tenant &amp; RBAC</div>
                </div>
                <div>
                    <div class="meta-item-label">Pipeline CI/CD</div>
                    <div class="meta-item-value">POST /api/rapports</div>
                </div>
            </div>

            <p class="text-dim mb-4">
                Centralisez les rapports d'analyse de sécurité (Trivy, SAST, SCA), appliquez vos facteurs de gravité et d'exposition au risque par organisation, et suivez la remédiation côté développement ainsi que le traitement des alertes côté SOC.
            </p>

            @if (ContexteOrg.EstAuthentifieHumain)
            {
                <div class="d-flex flex-wrap gap-2">
                    @if (ContexteOrg.EstAdmin)
                    {
                        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">Accéder à l'administration</a>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">Accéder à l'espace développeur</a>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">Accéder à la console SOC</a>
                    }
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Profil" asp-action="Index">Mon profil</a>
                </div>
            }
            else
            {
                <div class="d-flex flex-wrap gap-2">
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="InscriptionOrganisation">Créer une organisation</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Se connecter</a>
                </div>
            }
        </div>
    </div>
</div>
```

## Views\SaasOwner\ConnexionOwner.cshtml
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.OwnerLoginViewModel
@{
    ViewData["Title"] = "SaaS Owner — Authentification";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Portail Proprietaire SaaS</h1>
        <p>Authentifiez-vous avec votre cle maitre pour provisionner et superviser les organisations clientes.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ConnexionOwner" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-4">
                    <label asp-for="MasterKey" class="form-label"></label>
                    <input asp-for="MasterKey" class="form-control" autocomplete="off" placeholder="••••••••••••" />
                    <span asp-validation-for="MasterKey" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Acceder au provisionnement</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}

```

## Views\SaasOwner\Historique.cshtml
```html
@model IEnumerable<DevSecOpsSaaS.Models.JournalAudit>
@{
    ViewData["Title"] = "SaaS Owner — Journal d'Audit Global";
    string? catFiltre = ViewBag.CategorieFiltre as string;
    string? rechFiltre = ViewBag.RechercheFiltre as string;
    var categories = new[] { "AUTHENTIFICATION", "CI_CD", "VULNERABILITE", "ALERTE_SOC", "ADMIN_SECURITE" };
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-2">
        <div>
            <h1>Journal d'Audit Global (Multi-Tenant)</h1>
            <p>Supervision transverse des evenements de securite sur l'ensemble des organisations de la plateforme.</p>
        </div>
        <a asp-action="Index" class="btn-ghost-enterprise">&larr; Retour au Portail Owner</a>
    </div>

    <div class="surface-card mb-4">
        <div class="surface-card-body">
            <form method="get" class="row g-3 align-items-end">
                <div class="col-md-4">
                    <label class="form-label">Categorie</label>
                    <select name="categorie" class="form-select">
                        <option value="">Toutes les categories</option>
                        @foreach (var cat in categories)
                        {
                            <option value="@cat" selected="@(catFiltre == cat)">@cat</option>
                        }
                    </select>
                </div>
                <div class="col-md-5">
                    <label class="form-label">Recherche</label>
                    <input type="text" name="recherche" value="@rechFiltre" class="form-control" placeholder="Organisation, acteur, CVE, action..." />
                </div>
                <div class="col-md-3 d-flex gap-2">
                    <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                    <a asp-action="Historique" class="btn-ghost-enterprise">Reset</a>
                </div>
            </form>
        </div>
    </div>

    <div class="surface-card">
        <div class="surface-card-body p-0">
            <div class="table-responsive">
                <table class="table table-dark table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Date (UTC)</th>
                            <th>Tenant</th>
                            <th>Categorie</th>
                            <th>Action</th>
                            <th>Acteur</th>
                            <th>Cible &amp; Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        @foreach (var e in Model)
                        {
                            <tr>
                                <td class="small text-dim text-nowrap">@e.DateAction.ToString("dd/MM/yyyy HH:mm:ss")</td>
                                <td class="small fw-medium">@(e.Organisation?.Nom ?? "Plateforme")</td>
                                <td><span class="badge bg-secondary">@e.Categorie</span></td>
                                <td class="fw-semibold small">@e.Action</td>
                                <td class="small">@e.ActeurNom</td>
                                <td>
                                    <div class="fw-medium small">@e.Cible</div>
                                    @if (!string.IsNullOrWhiteSpace(e.Details))
                                    {
                                        <div class="text-subtle small">@e.Details</div>
                                    }
                                </td>
                            </tr>
                        }
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
```

## Views\SaasOwner\Index.cshtml
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.SaasOwnerDashboardViewModel
@{
    ViewData["Title"] = "SaaS Owner — Provisionnement des Organisations";
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-2">
        <div>
            <h1>Provisionnement des organisations</h1>
            <p>Creez des environnements clients isoles, suivez l'activite globale et delivrez les liens d'activation Admin.</p>
        </div>
        <div class="d-flex gap-2">
            <a asp-action="Historique" class="btn-ghost-enterprise">Journal d'Audit Global</a>
            <form asp-action="DeconnexionOwner" method="post" class="m-0">
                <button type="submit" class="btn-ghost-enterprise">Fermer la session Owner</button>
            </form>
        </div>
    </div>

    @if (TempData["LienActivationTenant"] is string lien)
    {
        <div class="alert-enterprise-success">
            <div class="fw-semibold mb-1">@TempData["Succes"]</div>
            <div class="small text-dim mb-1">Lien d'activation Admin (usage unique, valable 7 jours) :</div>
            <code class="text-white user-select-all d-block">@lien</code>
        </div>
    }

    <div class="row g-3 mb-4">
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Organisations</div>
                    <div class="fs-4 fw-semibold">@Model.TotalOrganisations</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Utilisateurs &amp; Projets</div>
                    <div class="fs-4 fw-semibold">@Model.TotalUtilisateurs <span class="fs-6 fw-normal text-dim">users</span> &middot; @Model.TotalProjets <span class="fs-6 fw-normal text-dim">projets</span></div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Scans CI/CD (24h)</div>
                    <div class="fs-4 fw-semibold">@Model.TotalAnalyses24h</div>
                </div>
            </div>
        </div>
        <div class="col-sm-6 col-lg-3">
            <div class="surface-card">
                <div class="surface-card-body">
                    <div class="meta-item-label">Invitations Admin en attente</div>
                    <div class="fs-4 fw-semibold">@Model.TotalInvitationsEnAttente</div>
                </div>
            </div>
        </div>
    </div>

    <div class="row g-4">
        <div class="col-lg-4">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Accorder l'acces a une organisation</h2>
                </div>
                <div class="surface-card-body">
                    <form asp-action="ProvisionnerOrganisation" method="post">
                        @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                        {
                            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                        }

                        <div class="mb-3">
                            <label asp-for="NouveauTenant.NomOrganisation" class="form-label"></label>
                            <input asp-for="NouveauTenant.NomOrganisation" class="form-control" placeholder="Ex. Banque Atlantique Tech" />
                            <span asp-validation-for="NouveauTenant.NomOrganisation" class="text-danger small"></span>
                        </div>

                        <div class="mb-4">
                            <label asp-for="NouveauTenant.EmailAdmin" class="form-label"></label>
                            <input asp-for="NouveauTenant.EmailAdmin" class="form-control" placeholder="rssi@client.ma" />
                            <span asp-validation-for="NouveauTenant.EmailAdmin" class="text-danger small"></span>
                        </div>

                        <button type="submit" class="btn-primary-enterprise w-100">Creer et generer l'acces Admin</button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-lg-8">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Organisations provisionnees (@Model.Organisations.Count)</h2>
                </div>
                <div class="surface-card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-dark table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Organisation</th>
                                    <th>Creation</th>
                                    <th>Membres</th>
                                    <th>Projets</th>
                                    <th>Cles</th>
                                    <th>Failles</th>
                                    <th>Scoring</th>
                                    <th>Admin</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach (var org in Model.Organisations)
                                {
                                    <tr>
                                        <td>#@org.OrganisationId</td>
                                        <td class="fw-medium">@org.Nom</td>
                                        <td class="text-dim small">@org.DateCreation.ToString("dd/MM/yyyy")</td>
                                        <td>@org.NbUtilisateurs</td>
                                        <td>@org.NbProjets</td>
                                        <td>@org.NbClesActives</td>
                                        <td>@org.NbVulnerabilitesOuvertes</td>
                                        <td class="small text-dim">
                                            <div>Seuil @org.SeuilAlerte.ToString("0.0")</div>
                                            <div class="text-subtle">Telegram : @(org.TelegramConfigure ? "Oui" : "Non")</div>
                                        </td>
                                        <td class="small">
                                            @if (!string.IsNullOrEmpty(org.InvitationAdminEnAttente))
                                            {
                                                <a asp-controller="Compte" asp-action="AccepterInvitation" asp-route-jeton="@org.InvitationAdminEnAttente" class="text-dim">
                                                    Lien en attente
                                                </a>
                                            }
                                            else
                                            {
                                                <span class="text-subtle">Active</span>
                                            }
                                        </td>
                                    </tr>
                                }
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Views\Shared\Error.cshtml
```html
@model ErrorViewModel
@{
    ViewData["Title"] = "Error";
}

<h1 class="text-danger">Error.</h1>
<h2 class="text-danger">An error occurred while processing your request.</h2>

@if (Model.ShowRequestId)
{
    <p>
        <strong>Request ID:</strong> <code>@Model.RequestId</code>
    </p>
}

<h3>Development Mode</h3>
<p>
    Swapping to <strong>Development</strong> environment will display more detailed information about the error that occurred.
</p>
<p>
    <strong>The Development environment shouldn't be enabled for deployed applications.</strong>
    It can result in displaying sensitive information from exceptions to end users.
    For local debugging, enable the <strong>Development</strong> environment by setting the <strong>ASPNETCORE_ENVIRONMENT</strong> environment variable to <strong>Development</strong>
    and restarting the app.
</p>

```

## Views\Shared\_Layout.cshtml
```html
@inject DevSecOpsSaaS.Services.ContexteOrganisation ContexteOrg
@{
    var currentController = ViewContext.RouteData.Values["controller"]?.ToString() ?? "";
    var currentAction = ViewContext.RouteData.Values["action"]?.ToString() ?? "";
}
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>@ViewData["Title"] - DevSecOpsSaaS</title>
    <link rel="stylesheet" href="~/lib/bootstrap/dist/css/bootstrap.min.css" />
    <link rel="stylesheet" href="~/css/site.css" asp-append-version="true" />
</head>
<body>
    @if (ContexteOrg.EstAuthentifieHumain)
    {
        <div class="console-shell">
            <aside class="console-rail">
                <div>
                    <div class="console-brand">
                        <span class="console-brand-dot" aria-hidden="true"></span>
                        <a class="console-brand-name" asp-area="" asp-controller="Home" asp-action="Index">DevSecOpsSaaS</a>
                    </div>

                    @if (ContexteOrg.EstAdmin)
                    {
                        <div class="rail-group-title">Administration</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Admin" asp-controller="Dashboard" asp-action="Index">Cockpit KPI</a></li>
                            <li><a class="rail-item @(currentController == "Historique" ? "is-active" : "")" asp-area="Admin" asp-controller="Historique" asp-action="Index">Journal d'Audit</a></li>
                            <li><a class="rail-item @(currentController == "Utilisateurs" ? "is-active" : "")" asp-area="Admin" asp-controller="Utilisateurs" asp-action="Index">Utilisateurs</a></li>
                            <li><a class="rail-item @(currentController == "Projets" ? "is-active" : "")" asp-area="Admin" asp-controller="Projets" asp-action="Index">Projets</a></li>
                            <li><a class="rail-item @(currentController == "ClesApi" ? "is-active" : "")" asp-area="Admin" asp-controller="ClesApi" asp-action="Index">Cles Pipeline</a></li>
                            <li><a class="rail-item @(currentController == "Parametres" ? "is-active" : "")" asp-area="Admin" asp-controller="Parametres" asp-action="Index">Scoring et Alertes</a></li>
                        </ul>
                    }
                    else if (ContexteOrg.EstDeveloppeur)
                    {
                        <div class="rail-group-title">Ingenierie</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Dev" asp-controller="Dashboard" asp-action="Index">Vue d'ensemble</a></li>
                            <li><a class="rail-item @(currentController == "Projets" ? "is-active" : "")" asp-area="Dev" asp-controller="Projets" asp-action="Index">Projets affectes</a></li>
                            <li><a class="rail-item @(currentController == "Vulnerabilites" ? "is-active" : "")" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Vulnerabilites</a></li>
                        </ul>
                    }
                    else if (ContexteOrg.EstAnalysteSoc)
                    {
                        <div class="rail-group-title">Operations SOC</div>
                        <ul class="rail-menu">
                            <li><a class="rail-item @(currentController == "Dashboard" ? "is-active" : "")" asp-area="Soc" asp-controller="Dashboard" asp-action="Index">Vue d'ensemble</a></li>
                            <li><a class="rail-item @(currentController == "Alertes" ? "is-active" : "")" asp-area="Soc" asp-controller="Alertes" asp-action="Index">Alertes</a></li>
                        </ul>
                    }

                    <div class="rail-group-title">Outils &amp; Compte</div>
                    <ul class="rail-menu">
                        <li><a class="rail-item" href="/swagger" target="_blank">API Swagger</a></li>
                        <li><a class="rail-item @(currentController == "Profil" && currentAction == "Index" ? "is-active" : "")" asp-area="" asp-controller="Profil" asp-action="Index">Profil</a></li>
                        <li><a class="rail-item @(currentController == "Profil" && currentAction == "ChangerMotDePasse" ? "is-active" : "")" asp-area="" asp-controller="Profil" asp-action="ChangerMotDePasse">Mot de passe</a></li>
                    </ul>
                </div>

                <div class="rail-tenant-meta">
                    <strong>Organisation #@ContexteOrg.OrganisationId</strong>
                    <span>Role : @ContexteOrg.Role</span>
                </div>
            </aside>

            <div class="console-workspace">
                <header class="console-header">
                    <div class="console-crumb">
                        <span>DevSecOpsSaaS</span>
                        <span>/</span>
                        <span class="current">@ViewData["Title"]</span>
                    </div>

                    <div class="console-header-actions">
                        <form asp-area="" asp-controller="Compte" asp-action="Deconnexion" method="post" class="m-0">
                            <button type="submit" class="btn-ghost-enterprise">Deconnexion</button>
                        </form>
                    </div>
                </header>

                <main class="console-body" role="main">
                    @RenderBody()
                </main>
            </div>
        </div>
    }
    else
    {
        <div class="auth-shell">
            <header class="auth-header">
                <a class="d-flex align-items-center gap-2" asp-area="" asp-controller="Home" asp-action="Index">
                    <span class="console-brand-dot" aria-hidden="true"></span>
                    <span class="console-brand-name">DevSecOpsSaaS</span>
                </a>
                <div class="d-flex align-items-center gap-2">
                    <a class="btn-ghost-enterprise" href="/swagger" target="_blank">API Swagger</a>
                    <a class="btn-ghost-enterprise" asp-area="" asp-controller="SaasOwner" asp-action="Index">Portail Owner</a>
                    <a class="btn-primary-enterprise" asp-area="" asp-controller="Compte" asp-action="Connexion">Connexion</a>
                </div>
            </header>

            <main class="auth-main" role="main">
                @RenderBody()
            </main>
        </div>
    }

    <script src="~/lib/jquery/dist/jquery.min.js"></script>
    <script src="~/lib/bootstrap/dist/js/bootstrap.bundle.min.js"></script>
    <script src="~/js/site.js" asp-append-version="true"></script>
    @await RenderSectionAsync("Scripts", required: false)
</body>
</html>
```

## Views\Shared\_Layout.cshtml.css
```css
/* Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
for details on configuring this project to bundle and minify static web assets. */

a.navbar-brand {
  white-space: normal;
  text-align: center;
  word-break: break-all;
}

a {
  color: #0077cc;
}

.btn-primary {
  color: #fff;
  background-color: #1b6ec2;
  border-color: #1861ac;
}

.nav-pills .nav-link.active, .nav-pills .show > .nav-link {
  color: #fff;
  background-color: #1b6ec2;
  border-color: #1861ac;
}

.border-top {
  border-top: 1px solid #e5e5e5;
}
.border-bottom {
  border-bottom: 1px solid #e5e5e5;
}

.box-shadow {
  box-shadow: 0 .25rem .75rem rgba(0, 0, 0, .05);
}

button.accept-policy {
  font-size: 1rem;
  line-height: inherit;
}

.footer {
  position: absolute;
  bottom: 0;
  width: 100%;
  white-space: nowrap;
  line-height: 60px;
}

```

## Views\Shared\_ValidationScriptsPartial.cshtml
```html
<script src="~/lib/jquery-validation/dist/jquery.validate.min.js"></script>
<script src="~/lib/jquery-validation-unobtrusive/dist/jquery.validate.unobtrusive.min.js"></script>

```

## Areas\Admin\Views\_ViewImports.cshtml
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
```

## Areas\Admin\Views\_ViewStart.cshtml
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}

```

## Areas\Admin\Views\ClesApi\.gitkeep
```

```

## Areas\Admin\Views\ClesApi\Index.cshtml
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Admin.CleApiItemViewModel>
@{
    ViewData["Title"] = "Cles Pipeline CI/CD";
    var projets = ViewBag.ProjetsDisponibles as List<Microsoft.AspNetCore.Mvc.Rendering.SelectListItem> ?? new();
}

<div class="page-heading">
    <h1>Cles Pipeline CI/CD</h1>
    <p>Generez ou revoquez les jetons d'authentification utilises par vos pipelines sur POST /api/rapports.</p>
</div>

@if (TempData["CleGenereeUneFois"] is string cleClair)
{
    <div class="alert-enterprise-success">
        <div class="fw-semibold mb-1">Cle generee (affichage unique) :</div>
        <code class="text-white user-select-all">@cleClair</code>
    </div>
}
@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="row g-4">
    <div class="col-lg-4">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Nouvelle cle</h2>
            </div>
            <div class="surface-card-body">
                <form asp-action="Creer" method="post">
                    <div class="mb-3">
                        <label class="form-label" for="cleNom">Nom de la cle</label>
                        <input id="cleNom" name="Nom" class="form-control" required placeholder="Ex. GitHub Actions Main" />
                    </div>
                    <div class="mb-4">
                        <label class="form-label" for="cleProjetId">Projet</label>
                        <select id="cleProjetId" name="ProjetId" class="form-select" required>
                            <option value="">-- Selectionner un projet --</option>
                            @foreach (var p in projets)
                            {
                                <option value="@p.Value">@p.Text</option>
                            }
                        </select>
                    </div>
                    <button type="submit" class="btn-primary-enterprise w-100">Generer la cle</button>
                </form>
            </div>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Cles enregistrees</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Nom</th>
                                <th>Projet</th>
                                <th>Prefixe</th>
                                <th>Etat</th>
                                <th>Dernier usage</th>
                                <th class="text-end">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var c in Model)
                            {
                                <tr>
                                    <td class="fw-medium">@c.Nom</td>
                                    <td>@c.ProjetNom</td>
                                    <td><code>@c.Prefixe...</code></td>
                                    <td>@(c.EstRevoquee ? "Revoquee" : "Active")</td>
                                    <td class="text-dim small">@(c.DerniereUtilisation?.ToString("dd/MM/yyyy HH:mm") ?? "Jamais")</td>
                                    <td class="text-end">
                                        @if (!c.EstRevoquee)
                                        {
                                            <form asp-action="Revoquer" asp-route-id="@c.ClePipelineId" method="post" class="d-inline">
                                                <button type="submit" class="btn-ghost-enterprise">Revoquer</button>
                                            </form>
                                        }
                                    </td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
```

## Areas\Admin\Views\Dashboard\.gitkeep
```

```

## Areas\Admin\Views\Dashboard\Index.cshtml
```html
@using System.Text.Json
@model DevSecOpsSaaS.ViewModels.Admin.AdminDashboardViewModel
@{
    ViewData["Title"] = "Tableau de Bord Executif";
    var outilLabelsJson = JsonSerializer.Serialize(Model.RepartitionParOutil.Keys);
    var outilValuesJson = JsonSerializer.Serialize(Model.RepartitionParOutil.Values);
}

<div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-3">
    <div>
        <h1>Cockpit Executif &amp; Gouvernance</h1>
        <p>Indicateurs cles de posture securite, amplification contextuelle du risque et activite temps reel.</p>
    </div>
    <div class="d-flex flex-wrap gap-2">
        <a class="btn-ghost-enterprise" asp-area="Admin" asp-controller="Dashboard" asp-action="ExporterVulnerabilitesCsv">Exporter CSV</a>
        <a class="btn-ghost-enterprise" asp-area="Admin" asp-controller="Historique" asp-action="Index">Journal d'Audit</a>
        <a class="btn-primary-enterprise" asp-area="Admin" asp-controller="Projets" asp-action="Creer">Nouveau projet</a>
    </div>
</div>

<!-- 4 KPI Executifs principaux -->
<div class="row g-3 mb-4">
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Score Posture Securite</div>
                <div class="d-flex align-items-baseline gap-2 mt-1">
                    <span class="fs-2 fw-bold @(Model.ScorePostureSecurite >= 75 ? "text-success" : Model.ScorePostureSecurite >= 45 ? "text-warning" : "text-danger")">
                        @Model.ScorePostureSecurite
                    </span>
                    <span class="text-subtle small">/ 100</span>
                </div>
                <div class="text-subtle small mt-1">@Model.NbProjets projet(s) &middot; @Model.NbClesActives cle(s) active(s)</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">MTTR Moyen (Remediation)</div>
                <div class="fs-2 fw-bold mt-1">
                    @(Model.MttrHeures.HasValue ? $"{Model.MttrHeures.Value:0.0} h" : "N/A")
                </div>
                <div class="text-subtle small mt-1">@Model.NbVulnerabilitesCorrigees faille(s) corrigee(s)</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Critiques Exposees Internet</div>
                <div class="fs-2 fw-bold text-danger mt-1">@Model.NbCritiquesExposeesInternet</div>
                <div class="text-subtle small mt-1">@Model.NbVulnerabilitesOuvertes ouverte(s) &middot; @Model.NbVulnerabilitesEnCours en cours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-xl-3">
        <div class="surface-card h-100">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes SOC &amp; Scans CI/CD</div>
                <div class="fs-2 fw-bold mt-1">@Model.NbAlertesNouvelles <span class="fs-6 fw-normal text-dim">nouvelle(s)</span></div>
                <div class="text-subtle small mt-1">@Model.NbAnalysesTotal scan(s) ingere(s) &middot; @Model.NbUtilisateursActifs membre(s)</div>
            </div>
        </div>
    </div>
</div>

<!-- Graphiques Chart.js -->
<div class="row g-4 mb-4">
    <div class="col-lg-7">
        <div class="surface-card h-100">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Amplification Contextuelle : CVSS Brut vs Score Reel</h2>
            </div>
            <div class="surface-card-body">
                <canvas id="chartRiskAmplification" height="135"></canvas>
            </div>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="surface-card h-100">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Repartition par Scanner (SAST / SCA / Secrets)</h2>
            </div>
            <div class="surface-card-body d-flex align-items-center justify-content-center">
                @if (Model.RepartitionParOutil.Count == 0)
                {
                    <div class="text-subtle small py-5">Aucune analyse ingeree pour le moment.</div>
                }
                else
                {
                    <div style="max-width: 260px; width: 100%;">
                        <canvas id="chartScanners"></canvas>
                    </div>
                }
            </div>
        </div>
    </div>
</div>

<!-- Top Projets Risques + Flux d'Audit Temps Reel -->
<div class="row g-4">
    <div class="col-lg-6">
        <div class="surface-card h-100">
            <div class="surface-card-header d-flex justify-content-between align-items-center">
                <h2 class="surface-card-title m-0">Projets par Exposition au Risque</h2>
                <a class="small text-dim" asp-area="Admin" asp-controller="Projets" asp-action="Index">Tous les projets &rarr;</a>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Projet</th>
                                <th>Exposition</th>
                                <th>Actives</th>
                                <th>Score Max</th>
                            </tr>
                        </thead>
                        <tbody>
                            @if (Model.TopProjetsRisques.Count == 0)
                            {
                                <tr><td colspan="4" class="text-center text-subtle py-4">Aucun projet configure.</td></tr>
                            }
                            @foreach (var p in Model.TopProjetsRisques)
                            {
                                <tr>
                                    <td>
                                        <div class="fw-medium">@p.Nom</div>
                                        <div class="text-subtle small">Dernier scan : @(p.DernierScan?.ToString("dd/MM HH:mm") ?? "Jamais")</div>
                                    </td>
                                    <td>
                                        <span class="badge @(p.ExposeInternet ? "bg-danger" : "bg-secondary")">
                                            @(p.ExposeInternet ? "Internet" : "Interne")
                                        </span>
                                    </td>
                                    <td>@p.NbOuvertes</td>
                                    <td class="fw-semibold">@p.ScoreReelMax.ToString("0.00")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="surface-card h-100">
            <div class="surface-card-header d-flex justify-content-between align-items-center">
                <h2 class="surface-card-title m-0">Activite Recente (Journal d'Audit)</h2>
                <a class="small text-dim" asp-area="Admin" asp-controller="Historique" asp-action="Index">Tout l'historique &rarr;</a>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Evenement</th>
                                <th>Acteur</th>
                                <th class="text-end">Date</th>
                            </tr>
                        </thead>
                        <tbody>
                            @if (Model.DerniersEvenements.Count == 0)
                            {
                                <tr><td colspan="3" class="text-center text-subtle py-4">Aucun evenement enregistre.</td></tr>
                            }
                            @foreach (var ev in Model.DerniersEvenements)
                            {
                                <tr>
                                    <td>
                                        <div class="fw-medium small">@ev.Action &middot; <span class="text-dim">@ev.Cible</span></div>
                                        @if (!string.IsNullOrWhiteSpace(ev.Details))
                                        {
                                            <div class="text-subtle small">@ev.Details</div>
                                        }
                                    </td>
                                    <td class="small text-dim">@ev.ActeurNom</td>
                                    <td class="text-end small text-subtle">@ev.DateAction.ToString("dd/MM HH:mm")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script>
        (function () {
            const ctxRisk = document.getElementById('chartRiskAmplification');
            if (ctxRisk) {
                new Chart(ctxRisk, {
                    type: 'bar',
                    data: {
                        labels: ['CVSS Brut Moyen', 'Score Reel Global', 'Score Reel (Interne)', 'Score Reel (Internet)'],
                        datasets: [{
                            label: 'Score Moyen',
                            data: [
                                @Model.MoyenneScoreBrut.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReel.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReelInterne.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                @Model.MoyenneScoreReelInternet.ToString(System.Globalization.CultureInfo.InvariantCulture)
                            ],
                            backgroundColor: ['#52525b', '#f59e0b', '#3b82f6', '#e30613'],
                            borderRadius: 6
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: { legend: { display: false } },
                        scales: {
                            y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.06)' }, ticks: { color: '#a1a1aa' } },
                            x: { grid: { display: false }, ticks: { color: '#d4d4d8' } }
                        }
                    }
                });
            }

            const ctxScan = document.getElementById('chartScanners');
            if (ctxScan) {
                new Chart(ctxScan, {
                    type: 'doughnut',
                    data: {
                        labels: @Html.Raw(outilLabelsJson),
                        datasets: [{
                            data: @Html.Raw(outilValuesJson),
                            backgroundColor: ['#e30613', '#f59e0b', '#3b82f6', '#10b981', '#8b5cf6'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        plugins: {
                            legend: { position: 'bottom', labels: { color: '#d4d4d8', padding: 14 } }
                        }
                    }
                });
            }
        })();
    </script>
}
```

## Areas\Admin\Views\Historique\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Admin.HistoriqueAuditViewModel
@{
    ViewData["Title"] = "Journal d'Audit";
    var categories = new[] { "", "AUTHENTIFICATION", "CI_CD", "VULNERABILITE", "ALERTE_SOC", "ADMIN_SECURITE" };
}

<div class="d-flex flex-wrap justify-content-between align-items-center page-heading gap-3">
    <div>
        <h1>Journal d'Audit &amp; Tracabilite</h1>
        <p>Historique horodate des connexions, analyses CI/CD, cycles de vulnerabilites, decisions SOC et actions d'administration.</p>
    </div>
    <a class="btn-ghost-enterprise" asp-action="ExporterCsv">Exporter l'audit (CSV)</a>
</div>

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label">Categorie</label>
                <select name="categorie" class="form-select">
                    <option value="">Toutes les categories</option>
                    @foreach (var cat in categories.Where(c => !string.IsNullOrEmpty(c)))
                    {
                        <option value="@cat" selected="@(Model.CategorieFiltre == cat)">@cat</option>
                    }
                </select>
            </div>
            <div class="col-md-5">
                <label class="form-label">Recherche (acteur, CVE, projet, action)</label>
                <input type="text" name="recherche" value="@Model.RechercheFiltre" class="form-control" placeholder="Ex. CVE-2024, Trivy, Cle..." />
            </div>
            <div class="col-md-3 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a asp-action="Index" class="btn-ghost-enterprise">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Date (UTC)</th>
                        <th>Categorie</th>
                        <th>Action</th>
                        <th>Acteur</th>
                        <th>Cible &amp; Details</th>
                    </tr>
                </thead>
                <tbody>
                    @if (!Model.Evenements.Any())
                    {
                        <tr><td colspan="5" class="text-center text-subtle py-4">Aucun evenement trouve pour ces criteres.</td></tr>
                    }
                    @foreach (var e in Model.Evenements)
                    {
                        string badgeColor = e.Categorie switch
                        {
                            "AUTHENTIFICATION" => "bg-info text-dark",
                            "CI_CD" => "bg-secondary",
                            "VULNERABILITE" => "bg-warning text-dark",
                            "ALERTE_SOC" => "bg-danger",
                            "ADMIN_SECURITE" => "bg-primary",
                            _ => "bg-secondary"
                        };

                        <tr>
                            <td class="small text-dim text-nowrap">@e.DateAction.ToString("dd/MM/yyyy HH:mm:ss")</td>
                            <td><span class="badge @badgeColor">@e.Categorie</span></td>
                            <td class="fw-semibold small">@e.Action</td>
                            <td class="small">@e.ActeurNom</td>
                            <td>
                                <div class="fw-medium small">@e.Cible</div>
                                @if (!string.IsNullOrWhiteSpace(e.Details))
                                {
                                    <div class="text-subtle small">@e.Details</div>
                                }
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>
```

## Areas\Admin\Views\Parametres\.gitkeep
```

```

## Areas\Admin\Views\Parametres\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Admin.ParametreScoringViewModel
@{
    ViewData["Title"] = "Scoring et Alertes";
}

<div class="page-heading">
    <h1>Parametres de scoring et d'alerte</h1>
    <p>Ajustez les ponderations par gravite, l'exposition reseau, le seuil SOC et le destinataire Telegram.</p>
</div>

@if (TempData["Succes"] is string msg)
{
    <div class="alert-enterprise-success">@msg</div>
}

<div class="surface-card" style="max-width: 780px;">
    <div class="surface-card-body">
        <form asp-action="Enregistrer" method="post">
            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>

            <div class="row g-3 mb-3">
                <div class="col-md-3">
                    <label asp-for="FacteurFaible" class="form-label"></label>
                    <input asp-for="FacteurFaible" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurMoyenne" class="form-label"></label>
                    <input asp-for="FacteurMoyenne" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurHaute" class="form-label"></label>
                    <input asp-for="FacteurHaute" class="form-control" step="0.01" />
                </div>
                <div class="col-md-3">
                    <label asp-for="FacteurCritique" class="form-label"></label>
                    <input asp-for="FacteurCritique" class="form-control" step="0.01" />
                </div>
            </div>

            <div class="row g-3 mb-3">
                <div class="col-md-4">
                    <label asp-for="FacteurInternet" class="form-label"></label>
                    <input asp-for="FacteurInternet" class="form-control" step="0.01" />
                </div>
                <div class="col-md-4">
                    <label asp-for="FacteurInterne" class="form-label"></label>
                    <input asp-for="FacteurInterne" class="form-control" step="0.01" />
                </div>
                <div class="col-md-4">
                    <label asp-for="SeuilAlerte" class="form-label"></label>
                    <input asp-for="SeuilAlerte" class="form-control" step="0.1" />
                </div>
            </div>

            <div class="mb-4">
                <label asp-for="TelegramChatId" class="form-label"></label>
                <input asp-for="TelegramChatId" class="form-control" placeholder="Ex. -100200300400" />
                <span asp-validation-for="TelegramChatId" class="text-danger small"></span>
            </div>

            <div class="d-flex flex-wrap gap-2">
                <button type="submit" class="btn-primary-enterprise">Enregistrer les parametres</button>
            </div>
        </form>

        <hr class="divider-hairline" />

        <form asp-action="Recalculer" method="post" class="d-flex justify-content-between align-items-center">
            <div>
                <div class="fw-medium small">Recalcul global des scores de l'organisation</div>
                <div class="text-subtle small">Applique les facteurs courants aux vulnerabilites enregistrees.</div>
            </div>
            <button type="submit" class="btn-ghost-enterprise">Recalculer</button>
        </form>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Areas\Admin\Views\Projets\.gitkeep
```

```

## Areas\Admin\Views\Projets\Formulaire.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Admin.ProjetFormViewModel
@{
    bool estEdition = Model.ProjetId.HasValue;
    ViewData["Title"] = estEdition ? "Modifier un projet" : "Nouveau projet";
}

<div style="max-width: 720px;">
    <div class="page-heading">
        <h1>@(estEdition ? "Modifier le projet" : "Creer un projet")</h1>
        <p>Parametres d'evaluation du risque et affectation des developpeurs.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="@(estEdition ? "Modifier" : "Creer")" method="post">
                @if (estEdition)
                {
                    <input type="hidden" asp-for="ProjetId" />
                }
                <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>

                <div class="mb-3">
                    <label asp-for="Nom" class="form-label"></label>
                    <input asp-for="Nom" class="form-control" />
                    <span asp-validation-for="Nom" class="text-danger small"></span>
                </div>

                <div class="mb-3">
                    <label asp-for="DepotUrl" class="form-label"></label>
                    <input asp-for="DepotUrl" class="form-control" />
                    <span asp-validation-for="DepotUrl" class="text-danger small"></span>
                </div>

                <div class="row g-3 mb-3">
                    <div class="col-md-6">
                        <label asp-for="CriticiteId" class="form-label"></label>
                        <select asp-for="CriticiteId" asp-items="Model.CriticitesDisponibles" class="form-select">
                            <option value="">-- Selectionner une criticite --</option>
                        </select>
                        <span asp-validation-for="CriticiteId" class="text-danger small"></span>
                    </div>
                    <div class="col-md-6 d-flex align-items-end">
                        <div class="form-check mb-2">
                            <input asp-for="ExposeInternet" class="form-check-input" />
                            <label asp-for="ExposeInternet" class="form-check-label text-dim"></label>
                        </div>
                    </div>
                </div>

                <div class="mb-4">
                    <label asp-for="DeveloppeursSelectionnesIds" class="form-label"></label>
                    <select asp-for="DeveloppeursSelectionnesIds" asp-items="Model.DeveloppeursDisponibles" class="form-select" multiple size="4"></select>
                    <div class="form-text text-subtle">Maintenez Ctrl/Cmd pour selectionner plusieurs developpeurs.</div>
                </div>

                <div class="d-flex justify-content-between">
                    <a asp-action="Index" class="btn-ghost-enterprise">Retour</a>
                    <button type="submit" class="btn-primary-enterprise">Enregistrer</button>
                </div>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Areas\Admin\Views\Projets\Index.cshtml
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Admin.ProjetListeItemViewModel>
@{
    ViewData["Title"] = "Projets";
}

<div class="d-flex justify-content-between align-items-center page-heading">
    <div>
        <h1>Projets</h1>
        <p>Configurez les depots, niveaux de criticite, exposition reseau et affectations developpeurs.</p>
    </div>
    <a class="btn-primary-enterprise" asp-action="Creer">Nouveau projet</a>
</div>

@if (TempData["Succes"] is string msg)
{
    <div class="alert-enterprise-success">@msg</div>
}

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Projet</th>
                        <th>Depot</th>
                        <th>Criticite</th>
                        <th>Exposition</th>
                        <th>Devs</th>
                        <th>Failles ouvertes</th>
                        <th class="text-end">Action</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach (var p in Model)
                    {
                        <tr>
                            <td class="fw-medium">@p.Nom</td>
                            <td class="text-dim small">@p.DepotUrl</td>
                            <td>@p.CriticiteLibelle</td>
                            <td>@(p.ExposeInternet ? "Internet" : "Interne")</td>
                            <td>@p.NbDeveloppeurs</td>
                            <td>@p.NbVulnerabilitesOuvertes</td>
                            <td class="text-end">
                                <a class="btn-ghost-enterprise" asp-action="Modifier" asp-route-id="@p.ProjetId">Modifier</a>
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>
```

## Areas\Admin\Views\SaasOwner\ConnexionOwner.cshtml
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.OwnerLoginViewModel
@{
    ViewData["Title"] = "SaaS Owner — Authentification";
}

<div class="auth-container">
    <div class="page-heading">
        <h1>Portail Proprietaire SaaS</h1>
        <p>Authentifiez-vous avec votre cle maitre pour provisionner et superviser les organisations clientes.</p>
    </div>

    <div class="surface-card">
        <div class="surface-card-body">
            <form asp-action="ConnexionOwner" method="post">
                @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                {
                    <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                }

                <div class="mb-4">
                    <label asp-for="MasterKey" class="form-label"></label>
                    <input asp-for="MasterKey" class="form-control" autocomplete="off" placeholder="••••••••••••" />
                    <span asp-validation-for="MasterKey" class="text-danger small"></span>
                </div>

                <button type="submit" class="btn-primary-enterprise w-100">Acceder au provisionnement</button>
            </form>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Areas\Admin\Views\SaasOwner\Index.cshtml
```html
@model DevSecOpsSaaS.Controllers.SaasOwnerController.SaasOwnerDashboardViewModel
@{
    ViewData["Title"] = "SaaS Owner — Provisionnement des Organisations";
}

<div class="landing-page" style="padding-top: 32px;">
    <div class="d-flex justify-content-between align-items-center page-heading">
        <div>
            <h1>Provisionnement des organisations</h1>
            <p>Creez des environnements clients isoles et delivrez un lien d'activation unique a leur administrateur.</p>
        </div>
        <form asp-action="DeconnexionOwner" method="post" class="m-0">
            <button type="submit" class="btn-ghost-enterprise">Fermer la session Owner</button>
        </form>
    </div>

    @if (TempData["LienActivationTenant"] is string lien)
    {
        <div class="alert-enterprise-success">
            <div class="fw-semibold mb-1">@TempData["Succes"]</div>
            <div class="small text-dim mb-1">Lien d'activation Admin (usage unique, valable 7 jours) :</div>
            <code class="text-white user-select-all d-block">@lien</code>
        </div>
    }

    <div class="row g-4">
        <div class="col-lg-4">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Accorder l'acces a une organisation</h2>
                </div>
                <div class="surface-card-body">
                    <form asp-action="ProvisionnerOrganisation" method="post">
                        @if (!ViewData.ModelState.IsValid && ViewData.ModelState[string.Empty]?.Errors.Count > 0)
                        {
                            <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                        }

                        <div class="mb-3">
                            <label asp-for="NouveauTenant.NomOrganisation" class="form-label"></label>
                            <input asp-for="NouveauTenant.NomOrganisation" class="form-control" placeholder="Ex. Banque Atlantique Tech" />
                            <span asp-validation-for="NouveauTenant.NomOrganisation" class="text-danger small"></span>
                        </div>

                        <div class="mb-4">
                            <label asp-for="NouveauTenant.EmailAdmin" class="form-label"></label>
                            <input asp-for="NouveauTenant.EmailAdmin" class="form-control" placeholder="rssi@client.ma" />
                            <span asp-validation-for="NouveauTenant.EmailAdmin" class="text-danger small"></span>
                        </div>

                        <button type="submit" class="btn-primary-enterprise w-100">Creer et generer l'acces Admin</button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-lg-8">
            <div class="surface-card">
                <div class="surface-card-header">
                    <h2 class="surface-card-title">Organisations provisionnees (@Model.Organisations.Count)</h2>
                </div>
                <div class="surface-card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-dark table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Organisation</th>
                                    <th>Creation</th>
                                    <th>Membres</th>
                                    <th>Projets</th>
                                    <th>Activation Admin</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach (var org in Model.Organisations)
                                {
                                    <tr>
                                        <td>#@org.OrganisationId</td>
                                        <td class="fw-medium">@org.Nom</td>
                                        <td class="text-dim small">@org.DateCreation.ToString("dd/MM/yyyy")</td>
                                        <td>@org.NbUtilisateurs</td>
                                        <td>@org.NbProjets</td>
                                        <td class="small">
                                            @if (!string.IsNullOrEmpty(org.InvitationAdminEnAttente))
                                            {
                                                <a asp-controller="Compte" asp-action="AccepterInvitation" asp-route-jeton="@org.InvitationAdminEnAttente" class="text-dim">
                                                    Lien en attente
                                                </a>
                                            }
                                            else
                                            {
                                                <span class="text-subtle">Active</span>
                                            }
                                        </td>
                                    </tr>
                                }
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Areas\Admin\Views\Utilisateurs\.gitkeep
```

```

## Areas\Admin\Views\Utilisateurs\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Admin.GestionUtilisateursViewModel
@{
    ViewData["Title"] = "Utilisateurs et invitations";
}

<div class="page-heading">
    <h1>Utilisateurs et invitations</h1>
    <p>Administrez les membres de l'organisation et emettez des invitations a usage unique.</p>
</div>

@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="row g-4">
    <div class="col-lg-4">
        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Nouvelle invitation</h2>
            </div>
            <div class="surface-card-body">
                <form asp-action="Inviter" method="post">
                    @if (!ViewData.ModelState.IsValid)
                    {
                        <div asp-validation-summary="ModelOnly" class="alert-enterprise-danger"></div>
                    }

                    <div class="mb-3">
                        <label asp-for="NouvelleInvitation.Email" class="form-label"></label>
                        <input asp-for="NouvelleInvitation.Email" class="form-control" placeholder="collaborateur@entreprise.com" />
                        <span asp-validation-for="NouvelleInvitation.Email" class="text-danger small"></span>
                    </div>

                    <div class="mb-4">
                        <label asp-for="NouvelleInvitation.RoleId" class="form-label"></label>
                        <select asp-for="NouvelleInvitation.RoleId" asp-items="Model.RolesDisponibles" class="form-select">
                            <option value="">-- Selectionner un role --</option>
                        </select>
                        <span asp-validation-for="NouvelleInvitation.RoleId" class="text-danger small"></span>
                    </div>

                    <button type="submit" class="btn-primary-enterprise w-100">Generer l'invitation</button>
                </form>
            </div>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="surface-card mb-4">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Membres de l'organisation</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Nom</th>
                                <th>Email</th>
                                <th>Role</th>
                                <th>Statut</th>
                                <th class="text-end">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var u in Model.Utilisateurs)
                            {
                                <tr>
                                    <td>@u.NomComplet</td>
                                    <td class="text-dim">@u.Email</td>
                                    <td>@u.RoleLibelle</td>
                                    <td>@(u.EstActif ? "Actif" : "Inactif")</td>
                                    <td class="text-end">
                                        <form asp-action="BasculerActif" method="post" class="d-inline">
                                            <input type="hidden" name="utilisateurId" value="@u.UtilisateurId" />
                                            <button type="submit" class="btn-ghost-enterprise">
                                                @(u.EstActif ? "Desactiver" : "Activer")
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="surface-card">
            <div class="surface-card-header">
                <h2 class="surface-card-title">Historique des invitations</h2>
            </div>
            <div class="surface-card-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark align-middle mb-0">
                        <thead>
                            <tr>
                                <th>Email</th>
                                <th>Role</th>
                                <th>Jeton</th>
                                <th>Expiration</th>
                                <th>Etat</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach (var inv in Model.Invitations)
                            {
                                <tr>
                                    <td>@inv.Email</td>
                                    <td>@inv.RoleLibelle</td>
                                    <td><code class="text-dim">@inv.Jeton</code></td>
                                    <td class="text-dim">@inv.DateExpiration.ToString("dd/MM/yyyy")</td>
                                    <td>@(inv.EstUtilisee ? "Utilisee" : "En attente")</td>
                                </tr>
                            }
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

@section Scripts {
    <partial name="_ValidationScriptsPartial" />
}
```

## Areas\Dev\Views\_ViewImports.cshtml
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
```

## Areas\Dev\Views\_ViewStart.cshtml
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}

```

## Areas\Dev\Views\Dashboard\.gitkeep
```

```

## Areas\Dev\Views\Dashboard\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Dev.DevDashboardViewModel
@{
    ViewData["Title"] = "Espace Developpeur";
}

<div class="page-heading">
    <h1>Vue d'ensemble Ingenierie</h1>
    <p>Suivi des projets affectes et de la remediation des vulnerabilites.</p>
</div>

<div class="row g-3 mb-4">
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Projets affectes</div>
                <div class="fs-3 fw-semibold">@Model.NbProjetsAffectes</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Failles ouvertes</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesOuvertes</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">En cours de correction</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesEnCours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Corrigee(s)</div>
                <div class="fs-3 fw-semibold">@Model.NbVulnerabilitesCorrigees</div>
            </div>
        </div>
    </div>
</div>

<div class="d-flex gap-2">
    <a class="btn-primary-enterprise" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Voir les vulnerabilites</a>
    <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Projets" asp-action="Index">Mes projets affectes</a>
</div>
```

## Areas\Dev\Views\Projets\.gitkeep
```

```

## Areas\Dev\Views\Projets\Index.cshtml
```html
@model IEnumerable<DevSecOpsSaaS.ViewModels.Dev.DevProjetItemViewModel>
@{
    ViewData["Title"] = "Projets affectes";
}

<div class="app-page-header">
    <div>
        <h1 class="app-page-title">Projets affectes</h1>
        <p class="app-page-subtitle">Perimetre des applications assignees a votre compte developpeur.</p>
    </div>
</div>

<div class="app-table-card">
    <table class="app-table">
        <thead>
            <tr>
                <th>Projet</th>
                <th>Depot</th>
                <th>Criticite</th>
                <th>Exposition</th>
                <th>Ouvertes</th>
                <th>En cours</th>
                <th>Derniere analyse</th>
                <th>Action</th>
            </tr>
        </thead>
        <tbody>
            @if (!Model.Any())
            {
                <tr>
                    <td colspan="8" class="app-empty-cell">Aucun projet affecte a votre compte.</td>
                </tr>
            }
            else
            {
                @foreach (var p in Model)
                {
                    var badgeClass = p.CriticiteLibelle.Contains("Critique", StringComparison.OrdinalIgnoreCase)
                        ? "app-badge app-badge-danger"
                        : "app-badge app-badge-warning";

                    <tr>
                        <td><strong>@p.Nom</strong></td>
                        <td><span class="app-repo-link">@p.DepotUrl</span></td>
                        <td><span class="@badgeClass">@p.CriticiteLibelle</span></td>
                        <td>
                            <span class="app-badge">
                                @(p.ExposeInternet ? "Expose Internet" : "Interne")
                            </span>
                        </td>
                        <td><strong>@p.NbOuvertes</strong></td>
                        <td><strong>@p.NbEnCours</strong></td>
                        <td>@(p.DerniereAnalyseDate.HasValue ? p.DerniereAnalyseDate.Value.ToString("dd/MM/yyyy HH:mm") : "Aucune")</td>
                        <td>
                            <a class="app-btn"
                               asp-area="Dev"
                               asp-controller="Vulnerabilites"
                               asp-action="Index"
                               asp-route-projetId="@p.ProjetId">
                                Voir vulnerabilites
                            </a>
                        </td>
                    </tr>
                }
            }
        </tbody>
    </table>
</div>
```

## Areas\Dev\Views\Vulnerabilites\.gitkeep
```

```

## Areas\Dev\Views\Vulnerabilites\Index.cshtml
```html
@using DevSecOpsSaaS.Models.Enums
@model DevSecOpsSaaS.ViewModels.Dev.DevVulnerabilitesListeViewModel
@{
    ViewData["Title"] = "Vulnerabilites";
    string codeOuverte = StatutVulnerabiliteCode.Ouverte.ToString();
    string codeCorrigee = StatutVulnerabiliteCode.Corrigee.ToString();
}

<div class="d-flex justify-content-between align-items-center page-heading">
    <div>
        <h1>Vulnerabilites &amp; Remediation</h1>
        <p>Suivi des failles detectees par branche/commit, guides de correction et historique de cycle de vie.</p>
    </div>
    <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Projets" asp-action="Index">Retour aux projets</a>
</div>

@if (TempData["Succes"] != null)
{
    <div class="alert-enterprise-success">@TempData["Succes"]</div>
}

@if (TempData["Erreur"] != null)
{
    <div class="alert-enterprise-danger">@TempData["Erreur"]</div>
}

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label">Projet</label>
                <select name="projetId" class="form-select" asp-items="Model.ProjetsAffectes">
                    <option value="">Tous les projets</option>
                </select>
            </div>
            <div class="col-md-4">
                <label class="form-label">Statut</label>
                <select name="statutId" class="form-select" asp-items="Model.StatutsDisponibles">
                    <option value="">Tous les statuts</option>
                </select>
            </div>
            <div class="col-md-4 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a class="btn-ghost-enterprise" asp-area="Dev" asp-controller="Vulnerabilites" asp-action="Index">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>CVE / Titre &amp; Contexte Git</th>
                        <th>Projet</th>
                        <th>Paquet / Emplacement</th>
                        <th>Score (Brut / Reel)</th>
                        <th>Statut</th>
                        <th class="text-end">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    @if (!Model.Vulnerabilites.Any())
                    {
                        <tr>
                            <td colspan="6" class="text-center text-subtle py-4">Aucune vulnerabilite trouvee dans ce perimetre.</td>
                        </tr>
                    }
                    else
                    {
                        @foreach (var v in Model.Vulnerabilites)
                        {
                            var badgeStatut = string.Equals(v.StatutCode, codeCorrigee, StringComparison.OrdinalIgnoreCase)
                                ? "bg-success"
                                : string.Equals(v.StatutCode, codeOuverte, StringComparison.OrdinalIgnoreCase)
                                    ? "bg-danger"
                                    : "bg-warning text-dark";

                            <tr>
                                <td>
                                    <div class="d-flex align-items-center gap-2">
                                        <span class="fw-semibold text-white">@(string.IsNullOrWhiteSpace(v.CveId) ? "N/A" : v.CveId)</span>
                                        <span class="badge bg-secondary">@v.OutilDetection</span>
                                    </div>
                                    <div class="small text-dim mt-1">@v.Titre</div>
                                    <div class="small text-subtle mt-1">
                                        Branche : <code>@v.BrancheDetection</code> &middot; Commit : <code>@(v.CommitShaDetection?.Length > 8 ? v.CommitShaDetection[..8] : v.CommitShaDetection)</code>
                                    </div>
                                    @if (!string.IsNullOrWhiteSpace(v.Recommandation))
                                    {
                                        <div class="mt-2 p-2 rounded small" style="background: rgba(255,255,255,0.03); border: 1px solid var(--line-hairline);">
                                            <span class="text-dim">Fix :</span> <span class="text-white">@v.Recommandation</span>
                                        </div>
                                    }
                                </td>
                                <td>@v.ProjetNom</td>
                                <td>
                                    @if (!string.IsNullOrWhiteSpace(v.Package))
                                    {
                                        <div><code>@v.Package</code></div>
                                    }
                                    @if (!string.IsNullOrWhiteSpace(v.Fichier))
                                    {
                                        <div class="small text-subtle">@v.Fichier@(v.Ligne.HasValue ? $":{v.Ligne}" : "")</div>
                                    }
                                </td>
                                <td>
                                    <span class="text-dim">@v.ScoreBrut.ToString("0.0")</span>
                                    <span class="text-subtle mx-1">/</span>
                                    <strong class="text-white">@v.ScoreReel.ToString("0.00")</strong>
                                </td>
                                <td><span class="badge @badgeStatut">@v.StatutLibelle</span></td>
                                <td class="text-end">
                                    <div class="d-flex flex-column align-items-end gap-2">
                                        @if (string.Equals(v.StatutCode, codeOuverte, StringComparison.OrdinalIgnoreCase))
                                        {
                                            <form asp-area="Dev" asp-controller="Vulnerabilites" asp-action="PasserEnCours" method="post" class="m-0">
                                                <input type="hidden" name="vulnerabiliteId" value="@v.VulnerabiliteId" />
                                                <input type="hidden" name="projetIdFiltre" value="@Model.ProjetIdFiltre" />
                                                <input type="hidden" name="statutIdFiltre" value="@Model.StatutIdFiltre" />
                                                <button type="submit" class="btn-primary-enterprise">Prendre en charge</button>
                                            </form>
                                        }
                                        <button type="button" class="btn-ghost-enterprise" data-bs-toggle="modal" data-bs-target="#histModal_@v.VulnerabiliteId">
                                            Historique (@v.Historique.Count)
                                        </button>
                                    </div>

                                    <!-- Modal Historique Cycle de Vie -->
                                    <div class="modal fade text-start" id="histModal_@v.VulnerabiliteId" tabindex="-1" aria-hidden="true">
                                        <div class="modal-dialog modal-lg modal-dialog-centered">
                                            <div class="modal-content bg-dark text-white border-secondary">
                                                <div class="modal-header border-secondary">
                                                    <h5 class="modal-title">Cycle de vie &middot; @v.CveId (@v.ProjetNom)</h5>
                                                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Fermer"></button>
                                                </div>
                                                <div class="modal-body">
                                                    @if (v.Historique.Count == 0)
                                                    {
                                                        <p class="text-dim small mb-0">Detectee le @v.DatePremiereDetection.ToString("dd/MM/yyyy HH:mm") (aucun evenement supplementaire).</p>
                                                    }
                                                    else
                                                    {
                                                        <ul class="list-group list-group-flush">
                                                            @foreach (var h in v.Historique)
                                                            {
                                                                <li class="list-group-item bg-transparent text-white border-secondary px-0">
                                                                    <div class="d-flex justify-content-between small">
                                                                        <strong class="text-warning">@h.Action</strong>
                                                                        <span class="text-subtle">@h.DateAction.ToString("dd/MM/yyyy HH:mm:ss") UTC</span>
                                                                    </div>
                                                                    <div class="small text-dim">Par : @h.ActeurNom</div>
                                                                    @if (!string.IsNullOrWhiteSpace(h.Details))
                                                                    {
                                                                        <div class="small text-subtle mt-1">@h.Details</div>
                                                                    }
                                                                </li>
                                                            }
                                                        </ul>
                                                    }
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                </td>
                            </tr>
                        }
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>
```

## Areas\Soc\Views\_ViewImports.cshtml
```html
@using DevSecOpsSaaS
@using DevSecOpsSaaS.Models
@using DevSecOpsSaaS.Models.Enums
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
```

## Areas\Soc\Views\_ViewStart.cshtml
```html
@{
    Layout = "~/Views/Shared/_Layout.cshtml";
}

```

## Areas\Soc\Views\Alertes\.gitkeep
```

```

## Areas\Soc\Views\Alertes\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Soc.SocAlertesListeViewModel
@{
    ViewData["Title"] = "Alertes SOC";
    var idResolue = Model.StatutsDisponibles.FirstOrDefault(s => s.Text.Contains("Resolue", StringComparison.OrdinalIgnoreCase))?.Value;
    var idFauxPositif = Model.StatutsDisponibles.FirstOrDefault(s => s.Text.Contains("Faux positif", StringComparison.OrdinalIgnoreCase))?.Value;
}

<div class="page-heading">
    <h1>File des alertes SOC</h1>
    <p>Prenez en charge les alertes critiques et consignez vos decisions de resolution ou de faux positif.</p>
</div>

@if (TempData["Succes"] is string okMsg)
{
    <div class="alert-enterprise-success">@okMsg</div>
}
@if (TempData["Erreur"] is string errMsg)
{
    <div class="alert-enterprise-danger">@errMsg</div>
}

<div class="surface-card mb-4">
    <div class="surface-card-body">
        <form asp-action="Index" method="get" class="row g-3 align-items-end">
            <div class="col-md-4">
                <label class="form-label" for="statutAlerteId">Filtrer par statut d'alerte</label>
                <select id="statutAlerteId" name="statutAlerteId" asp-items="Model.StatutsDisponibles" class="form-select">
                    <option value="">Tous les statuts</option>
                </select>
            </div>
            <div class="col-md-3 d-flex gap-2">
                <button type="submit" class="btn-primary-enterprise w-100">Filtrer</button>
                <a asp-action="Index" class="btn-ghost-enterprise">Reset</a>
            </div>
        </form>
    </div>
</div>

<div class="surface-card">
    <div class="surface-card-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Alerte &amp; Faille</th>
                        <th>Projet</th>
                        <th>Score reel</th>
                        <th>Statut</th>
                        <th>Prise en charge / Cloture</th>
                        <th>Traitement</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach (var a in Model.Alertes)
                    {
                        <tr>
                            <td>
                                <div class="fw-medium">#@a.AlerteId &middot; @a.CveId</div>
                                <div class="text-dim small">@a.TitreVulnerabilite (<code>@a.Package</code>)</div>
                                @if (!string.IsNullOrWhiteSpace(a.Commentaire))
                                {
                                    <div class="text-subtle small mt-1">Note : @a.Commentaire</div>
                                }
                            </td>
                            <td>
                                <div>@a.ProjetNom</div>
                                <div class="text-subtle small">@(a.ProjetExposeInternet ? "Expose Internet" : "Interne") &middot; Notif : @(a.NotificationEnvoyee ? "Oui" : "Non")</div>
                            </td>
                            <td class="fw-semibold">@a.ScoreReel.ToString("0.00")</td>
                            <td>@a.StatutLibelle</td>
                            <td class="small text-dim">
                                <div>Creation : @a.DateCreation.ToString("dd/MM HH:mm")</div>
                                @if (a.DatePriseEnCharge.HasValue)
                                {
                                    <div>Prise en charge : @a.DatePriseEnCharge.Value.ToString("dd/MM HH:mm")</div>
                                }
                                @if (a.DateCloture.HasValue)
                                {
                                    <div>Cloture : @a.DateCloture.Value.ToString("dd/MM HH:mm")</div>
                                }
                                @if (!string.IsNullOrWhiteSpace(a.AnalysteAssigneNom))
                                {
                                    <div class="text-subtle">Analyste : @a.AnalysteAssigneNom</div>
                                }
                            </td>
                            <td style="min-width: 260px;">
                                @if (a.StatutCode == "Nouvelle")
                                {
                                    <form asp-action="PrendreEnCharge" method="post" class="d-flex flex-column gap-2">
                                        <input type="hidden" name="alerteId" value="@a.AlerteId" />
                                        <input type="text" name="commentaire" class="form-control form-control-sm" placeholder="Note de prise en charge..." />
                                        <button type="submit" class="btn-primary-enterprise">Prendre en charge</button>
                                    </form>
                                }
                                else if (a.StatutCode == "EnCours")
                                {
                                    <form asp-action="Cloturer" method="post" class="d-flex flex-column gap-2">
                                        <input type="hidden" name="AlerteId" value="@a.AlerteId" />
                                        <select name="NouveauStatutAlerteId" class="form-select form-select-sm" required>
                                            @if (!string.IsNullOrEmpty(idResolue))
                                            {
                                                <option value="@idResolue">Resolue</option>
                                            }
                                            @if (!string.IsNullOrEmpty(idFauxPositif))
                                            {
                                                <option value="@idFauxPositif">Faux positif</option>
                                            }
                                        </select>
                                        <input type="text" name="Commentaire" class="form-control form-control-sm" placeholder="Justification de cloture..." required />
                                        <button type="submit" class="btn-primary-enterprise">Cloturer l'alerte</button>
                                    </form>
                                }
                                else
                                {
                                    <span class="text-subtle small">Cloturee</span>
                                }
                            </td>
                        </tr>
                    }
                </tbody>
            </table>
        </div>
    </div>
</div>
```

## Areas\Soc\Views\Dashboard\.gitkeep
```

```

## Areas\Soc\Views\Dashboard\Index.cshtml
```html
@model DevSecOpsSaaS.ViewModels.Soc.SocDashboardViewModel
@{
    ViewData["Title"] = "Operations SOC";
}

<div class="page-heading">
    <h1>Vue d'ensemble SOC</h1>
    <p>Supervision des alertes declenchees au-dessus du seuil de risque de l'organisation.</p>
</div>

<div class="row g-3 mb-4">
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes nouvelles</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesNouvelles</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">En cours d'investigation</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesEnCours</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Alertes resolues</div>
                <div class="fs-3 fw-semibold">@Model.NbAlertesResolues</div>
            </div>
        </div>
    </div>
    <div class="col-sm-6 col-lg-3">
        <div class="surface-card">
            <div class="surface-card-body">
                <div class="meta-item-label">Score reel max actif</div>
                <div class="fs-3 fw-semibold">@Model.ScoreMaxActif.ToString("0.00")</div>
            </div>
        </div>
    </div>
</div>

<a class="btn-primary-enterprise" asp-area="Soc" asp-controller="Alertes" asp-action="Index">Ouvrir la file des alertes</a>
```

## wwwroot\favicon.ico
```
           �  &        h  �  (       @          �                                                            ((()������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������ʠ��ˡ��ʞ��ɞ��л����������������������������������������������������������������������������������������������������������ˢ�ΘC�ϛG�͙A�͙B�ϴ�����������������������������������������������������������������������������������������������������������̥�ЛJ�џP�ӤX�ӤX�Ѻ�����������������������������������������������������������������������������������������������������������ͥ�ϛI�Ԧ\�ўN�НK�ж�����������������������������������������������������������������������������������������������������������Χ�ѝL�է^�ўN�МL�ж�����������������������������������������������������������������������������������������������������������Ϩ�ўN�ը`�џP�НM�з�����������������������������������������������������������������������������������������������������������ϩ�ѝM�֨`�џP�НM�ж�����������������������������������������������������������������������������������������������������������ѫ�ӡU�׫f�ӢV�ҠS�Ѹ�����������������������������������������������������������������������������������������������������������Ѭ�ҟQ�שc�ӠS�ҟP�Ѹ�����������������������������������������������������������������������������������������������������������Ү�գY�٭j�եZ�ԣX�Һ�����������������������������������������������������������������������������������������������������������Ү�բW�٬i�դY�ԢW�ҹ�����������������������������������������������������������������������������������������������������������Ӱ�֤\�ڮm�צ^�դ[�һ����������������������������������������������������������������������������������������������...#���������ӱ�֣[�ڭk�֤\�գY�Ӻ����������������������������������������������������������������������������������������������   ���������ճ�٧b�ܰr�٧c�ئ`�Ի����������������������������������������������������������������������������������������������   ���������Բ�פ^�ۮo�إ`�פ]�Ӻ����������������������������������������������������������������������������������������������   ���������յ�ڨe�޲w�޴y�޲w��Ĩ���������������������������������������������������������������������������������������������   ���������Դ�٦a�ݯr�٦a�إ_�Ժ����������������������������������������������������������������������������������������������   ���������ն�۩g�޲w�۪i�کg�ս����������������������������������������������������������������������������������������������   ���������յ�ڧd�ޱu�کf�ڧd�ռ����������������������������������������������������������������������������������������������   ���������շ�ۨg�޲w�۪j�۩g�ս����������������������������������������������������������������������������������������������   ���������ַ�۩i�߲y�ܫk�۪i�ս��������������������������������������������������������������������������������������������   ���������շ�ۨi�߲y�ݬn�ܫm��¥�������������������������������������������������������������������������������������������Ç   ���������ָ�ܪl�ޮr�߲y��~��˵��������������������������������������������������������������������������������������������������������ַ�ܨi�ݫl�ܩi�ܩj�ս����������������������������������������������������������������������������������������ۿ�������������������շ��ָ��ַ��ָ�����������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������������ܿ���������������������                                                                                                                                (                 @                  ��у��̅��˅��˅��ʅ��ʅ��Ʌ�������������������������������۶�����������������������������������������������������������������������۳u�НL�Ыn�����������������������������������������������������ܵx�ҢV�Щm�����������������������������������������������������ܶ{�ӣX�Ъn�����������������������������������������������������޸�ե\�Ѭq�����������������������������������������������������຃�רa�Ӯu�����������������������������������������������������Ệ�ةd�ԯx������������������������������������������������S����⽉�ګi�հ{������������������������������������������������E����㾌�ܯq�ص�������������������������������������������������E����侎�ܭo�ײ�������������������������������������������������E����俏�ݮq�س�������������������������������������������������E����忑�ޯu�ܻ�������������������������������������������������C�����ϭ������ġ�������������������������������������������ҟ����������������������������������������������������������������������������A����������������������������������ן���������                                                                
```

## wwwroot\css\site.css
```css
:root {
    --bg-canvas: #0A0A0B;
    --bg-rail: #0E0E10;
    --bg-card: #141416;
    --bg-field: #1A1A1E;
    --line-hairline: rgba(255, 255, 255, 0.09);
    --line-strong: rgba(255, 255, 255, 0.18);
    --text-high: #F4F4F6;
    --text-mid: #A6A6B0;
    --text-low: #6E6E78;
    --crimson: #E30613;
    --crimson-hover: #C40510;
    --crimson-tint: rgba(227, 6, 19, 0.14);
    --radius-sm: 6px;
    --radius-md: 10px;
    --radius-lg: 14px;
}

* {
    box-sizing: border-box;
}

html,
body {
    margin: 0;
    padding: 0;
    background-color: var(--bg-canvas);
    color: var(--text-high);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    -webkit-font-smoothing: antialiased;
}

a {
    color: var(--text-high);
    text-decoration: none;
}

a:hover {
    color: #FFFFFF;
}

.text-dim {
    color: var(--text-mid) !important;
}

.text-subtle {
    color: var(--text-low) !important;
}

/* Console Layout */
.console-shell {
    display: flex;
    min-height: 100vh;
    background-color: var(--bg-canvas);
}

.console-rail {
    width: 240px;
    flex-shrink: 0;
    background-color: var(--bg-rail);
    border-right: 1px solid var(--line-hairline);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
}

.console-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px 18px 10px;
    border-bottom: 1px solid var(--line-hairline);
    margin-bottom: 16px;
}

.console-brand-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: var(--crimson);
}

.console-brand-name {
    font-weight: 600;
    font-size: 14.5px;
    letter-spacing: -0.01em;
}

.rail-group-title {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--text-low);
    padding: 12px 10px 6px 10px;
}

.rail-menu {
    list-style: none;
    margin: 0;
    padding: 0;
}

.rail-item {
    display: block;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    font-size: 13px;
    color: var(--text-mid);
    margin-bottom: 2px;
    transition: background-color 0.14s ease, color 0.14s ease;
}

.rail-item:hover {
    background-color: rgba(255, 255, 255, 0.04);
    color: var(--text-high);
}

.rail-item.is-active {
    background-color: var(--crimson-tint);
    color: #FFFFFF;
    font-weight: 500;
}

.rail-tenant-meta {
    border-top: 1px solid var(--line-hairline);
    padding: 14px 10px 4px 10px;
    font-size: 12px;
    color: var(--text-mid);
    display: flex;
    flex-direction: column;
    gap: 2px;
}

.rail-tenant-meta strong {
    color: var(--text-high);
    font-weight: 600;
}

.console-workspace {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
}

.console-header {
    height: 58px;
    padding: 0 28px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.console-crumb {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--text-mid);
}

.console-crumb .current {
    color: var(--text-high);
    font-weight: 500;
}

.console-header-actions {
    display: flex;
    align-items: center;
    gap: 10px;
}

.console-body {
    padding: 28px;
    max-width: 1360px;
    width: 100%;
}

/* Public / Auth Shell */
.auth-shell {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background-color: var(--bg-canvas);
}

.auth-header {
    height: 62px;
    padding: 0 28px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.auth-main {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 36px 20px;
}

.auth-container {
    width: 100%;
    max-width: 440px;
}

.page-heading {
    margin-bottom: 24px;
}

.page-heading h1 {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.02em;
    margin: 0 0 6px 0;
}

.page-heading p {
    font-size: 13.5px;
    color: var(--text-mid);
    margin: 0;
}

/* Cards, Tables & Forms */
.surface-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
}

.surface-card-header {
    padding: 14px 18px;
    border-bottom: 1px solid var(--line-hairline);
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.surface-card-title {
    font-size: 14px;
    font-weight: 600;
    margin: 0;
}

.surface-card-body {
    padding: 18px;
}

.table-dark {
    --bs-table-bg: transparent;
    --bs-table-color: var(--text-high);
    --bs-table-border-color: var(--line-hairline);
    --bs-table-hover-bg: rgba(255, 255, 255, 0.03);
    --bs-table-hover-color: #FFFFFF;
}

.table-dark thead th {
    color: var(--text-low);
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    border-bottom-color: var(--line-hairline);
}

.form-label {
    font-size: 12.5px;
    font-weight: 500;
    color: var(--text-mid);
    margin-bottom: 6px;
}

.form-control,
.form-select {
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-sm);
    color: var(--text-high);
    font-size: 13.5px;
    padding: 9px 12px;
}

.form-control:focus,
.form-select:focus {
    background-color: var(--bg-field);
    border-color: var(--crimson);
    color: var(--text-high);
    box-shadow: 0 0 0 2px var(--crimson-tint);
}

/* Buttons */
.btn-primary-enterprise {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background-color: var(--crimson);
    border: 1px solid var(--crimson);
    color: #FFFFFF;
    font-size: 13px;
    font-weight: 500;
    padding: 8px 14px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: background-color 0.14s ease;
}

.btn-primary-enterprise:hover {
    background-color: var(--crimson-hover);
    border-color: var(--crimson-hover);
    color: #FFFFFF;
}

.btn-ghost-enterprise {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background-color: transparent;
    border: 1px solid var(--line-hairline);
    color: var(--text-high);
    font-size: 13px;
    font-weight: 500;
    padding: 7px 13px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: border-color 0.14s ease, background-color 0.14s ease;
}

.btn-ghost-enterprise:hover {
    border-color: var(--line-strong);
    background-color: rgba(255, 255, 255, 0.04);
    color: #FFFFFF;
}

/* Alerts & Meta */
.alert-enterprise-danger {
    background-color: var(--crimson-tint);
    border: 1px solid rgba(227, 6, 19, 0.4);
    color: #FF8A92;
    border-radius: var(--radius-sm);
    padding: 12px 14px;
    font-size: 13px;
    margin-bottom: 16px;
}

.alert-enterprise-success {
    background-color: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--line-strong);
    color: var(--text-high);
    border-radius: var(--radius-sm);
    padding: 14px 16px;
    font-size: 13px;
    margin-bottom: 20px;
}

.meta-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
}

.meta-item-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-low);
    margin-bottom: 3px;
}

.meta-item-value {
    font-size: 13.5px;
    font-weight: 500;
    color: var(--text-high);
}

/* Landing Page */
.auth-main:has(.landing-page) {
    align-items: flex-start;
    padding: 0;
}

.landing-page {
    width: 100%;
    max-width: 1200px;
    margin: 0 auto;
    padding: 56px 24px 80px 24px;
}

.landing-hero {
    display: grid;
    grid-template-columns: 1.15fr 0.85fr;
    gap: 40px;
    align-items: center;
    padding-bottom: 56px;
    border-bottom: 1px solid var(--line-hairline);
}

.landing-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 11.5px;
    font-weight: 500;
    letter-spacing: 0.05em;
    color: var(--text-mid);
    margin-bottom: 16px;
}

.landing-eyebrow-line {
    width: 18px;
    height: 1px;
    background-color: var(--crimson);
}

.landing-title {
    font-size: clamp(28px, 3.8vw, 42px);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.03em;
    margin: 0 0 16px 0;
}

.landing-lead {
    font-size: 15px;
    line-height: 1.65;
    color: var(--text-mid);
    max-width: 540px;
    margin: 0 0 26px 0;
}

.landing-cta-group {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
}

.telemetry-window {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    overflow: hidden;
}

.telemetry-bar {
    padding: 12px 16px;
    border-bottom: 1px solid var(--line-hairline);
    background-color: var(--bg-rail);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    color: var(--text-mid);
}

.telemetry-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-high);
    font-weight: 500;
}

.telemetry-status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background-color: var(--crimson);
}

.telemetry-body {
    padding: 16px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
}

.telemetry-row {
    display: flex;
    justify-content: space-between;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    margin-bottom: 8px;
}

.telemetry-row:last-child {
    margin-bottom: 0;
}

.telemetry-key {
    color: var(--text-low);
}

.telemetry-val {
    color: var(--text-high);
}

.telemetry-val-critical {
    color: #FF5A65;
    font-weight: 600;
}

.landing-section {
    padding: 52px 0;
    border-bottom: 1px solid var(--line-hairline);
}

.landing-section:last-child {
    border-bottom: 0;
    padding-bottom: 0;
}

.section-header {
    max-width: 620px;
    margin-bottom: 28px;
}

.section-header h2 {
    font-size: 21px;
    font-weight: 600;
    letter-spacing: -0.02em;
    margin: 0 0 8px 0;
}

.section-header p {
    font-size: 13.5px;
    color: var(--text-mid);
    margin: 0;
}

.grid-3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 18px;
}

.feature-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
    padding: 20px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
}

.feature-index {
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--text-low);
    margin-bottom: 10px;
}

.feature-card h3 {
    font-size: 15px;
    font-weight: 600;
    margin: 0 0 8px 0;
}

.feature-card p {
    font-size: 13px;
    color: var(--text-mid);
    margin: 0;
    line-height: 1.6;
}

.feature-meta {
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--line-hairline);
    font-size: 12px;
    color: var(--text-low);
}

.cta-banner {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    padding: 32px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 24px;
}

.interactive-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 24px;
    align-items: start;
}

.control-group {
    margin-bottom: 18px;
}

.control-group:last-child {
    margin-bottom: 0;
}

.control-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
}

.control-value {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12.5px;
    font-weight: 600;
}

.range-enterprise {
    width: 100%;
    accent-color: var(--crimson);
    cursor: pointer;
}

.seg-group {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(76px, 1fr));
    gap: 6px;
}

.seg-btn {
    background-color: var(--bg-field);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-sm);
    color: var(--text-mid);
    font-size: 12px;
    font-weight: 500;
    padding: 7px 8px;
    cursor: pointer;
}

.seg-btn.is-selected {
    background-color: var(--crimson-tint);
    border-color: var(--crimson);
    color: #FFFFFF;
}

.sim-output-card {
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-lg);
    overflow: hidden;
}

.sim-score-banner {
    padding: 20px 24px;
    border-bottom: 1px solid var(--line-hairline);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
}

.sim-score-number {
    font-size: 32px;
    font-weight: 600;
    letter-spacing: -0.03em;
}

.verdict-pill {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 11.5px;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: var(--radius-sm);
}

.verdict-blocked {
    background-color: var(--crimson-tint);
    border: 1px solid rgba(227, 6, 19, 0.45);
    color: #FF5A65;
}

.verdict-passed {
    background-color: rgba(255, 255, 255, 0.05);
    border: 1px solid var(--line-strong);
    color: var(--text-high);
}

.tab-bar {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 4px;
    background-color: var(--bg-card);
    border: 1px solid var(--line-hairline);
    border-radius: var(--radius-md);
    margin-bottom: 20px;
}

.tab-btn {
    background: transparent;
    border: 0;
    border-radius: var(--radius-sm);
    color: var(--text-mid);
    font-size: 12.5px;
    font-weight: 500;
    padding: 8px 14px;
    cursor: pointer;
}

.tab-btn.is-active {
    background-color: rgba(255, 255, 255, 0.08);
    color: var(--text-high);
}

@media (max-width: 960px) {
    .console-shell {
        flex-direction: column;
    }

    .console-rail {
        width: 100%;
        border-right: 0;
        border-bottom: 1px solid var(--line-hairline);
    }

    .landing-hero,
    .grid-3,
    .interactive-grid {
        grid-template-columns: 1fr;
    }

    .cta-banner {
        flex-direction: column;
        align-items: flex-start;
    }
}
/* ==========================================================================
   Unified Dark-Mode Table & Console Theme
   ========================================================================== */

.app-page-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 16px;
    margin-bottom: 24px;
}

.app-page-title {
    font-size: 1.75rem;
    font-weight: 700;
    color: #f4f4f6;
    margin: 0 0 6px 0;
    letter-spacing: -0.02em;
}

.app-page-subtitle {
    color: #a1a1aa;
    font-size: 0.925rem;
    margin: 0;
}

.app-alert-success {
    margin-bottom: 18px;
    padding: 12px 16px;
    border-radius: 8px;
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.35);
    color: #6ee7b7;
    font-size: 0.88rem;
}

.app-filter-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    margin-bottom: 20px;
    padding: 16px 18px;
    background: #141417;
    border: 1px solid #26262c;
    border-radius: 10px;
}

.app-select,
.app-input {
    padding: 8px 12px;
    border-radius: 7px;
    border: 1px solid #32323b;
    background: #1c1c22;
    color: #f4f4f6;
    font-size: 0.85rem;
}

.app-select:focus,
.app-input:focus {
    outline: none;
    border-color: #e30613;
}

.app-table-card {
    background: #141417;
    border: 1px solid #26262c;
    border-radius: 10px;
    overflow-x: auto;
}

.app-table,
table.table-enterprise {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
}

.app-table thead th,
table.table-enterprise thead th {
    text-align: left;
    padding: 14px 18px;
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #9ca3af;
    border-bottom: 1px solid #26262c;
    background: #18181c;
    white-space: nowrap;
}

.app-table tbody td,
table.table-enterprise tbody td {
    padding: 16px 18px;
    border-bottom: 1px solid #202026;
    color: #e4e4e7;
    vertical-align: middle;
    white-space: nowrap;
}

.app-table tbody tr:last-child td,
table.table-enterprise tbody tr:last-child td {
    border-bottom: none;
}

.app-table tbody tr:hover td,
table.table-enterprise tbody tr:hover td {
    background: rgba(255, 255, 255, 0.02);
}

.app-empty-cell {
    text-align: center !important;
    color: #9ca3af !important;
    padding: 32px 18px !important;
}

.app-code {
    color: #e4e4e7;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.82rem;
    background: #1d1d24;
    border: 1px solid #2e2e38;
    padding: 3px 8px;
    border-radius: 5px;
}

.app-repo-link {
    color: #c084fc;
    text-decoration: none;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.84rem;
}

.app-repo-link:hover {
    text-decoration: underline;
}

.app-cve {
    color: #f87171;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.82rem;
    font-weight: 600;
}

.app-badge {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 6px;
    font-size: 0.78rem;
    font-weight: 600;
    background: #232329;
    color: #e4e4e7;
    border: 1px solid #32323b;
}

.app-badge-danger {
    background: rgba(227, 6, 19, 0.14);
    color: #ff6b74;
    border-color: rgba(227, 6, 19, 0.35);
}

.app-badge-warning {
    background: rgba(245, 158, 11, 0.14);
    color: #fbbf24;
    border-color: rgba(245, 158, 11, 0.35);
}

.app-badge-info {
    background: rgba(59, 130, 246, 0.14);
    color: #93c5fd;
    border-color: rgba(59, 130, 246, 0.35);
}

.app-badge-success {
    background: rgba(16, 185, 129, 0.14);
    color: #6ee7b7;
    border-color: rgba(16, 185, 129, 0.35);
}

.app-btn {
    display: inline-block;
    padding: 7px 14px;
    border-radius: 7px;
    border: 1px solid #34343d;
    background: #1c1c22;
    color: #f4f4f6;
    font-size: 0.84rem;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    transition: background-color 0.15s ease, border-color 0.15s ease;
}

.app-btn:hover {
    background: #26262f;
    border-color: #52525b;
    color: #ffffff;
}

.app-btn-primary {
    background: #e30613;
    border-color: #e30613;
    color: #ffffff;
}

.app-btn-primary:hover {
    background: #c40510;
    border-color: #c40510;
    color: #ffffff;
}

.app-inline-form {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin: 0;
}
```

## wwwroot\js\site.js
```javascript
// Please see documentation at https://learn.microsoft.com/aspnet/core/client-side/bundling-and-minification
// for details on configuring this project to bundle and minify static web assets.

// Write your JavaScript code.

```

