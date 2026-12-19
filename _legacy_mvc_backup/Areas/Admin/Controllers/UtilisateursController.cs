using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Services;
using DevSecOpsSaaS.ViewModels.Admin;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Areas.Admin.Controllers;

[Area("Admin")]
[Authorize(Roles = nameof(RoleCode.Admin))]
public class UtilisateursController : Controller
{
    private readonly DevSecOpsContext _dbContext;
    private readonly InvitationService _invitationService;
    private readonly ContexteOrganisation _contexteOrganisation;
    private readonly AuditService _auditService;

    public UtilisateursController(
        DevSecOpsContext dbContext,
        InvitationService invitationService,
        ContexteOrganisation contexteOrganisation,
        AuditService auditService)
    {
        _dbContext = dbContext;
        _invitationService = invitationService;
        _contexteOrganisation = contexteOrganisation;
        _auditService = auditService;
    }

    [HttpGet]
    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var vm = await ConstruireViewModelAsync(new CreerInvitationViewModel(), cancellationToken);
        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> Inviter(
        [Bind(Prefix = "NouvelleInvitation")] CreerInvitationViewModel nouvelleInvitation,
        CancellationToken cancellationToken)
    {
        if (!_contexteOrganisation.OrganisationId.HasValue || !_contexteOrganisation.UtilisateurId.HasValue)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            var vmInvalide = await ConstruireViewModelAsync(nouvelleInvitation, cancellationToken);
            return View("Index", vmInvalide);
        }

        try
        {
            var invitation = await _invitationService.CreerInvitationAsync(
                _contexteOrganisation.OrganisationId.Value,
                _contexteOrganisation.UtilisateurId.Value,
                nouvelleInvitation.Email,
                nouvelleInvitation.RoleId,
                cancellationToken);

            await _auditService.EnregistrerAsync(
                "ADMIN_SECURITE",
                "INVITATION_EMISE",
                invitation.Email,
                $"Role ID #{invitation.RoleId} | Expiration {invitation.DateExpiration:dd/MM/yyyy}",
                cancellationToken: cancellationToken);

            string lienInvitation = Url.Action(
                "AccepterInvitation",
                "Compte",
                new { area = "", jeton = invitation.Jeton },
                Request.Scheme) ?? $"/Compte/AccepterInvitation?jeton={invitation.Jeton}";

            TempData["Succes"] = $"Invitation creee pour {invitation.Email}. Lien d'activation : {lienInvitation}";
            return RedirectToAction(nameof(Index));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            ModelState.AddModelError(string.Empty, ex.Message);
            var vmErreur = await ConstruireViewModelAsync(nouvelleInvitation, cancellationToken);
            return View("Index", vmErreur);
        }
    }

    [HttpPost]
    public async Task<IActionResult> BasculerActif(int utilisateurId, CancellationToken cancellationToken)
    {
        var utilisateur = await _dbContext.Utilisateurs
            .FirstOrDefaultAsync(u => u.UtilisateurId == utilisateurId, cancellationToken);

        if (utilisateur is null)
        {
            return NotFound();
        }

        if (_contexteOrganisation.UtilisateurId == utilisateur.UtilisateurId && utilisateur.EstActif)
        {
            TempData["Erreur"] = "Vous ne pouvez pas desactiver votre propre compte administrateur.";
            return RedirectToAction(nameof(Index));
        }

        utilisateur.EstActif = !utilisateur.EstActif;
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _auditService.EnregistrerAsync(
            "ADMIN_SECURITE",
            utilisateur.EstActif ? "COMPTE_ACTIVE" : "COMPTE_DESACTIVE",
            $"{utilisateur.Prenom} {utilisateur.Nom} ({utilisateur.Email})",
            $"Nouveau statut : {(utilisateur.EstActif ? "Actif" : "Inactif")}",
            cancellationToken: cancellationToken);

        TempData["Succes"] = $"Statut de {utilisateur.Email} mis a jour ({(utilisateur.EstActif ? "Actif" : "Inactif")}).";
        return RedirectToAction(nameof(Index));
    }

    private async Task<GestionUtilisateursViewModel> ConstruireViewModelAsync(
        CreerInvitationViewModel formulaireInvitation,
        CancellationToken cancellationToken)
    {
        var roles = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .OrderBy(r => r.RoleId)
            .Select(r => new SelectListItem
            {
                Value = r.RoleId.ToString(),
                Text = r.Libelle
            })
            .ToListAsync(cancellationToken);

        var utilisateurs = await _dbContext.Utilisateurs
            .Include(u => u.Role)
            .OrderBy(u => u.Nom)
            .ThenBy(u => u.Prenom)
            .Select(u => new UtilisateurItemViewModel
            {
                UtilisateurId = u.UtilisateurId,
                NomComplet = $"{u.Prenom} {u.Nom}",
                Email = u.Email,
                Telephone = u.Telephone,
                RoleId = u.RoleId,
                RoleLibelle = u.Role.Libelle,
                EstActif = u.EstActif,
                DateCreation = u.DateCreation
            })
            .ToListAsync(cancellationToken);

        var invitations = await _dbContext.Invitations
            .Include(i => i.Role)
            .OrderByDescending(i => i.InvitationId)
            .Select(i => new InvitationItemViewModel
            {
                InvitationId = i.InvitationId,
                Email = i.Email,
                RoleLibelle = i.Role.Libelle,
                Jeton = i.Jeton,
                DateExpiration = i.DateExpiration,
                EstUtilisee = i.EstUtilisee
            })
            .ToListAsync(cancellationToken);

        return new GestionUtilisateursViewModel
        {
            Utilisateurs = utilisateurs,
            Invitations = invitations,
            NouvelleInvitation = formulaireInvitation,
            RolesDisponibles = roles
        };
    }
}