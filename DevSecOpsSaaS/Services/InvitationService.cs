using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.ViewModels.Compte;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public class InvitationService
{
    private readonly DevSecOpsContext _dbContext;

    public InvitationService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<Invitation?> ObtenirInvitationValideAsync(
        string jeton,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jeton))
        {
            return null;
        }

        string jetonNettoye = jeton.Trim();
        DateTime maintenant = DateTime.UtcNow;

        return await _dbContext.Invitations
            .IgnoreQueryFilters()
            .Include(i => i.Organisation)
            .Include(i => i.Role)
            .FirstOrDefaultAsync(i =>
                i.Jeton == jetonNettoye
                && !i.EstUtilisee
                && i.DateExpiration > maintenant,
                cancellationToken);
    }

    public async Task<Invitation> CreerInvitationAsync(
        int organisationId,
        int inviteParUtilisateurId,
        string email,
        int roleId,
        CancellationToken cancellationToken = default)
    {
        string emailNormalise = email.Trim().ToLowerInvariant();

        bool emailDejaInscrit = await _dbContext.Utilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(u => u.Email.ToLower() == emailNormalise, cancellationToken);

        if (emailDejaInscrit)
        {
            throw new InvalidOperationException("Un compte existe deja avec cette adresse email.");
        }

        bool roleExiste = await _dbContext.RoleUtilisateurs
            .IgnoreQueryFilters()
            .AnyAsync(r => r.RoleId == roleId, cancellationToken);

        if (!roleExiste)
        {
            throw new ArgumentException("Le role selectionne est invalide.");
        }

        // Invalider d'eventuelles anciennes invitations non utilisees pour le meme email dans cette organisation
        var anciennes = await _dbContext.Invitations
            .IgnoreQueryFilters()
            .Where(i => i.OrganisationId == organisationId
                        && !i.EstUtilisee
                        && i.Email.ToLower() == emailNormalise)
            .ToListAsync(cancellationToken);

        foreach (var anc in anciennes)
        {
            anc.EstUtilisee = true;
        }

        string jetonUnique = $"inv_{Guid.NewGuid():N}{Guid.NewGuid():N}";

        var invitation = new Invitation
        {
            Email = emailNormalise,
            RoleId = roleId,
            Jeton = jetonUnique,
            DateExpiration = DateTime.UtcNow.AddDays(7),
            EstUtilisee = false,
            OrganisationId = organisationId,
            InviteParId = inviteParUtilisateurId
        };

        _dbContext.Invitations.Add(invitation);
        await _dbContext.SaveChangesAsync(cancellationToken);

        return invitation;
    }

    public async Task<(Utilisateur Utilisateur, string CodeRole)> AccepterInvitationAsync(
        AccepterInvitationViewModel model,
        CancellationToken cancellationToken = default)
    {
        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);

        try
        {
            var invitation = await ObtenirInvitationValideAsync(model.Jeton, cancellationToken)
                ?? throw new InvalidOperationException("Ce lien d'invitation est invalide, expire ou a deja ete utilise.");

            bool emailDejaPris = await _dbContext.Utilisateurs
                .IgnoreQueryFilters()
                .AnyAsync(u => u.Email.ToLower() == invitation.Email.ToLower(), cancellationToken);

            if (emailDejaPris)
            {
                throw new InvalidOperationException("Cette adresse email est deja associee a un compte existant.");
            }

            var utilisateur = new Utilisateur
            {
                Email = invitation.Email.Trim().ToLowerInvariant(),
                MotDePasseHash = BCrypt.Net.BCrypt.HashPassword(model.MotDePasse),
                Nom = model.Nom.Trim(),
                Prenom = model.Prenom.Trim(),
                Telephone = string.IsNullOrWhiteSpace(model.Telephone) ? null : model.Telephone.Trim(),
                RoleId = invitation.RoleId,
                EstActif = true,
                DateCreation = DateTime.UtcNow,
                OrganisationId = invitation.OrganisationId
            };

            _dbContext.Utilisateurs.Add(utilisateur);
            invitation.EstUtilisee = true;

            await _dbContext.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return (utilisateur, invitation.Role.Code);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }
}