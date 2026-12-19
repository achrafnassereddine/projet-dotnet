using System.Security.Cryptography;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Security;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Services;

public record NouvelleCleApiResultat(ClePipeline CleEntite, string CleEnClair);

public class CleApiService
{
    private readonly DevSecOpsContext _dbContext;

    public CleApiService(DevSecOpsContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<NouvelleCleApiResultat> GenererCleAsync(
        int projetId,
        string nom,
        CancellationToken cancellationToken = default)
    {
        var projet = await _dbContext.Projets
            .FirstOrDefaultAsync(p => p.ProjetId == projetId, cancellationToken)
            ?? throw new KeyNotFoundException("Projet introuvable dans l'organisation courante.");

        byte[] randomBytes = RandomNumberGenerator.GetBytes(24);
        string secretPart = Convert.ToHexString(randomBytes).ToLowerInvariant();
        string cleEnClair = $"dso_live_{projet.ProjetId}_{secretPart}";
        string prefixe = cleEnClair.Length >= 16 ? cleEnClair[..16] : cleEnClair;
        string hashCle = ApiKeyAuthenticationHandler.CalculerSha256Hex(cleEnClair);

        var cle = new ClePipeline
        {
            Nom = nom.Trim(),
            Prefixe = prefixe,
            HashCle = hashCle,
            EstRevoquee = false,
            DateCreation = DateTime.UtcNow,
            DerniereUtilisation = null,
            ProjetId = projet.ProjetId
        };

        _dbContext.ClePipelines.Add(cle);
        await _dbContext.SaveChangesAsync(cancellationToken);

        return new NouvelleCleApiResultat(cle, cleEnClair);
    }

    public async Task<bool> RevoquerCleAsync(
        int clePipelineId,
        CancellationToken cancellationToken = default)
    {
        var cle = await _dbContext.ClePipelines
            .FirstOrDefaultAsync(c => c.ClePipelineId == clePipelineId, cancellationToken);

        if (cle is null)
        {
            return false;
        }

        if (!cle.EstRevoquee)
        {
            cle.EstRevoquee = true;
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        return true;
    }
}