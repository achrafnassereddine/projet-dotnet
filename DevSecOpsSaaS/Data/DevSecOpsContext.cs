using DevSecOpsSaaS.Models;
using DevSecOpsSaaS.Services;
using Microsoft.EntityFrameworkCore;

namespace DevSecOpsSaaS.Data;

public partial class DevSecOpsContext : DbContext
{
    private readonly ContexteOrganisation? _contexte;

    public DevSecOpsContext(
        DbContextOptions<DevSecOpsContext> options,
        ContexteOrganisation contexte)
        : base(options)
    {
        _contexte = contexte;
    }

    public virtual DbSet<Alerte> Alertes { get; set; } = null!;
    public virtual DbSet<Analyse> Analyses { get; set; } = null!;
    public virtual DbSet<ClePipeline> ClePipelines { get; set; } = null!;
    public virtual DbSet<Invitation> Invitations { get; set; } = null!;
    public virtual DbSet<JournalAudit> JournalAudits { get; set; } = null!;
    public virtual DbSet<NiveauCriticite> NiveauCriticites { get; set; } = null!;
    public virtual DbSet<NiveauGravite> NiveauGravites { get; set; } = null!;
    public virtual DbSet<Organisation> Organisations { get; set; } = null!;
    public virtual DbSet<ParametreScoring> ParametreScorings { get; set; } = null!;
    public virtual DbSet<Projet> Projets { get; set; } = null!;
    public virtual DbSet<RoleUtilisateur> RoleUtilisateurs { get; set; } = null!;
    public virtual DbSet<StatutAlerte> StatutAlertes { get; set; } = null!;
    public virtual DbSet<StatutVulnerabilite> StatutVulnerabilites { get; set; } = null!;
    public virtual DbSet<Utilisateur> Utilisateurs { get; set; } = null!;
    public virtual DbSet<Vulnerabilite> Vulnerabilites { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Organisation>(entity =>
        {
            entity.ToTable("Organisation");
            entity.HasKey(e => e.OrganisationId);
        });

        modelBuilder.Entity<RoleUtilisateur>(entity =>
        {
            entity.ToTable("RoleUtilisateur");
            entity.HasKey(e => e.RoleId);
        });

        modelBuilder.Entity<NiveauCriticite>(entity =>
        {
            entity.ToTable("NiveauCriticite");
            entity.HasKey(e => e.CriticiteId);
        });

        modelBuilder.Entity<NiveauGravite>(entity =>
        {
            entity.ToTable("NiveauGravite");
            entity.HasKey(e => e.GraviteId);
        });

        modelBuilder.Entity<StatutVulnerabilite>(entity =>
        {
            entity.ToTable("StatutVulnerabilite");
            entity.HasKey(e => e.StatutVulnerabiliteId);
        });

        modelBuilder.Entity<StatutAlerte>(entity =>
        {
            entity.ToTable("StatutAlerte");
            entity.HasKey(e => e.StatutAlerteId);
        });

        modelBuilder.Entity<Utilisateur>(entity =>
        {
            entity.ToTable("Utilisateur");
            entity.HasKey(e => e.UtilisateurId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Invitation>(entity =>
        {
            entity.ToTable("Invitation");
            entity.HasKey(e => e.InvitationId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<JournalAudit>(entity =>
        {
            entity.ToTable("JournalAudit");
            entity.HasKey(e => e.JournalAuditId);

            entity.Property(e => e.ActeurNom).HasMaxLength(150);
            entity.Property(e => e.Categorie).HasMaxLength(50);
            entity.Property(e => e.Action).HasMaxLength(100);
            entity.Property(e => e.Cible).HasMaxLength(200);
            entity.Property(e => e.Details).HasMaxLength(1000);

            entity.HasOne(e => e.Organisation)
                .WithMany()
                .HasForeignKey(e => e.OrganisationId)
                .OnDelete(DeleteBehavior.NoAction);

            entity.HasOne(e => e.Utilisateur)
                .WithMany()
                .HasForeignKey(e => e.UtilisateurId)
                .OnDelete(DeleteBehavior.NoAction);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Projet>(entity =>
        {
            entity.ToTable("Projet");
            entity.HasKey(e => e.ProjetId);

            entity.HasMany(d => d.Utilisateurs)
                .WithMany(p => p.Projets)
                .UsingEntity<Dictionary<string, object>>(
                    "ProjetUtilisateur",
                    r => r.HasOne<Utilisateur>().WithMany().HasForeignKey("UtilisateurId"),
                    l => l.HasOne<Projet>().WithMany().HasForeignKey("ProjetId"),
                    j =>
                    {
                        j.HasKey("ProjetId", "UtilisateurId");
                        j.ToTable("ProjetUtilisateur");
                    });

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<ParametreScoring>(entity =>
        {
            entity.ToTable("ParametreScoring");
            entity.HasKey(e => e.ParametreScoringId);

            entity.Property(e => e.FacteurFaible).HasPrecision(5, 2);
            entity.Property(e => e.FacteurMoyenne).HasPrecision(5, 2);
            entity.Property(e => e.FacteurHaute).HasPrecision(5, 2);
            entity.Property(e => e.FacteurCritique).HasPrecision(5, 2);
            entity.Property(e => e.FacteurInternet).HasPrecision(5, 2);
            entity.Property(e => e.FacteurInterne).HasPrecision(5, 2);
            entity.Property(e => e.SeuilAlerte).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<ClePipeline>(entity =>
        {
            entity.ToTable("ClePipeline");
            entity.HasKey(e => e.ClePipelineId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Analyse>(entity =>
        {
            entity.ToTable("Analyse");
            entity.HasKey(e => e.AnalyseId);

            entity.Property(e => e.ScoreMax).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Vulnerabilite>(entity =>
        {
            entity.ToTable("Vulnerabilite");
            entity.HasKey(e => e.VulnerabiliteId);

            entity.Property(e => e.ScoreBrut).HasPrecision(5, 2);
            entity.Property(e => e.ScoreReel).HasPrecision(5, 2);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });

        modelBuilder.Entity<Alerte>(entity =>
        {
            entity.ToTable("Alerte");
            entity.HasKey(e => e.AlerteId);

            entity.HasQueryFilter(e => _contexte != null && _contexte.OrganisationIdCourante > 0 && e.Vulnerabilite.Projet.OrganisationId == _contexte.OrganisationIdCourante);
        });
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        ValiderIsolationMultiTenant();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override int SaveChanges()
    {
        ValiderIsolationMultiTenant();
        return base.SaveChanges();
    }

    private void ValiderIsolationMultiTenant()
    {
        int orgId = _contexte?.OrganisationIdCourante ?? 0;
        if (orgId <= 0)
        {
            return;
        }

        foreach (var entry in ChangeTracker.Entries())
        {
            if (entry.State is EntityState.Added or EntityState.Modified)
            {
                switch (entry.Entity)
                {
                    case Utilisateur u when u.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Utilisateur.");
                    case Invitation i when i.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Invitation.");
                    case Projet p when p.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur Projet.");
                    case ParametreScoring ps when ps.OrganisationId != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur ParametreScoring.");
                    case JournalAudit ja when ja.OrganisationId.HasValue && ja.OrganisationId.Value != orgId:
                        throw new UnauthorizedAccessException("Violation d'isolation multi-tenant sur JournalAudit.");
                }
            }
        }
    }
}