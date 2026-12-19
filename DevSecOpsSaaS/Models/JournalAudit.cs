using System;

namespace DevSecOpsSaaS.Models;

public partial class JournalAudit
{
    public int JournalAuditId { get; set; }

    public int? OrganisationId { get; set; }

    public int? UtilisateurId { get; set; }

    public int? ProjetId { get; set; }

    public int? VulnerabiliteId { get; set; }

    public string ActeurNom { get; set; } = null!;

    public string Categorie { get; set; } = null!;

    public string Action { get; set; } = null!;

    public string Cible { get; set; } = null!;

    public string? Details { get; set; }

    public DateTime DateAction { get; set; }

    public virtual Organisation? Organisation { get; set; }

    public virtual Utilisateur? Utilisateur { get; set; }
}