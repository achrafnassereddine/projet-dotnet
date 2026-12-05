using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "NiveauCriticite",
                columns: table => new
                {
                    CriticiteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NiveauCriticite", x => x.CriticiteId);
                });

            migrationBuilder.CreateTable(
                name: "NiveauGravite",
                columns: table => new
                {
                    GraviteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NiveauGravite", x => x.GraviteId);
                });

            migrationBuilder.CreateTable(
                name: "Organisation",
                columns: table => new
                {
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Organisation", x => x.OrganisationId);
                });

            migrationBuilder.CreateTable(
                name: "RoleUtilisateur",
                columns: table => new
                {
                    RoleId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RoleUtilisateur", x => x.RoleId);
                });

            migrationBuilder.CreateTable(
                name: "StatutAlerte",
                columns: table => new
                {
                    StatutAlerteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_StatutAlerte", x => x.StatutAlerteId);
                });

            migrationBuilder.CreateTable(
                name: "StatutVulnerabilite",
                columns: table => new
                {
                    StatutVulnerabiliteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Code = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Libelle = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_StatutVulnerabilite", x => x.StatutVulnerabiliteId);
                });

            migrationBuilder.CreateTable(
                name: "ParametreScoring",
                columns: table => new
                {
                    ParametreScoringId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    OrganisationId = table.Column<int>(type: "int", nullable: false),
                    FacteurFaible = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurMoyenne = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurHaute = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurCritique = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurInternet = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    FacteurInterne = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    SeuilAlerte = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    TelegramChatId = table.Column<string>(type: "nvarchar(max)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ParametreScoring", x => x.ParametreScoringId);
                    table.ForeignKey(
                        name: "FK_ParametreScoring_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Projet",
                columns: table => new
                {
                    ProjetId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DepotUrl = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    CriticiteId = table.Column<int>(type: "int", nullable: false),
                    ExposeInternet = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Projet", x => x.ProjetId);
                    table.ForeignKey(
                        name: "FK_Projet_NiveauCriticite_CriticiteId",
                        column: x => x.CriticiteId,
                        principalTable: "NiveauCriticite",
                        principalColumn: "CriticiteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Projet_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Utilisateur",
                columns: table => new
                {
                    UtilisateurId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Email = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    MotDePasseHash = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Prenom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Telephone = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    RoleId = table.Column<int>(type: "int", nullable: false),
                    EstActif = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Utilisateur", x => x.UtilisateurId);
                    table.ForeignKey(
                        name: "FK_Utilisateur_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Utilisateur_RoleUtilisateur_RoleId",
                        column: x => x.RoleId,
                        principalTable: "RoleUtilisateur",
                        principalColumn: "RoleId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ClePipeline",
                columns: table => new
                {
                    ClePipelineId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Nom = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    HashCle = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Prefixe = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    EstRevoquee = table.Column<bool>(type: "bit", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DerniereUtilisation = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ClePipeline", x => x.ClePipelineId);
                    table.ForeignKey(
                        name: "FK_ClePipeline_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Invitation",
                columns: table => new
                {
                    InvitationId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Email = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    RoleId = table.Column<int>(type: "int", nullable: false),
                    Jeton = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    DateExpiration = table.Column<DateTime>(type: "datetime2", nullable: false),
                    EstUtilisee = table.Column<bool>(type: "bit", nullable: false),
                    OrganisationId = table.Column<int>(type: "int", nullable: false),
                    InviteParId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Invitation", x => x.InvitationId);
                    table.ForeignKey(
                        name: "FK_Invitation_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Invitation_RoleUtilisateur_RoleId",
                        column: x => x.RoleId,
                        principalTable: "RoleUtilisateur",
                        principalColumn: "RoleId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Invitation_Utilisateur_InviteParId",
                        column: x => x.InviteParId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ProjetUtilisateur",
                columns: table => new
                {
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    UtilisateurId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProjetUtilisateur", x => new { x.ProjetId, x.UtilisateurId });
                    table.ForeignKey(
                        name: "FK_ProjetUtilisateur_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_ProjetUtilisateur_Utilisateur_UtilisateurId",
                        column: x => x.UtilisateurId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Analyse",
                columns: table => new
                {
                    AnalyseId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    DateAnalyse = table.Column<DateTime>(type: "datetime2", nullable: false),
                    Outil = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    CommitSha = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Branche = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    NumeroBuild = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    NbVulnerabilites = table.Column<int>(type: "int", nullable: false),
                    ScoreMax = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    ClePipelineId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Analyse", x => x.AnalyseId);
                    table.ForeignKey(
                        name: "FK_Analyse_ClePipeline_ClePipelineId",
                        column: x => x.ClePipelineId,
                        principalTable: "ClePipeline",
                        principalColumn: "ClePipelineId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Analyse_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Vulnerabilite",
                columns: table => new
                {
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    CveId = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Titre = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Description = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Fichier = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    Ligne = table.Column<int>(type: "int", nullable: true),
                    Package = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Recommandation = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    ScoreBrut = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    ScoreReel = table.Column<decimal>(type: "decimal(5,2)", precision: 5, scale: 2, nullable: false),
                    GraviteId = table.Column<int>(type: "int", nullable: false),
                    StatutVulnerabiliteId = table.Column<int>(type: "int", nullable: false),
                    DatePremiereDetection = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DateCorrection = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: false),
                    AnalyseDetecteeId = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Vulnerabilite", x => x.VulnerabiliteId);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_Analyse_AnalyseDetecteeId",
                        column: x => x.AnalyseDetecteeId,
                        principalTable: "Analyse",
                        principalColumn: "AnalyseId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_NiveauGravite_GraviteId",
                        column: x => x.GraviteId,
                        principalTable: "NiveauGravite",
                        principalColumn: "GraviteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_Projet_ProjetId",
                        column: x => x.ProjetId,
                        principalTable: "Projet",
                        principalColumn: "ProjetId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Vulnerabilite_StatutVulnerabilite_StatutVulnerabiliteId",
                        column: x => x.StatutVulnerabiliteId,
                        principalTable: "StatutVulnerabilite",
                        principalColumn: "StatutVulnerabiliteId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Alerte",
                columns: table => new
                {
                    AlerteId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    StatutAlerteId = table.Column<int>(type: "int", nullable: false),
                    DateCreation = table.Column<DateTime>(type: "datetime2", nullable: false),
                    DatePriseEnCharge = table.Column<DateTime>(type: "datetime2", nullable: true),
                    DateCloture = table.Column<DateTime>(type: "datetime2", nullable: true),
                    Commentaire = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    NotificationEnvoyee = table.Column<bool>(type: "bit", nullable: false),
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: false),
                    PrisEnChargeParId = table.Column<int>(type: "int", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Alerte", x => x.AlerteId);
                    table.ForeignKey(
                        name: "FK_Alerte_StatutAlerte_StatutAlerteId",
                        column: x => x.StatutAlerteId,
                        principalTable: "StatutAlerte",
                        principalColumn: "StatutAlerteId",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_Alerte_Utilisateur_PrisEnChargeParId",
                        column: x => x.PrisEnChargeParId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId");
                    table.ForeignKey(
                        name: "FK_Alerte_Vulnerabilite_VulnerabiliteId",
                        column: x => x.VulnerabiliteId,
                        principalTable: "Vulnerabilite",
                        principalColumn: "VulnerabiliteId",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_PrisEnChargeParId",
                table: "Alerte",
                column: "PrisEnChargeParId");

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_StatutAlerteId",
                table: "Alerte",
                column: "StatutAlerteId");

            migrationBuilder.CreateIndex(
                name: "IX_Alerte_VulnerabiliteId",
                table: "Alerte",
                column: "VulnerabiliteId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Analyse_ClePipelineId",
                table: "Analyse",
                column: "ClePipelineId");

            migrationBuilder.CreateIndex(
                name: "IX_Analyse_ProjetId",
                table: "Analyse",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_ClePipeline_ProjetId",
                table: "ClePipeline",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_InviteParId",
                table: "Invitation",
                column: "InviteParId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_OrganisationId",
                table: "Invitation",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitation_RoleId",
                table: "Invitation",
                column: "RoleId");

            migrationBuilder.CreateIndex(
                name: "IX_ParametreScoring_OrganisationId",
                table: "ParametreScoring",
                column: "OrganisationId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Projet_CriticiteId",
                table: "Projet",
                column: "CriticiteId");

            migrationBuilder.CreateIndex(
                name: "IX_Projet_OrganisationId",
                table: "Projet",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_ProjetUtilisateur_UtilisateurId",
                table: "ProjetUtilisateur",
                column: "UtilisateurId");

            migrationBuilder.CreateIndex(
                name: "IX_Utilisateur_OrganisationId",
                table: "Utilisateur",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_Utilisateur_RoleId",
                table: "Utilisateur",
                column: "RoleId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_AnalyseDetecteeId",
                table: "Vulnerabilite",
                column: "AnalyseDetecteeId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_GraviteId",
                table: "Vulnerabilite",
                column: "GraviteId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_ProjetId",
                table: "Vulnerabilite",
                column: "ProjetId");

            migrationBuilder.CreateIndex(
                name: "IX_Vulnerabilite_StatutVulnerabiliteId",
                table: "Vulnerabilite",
                column: "StatutVulnerabiliteId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "Alerte");

            migrationBuilder.DropTable(
                name: "Invitation");

            migrationBuilder.DropTable(
                name: "ParametreScoring");

            migrationBuilder.DropTable(
                name: "ProjetUtilisateur");

            migrationBuilder.DropTable(
                name: "StatutAlerte");

            migrationBuilder.DropTable(
                name: "Vulnerabilite");

            migrationBuilder.DropTable(
                name: "Utilisateur");

            migrationBuilder.DropTable(
                name: "Analyse");

            migrationBuilder.DropTable(
                name: "NiveauGravite");

            migrationBuilder.DropTable(
                name: "StatutVulnerabilite");

            migrationBuilder.DropTable(
                name: "RoleUtilisateur");

            migrationBuilder.DropTable(
                name: "ClePipeline");

            migrationBuilder.DropTable(
                name: "Projet");

            migrationBuilder.DropTable(
                name: "NiveauCriticite");

            migrationBuilder.DropTable(
                name: "Organisation");
        }
    }
}
