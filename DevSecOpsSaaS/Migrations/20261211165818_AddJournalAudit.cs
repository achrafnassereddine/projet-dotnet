using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DevSecOpsSaaS.Migrations
{
    /// <inheritdoc />
    public partial class AddJournalAudit : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "JournalAudit",
                columns: table => new
                {
                    JournalAuditId = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    OrganisationId = table.Column<int>(type: "int", nullable: true),
                    UtilisateurId = table.Column<int>(type: "int", nullable: true),
                    ProjetId = table.Column<int>(type: "int", nullable: true),
                    VulnerabiliteId = table.Column<int>(type: "int", nullable: true),
                    ActeurNom = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    Categorie = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    Action = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    Cible = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Details = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: true),
                    DateAction = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_JournalAudit", x => x.JournalAuditId);
                    table.ForeignKey(
                        name: "FK_JournalAudit_Organisation_OrganisationId",
                        column: x => x.OrganisationId,
                        principalTable: "Organisation",
                        principalColumn: "OrganisationId");
                    table.ForeignKey(
                        name: "FK_JournalAudit_Utilisateur_UtilisateurId",
                        column: x => x.UtilisateurId,
                        principalTable: "Utilisateur",
                        principalColumn: "UtilisateurId");
                });

            migrationBuilder.CreateIndex(
                name: "IX_JournalAudit_OrganisationId",
                table: "JournalAudit",
                column: "OrganisationId");

            migrationBuilder.CreateIndex(
                name: "IX_JournalAudit_UtilisateurId",
                table: "JournalAudit",
                column: "UtilisateurId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "JournalAudit");
        }
    }
}
