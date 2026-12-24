using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddSignInLinks : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "SignInLinks",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Provider = table.Column<string>(type: "TEXT", nullable: false),
                Subject = table.Column<string>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                LinkedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SignInLinks", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "SignInLinkStates",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                IsRemoved = table.Column<bool>(type: "INTEGER", nullable: false),
                Settled = table.Column<string>(type: "TEXT", nullable: false),
                DecidedBy = table.Column<string>(type: "TEXT", nullable: false),
                DecidedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SignInLinkStates", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "SignInProfiles",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                DisplayName = table.Column<string>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SignInProfiles", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "StreamCursors",
            columns: table => new
            {
                Stream = table.Column<string>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                LastSeq = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_StreamCursors", x => new { x.Stream, x.OriginSiteId });
            });

        migrationBuilder.CreateIndex(
            name: "IX_SignInLinks_OriginSiteId_OriginSeq",
            table: "SignInLinks",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_SignInLinks_Provider_Subject",
            table: "SignInLinks",
            columns: new[] { "Provider", "Subject" });

        migrationBuilder.CreateIndex(
            name: "IX_SignInLinks_Username",
            table: "SignInLinks",
            column: "Username");

        migrationBuilder.CreateIndex(
            name: "IX_SignInLinkStates_OriginSiteId_OriginSeq",
            table: "SignInLinkStates",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_SignInProfiles_OriginSiteId_OriginSeq",
            table: "SignInProfiles",
            columns: new[] { "OriginSiteId", "OriginSeq" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "SignInLinks");

        migrationBuilder.DropTable(
            name: "SignInLinkStates");

        migrationBuilder.DropTable(
            name: "SignInProfiles");

        migrationBuilder.DropTable(
            name: "StreamCursors");
    }
}
