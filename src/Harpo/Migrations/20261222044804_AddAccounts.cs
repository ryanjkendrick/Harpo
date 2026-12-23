using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddAccounts : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "AccountCursors",
            columns: table => new
            {
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                LastSeq = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccountCursors", x => x.OriginSiteId);
            });

        migrationBuilder.CreateTable(
            name: "AccountLinks",
            columns: table => new
            {
                Id = table.Column<string>(type: "TEXT", nullable: false),
                AccountId = table.Column<Guid>(type: "TEXT", nullable: false),
                CreatedBy = table.Column<string>(type: "TEXT", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                ExpiresAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccountLinks", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AccountPasswords",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                EncryptedHash = table.Column<string>(type: "TEXT", nullable: false),
                SetBy = table.Column<string>(type: "TEXT", nullable: false),
                SetAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccountPasswords", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Accounts",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                DisplayName = table.Column<string>(type: "TEXT", nullable: false),
                IsSiteAdmin = table.Column<bool>(type: "INTEGER", nullable: false),
                CreatedBy = table.Column<string>(type: "TEXT", nullable: false),
                CreatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Accounts", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AccountStates",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                IsDisabled = table.Column<bool>(type: "INTEGER", nullable: false),
                ChangedBy = table.Column<string>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccountStates", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "SecondFactors",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                EncryptedSecret = table.Column<string>(type: "TEXT", nullable: false),
                RecoveryCodeHashes = table.Column<string>(type: "TEXT", nullable: false),
                SetAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SecondFactors", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_AccountLinks_AccountId",
            table: "AccountLinks",
            column: "AccountId");

        migrationBuilder.CreateIndex(
            name: "IX_AccountPasswords_OriginSiteId_OriginSeq",
            table: "AccountPasswords",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_Accounts_OriginSiteId_OriginSeq",
            table: "Accounts",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_Accounts_Username",
            table: "Accounts",
            column: "Username");

        migrationBuilder.CreateIndex(
            name: "IX_AccountStates_OriginSiteId_OriginSeq",
            table: "AccountStates",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_SecondFactors_OriginSiteId_OriginSeq",
            table: "SecondFactors",
            columns: new[] { "OriginSiteId", "OriginSeq" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AccountCursors");

        migrationBuilder.DropTable(
            name: "AccountLinks");

        migrationBuilder.DropTable(
            name: "AccountPasswords");

        migrationBuilder.DropTable(
            name: "Accounts");

        migrationBuilder.DropTable(
            name: "AccountStates");

        migrationBuilder.DropTable(
            name: "SecondFactors");
    }
}
