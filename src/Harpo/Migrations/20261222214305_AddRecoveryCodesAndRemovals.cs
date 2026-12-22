using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddRecoveryCodesAndRemovals : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Not renamed, as was generated: hashes are no ids. No release has the old column.
        // Not DropColumn either: EF copies the table for that, in several transactions, and
        // a site stopped between them would not start again.
        migrationBuilder.Sql("ALTER TABLE \"SecondFactors\" DROP COLUMN \"RecoveryCodeHashes\";");

        migrationBuilder.AddColumn<Guid>(
            name: "KeyId",
            table: "SecondFactors",
            type: "TEXT",
            nullable: false,
            defaultValue: Guid.Empty);

        migrationBuilder.CreateTable(
            name: "CodeRemovals",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                RemovedBy = table.Column<string>(type: "TEXT", nullable: false),
                RemovedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Seen = table.Column<bool>(type: "INTEGER", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_CodeRemovals", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "RecoveryCodeSets",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                Hashes = table.Column<string>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RecoveryCodeSets", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "UsedRecoveryCodes",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_UsedRecoveryCodes", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_CodeRemovals_OriginSiteId_OriginSeq",
            table: "CodeRemovals",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_CodeRemovals_Username",
            table: "CodeRemovals",
            column: "Username");

        migrationBuilder.CreateIndex(
            name: "IX_RecoveryCodeSets_OriginSiteId_OriginSeq",
            table: "RecoveryCodeSets",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_UsedRecoveryCodes_OriginSiteId_OriginSeq",
            table: "UsedRecoveryCodes",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_UsedRecoveryCodes_Username",
            table: "UsedRecoveryCodes",
            column: "Username");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "CodeRemovals");

        migrationBuilder.DropTable(
            name: "RecoveryCodeSets");

        migrationBuilder.DropTable(
            name: "UsedRecoveryCodes");

        migrationBuilder.Sql("ALTER TABLE \"SecondFactors\" DROP COLUMN \"KeyId\";");

        migrationBuilder.AddColumn<string>(
            name: "RecoveryCodeHashes",
            table: "SecondFactors",
            type: "TEXT",
            nullable: false,
            defaultValue: "");
    }
}
