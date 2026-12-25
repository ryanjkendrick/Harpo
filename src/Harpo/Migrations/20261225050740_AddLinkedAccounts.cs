using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddLinkedAccounts : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "DirectoryId",
            table: "UserSessions",
            type: "TEXT",
            nullable: false,
            defaultValue: "");

        migrationBuilder.AddColumn<DateTime>(
            name: "RemovedAtUtc",
            table: "SignInLinkStates",
            type: "TEXT",
            nullable: true);

        migrationBuilder.CreateTable(
            name: "LinkedAccounts",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                LinkId = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                DirectoryId = table.Column<string>(type: "TEXT", nullable: false),
                FoundAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_LinkedAccounts", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_LinkedAccounts_LinkId",
            table: "LinkedAccounts",
            column: "LinkId");

        migrationBuilder.CreateIndex(
            name: "IX_LinkedAccounts_OriginSiteId_OriginSeq",
            table: "LinkedAccounts",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_LinkedAccounts_Username",
            table: "LinkedAccounts",
            column: "Username");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "LinkedAccounts");

        migrationBuilder.DropColumn(
            name: "DirectoryId",
            table: "UserSessions");

        migrationBuilder.DropColumn(
            name: "RemovedAtUtc",
            table: "SignInLinkStates");
    }
}
