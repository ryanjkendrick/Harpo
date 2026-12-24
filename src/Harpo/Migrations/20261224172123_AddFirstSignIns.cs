using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddFirstSignIns : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTime>(
            name: "LastSignInUtc",
            table: "SignInProfiles",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<Guid>(
            name: "LinkId",
            table: "GroupMembers",
            type: "TEXT",
            nullable: true);

        migrationBuilder.CreateTable(
            name: "LinkNotices",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                Person = table.Column<string>(type: "TEXT", nullable: false),
                LinkedBy = table.Column<string>(type: "TEXT", nullable: false),
                LinkedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Seen = table.Column<bool>(type: "INTEGER", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_LinkNotices", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "RefusedSignIns",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Provider = table.Column<string>(type: "TEXT", nullable: false),
                Subject = table.Column<string>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", nullable: false),
                DisplayName = table.Column<string>(type: "TEXT", nullable: false),
                Reason = table.Column<string>(type: "TEXT", nullable: false),
                LastAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RefusedSignIns", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_LinkNotices_OriginSiteId_OriginSeq",
            table: "LinkNotices",
            columns: new[] { "OriginSiteId", "OriginSeq" });

        migrationBuilder.CreateIndex(
            name: "IX_LinkNotices_Username",
            table: "LinkNotices",
            column: "Username");

        migrationBuilder.CreateIndex(
            name: "IX_RefusedSignIns_LastAtUtc",
            table: "RefusedSignIns",
            column: "LastAtUtc");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "LinkNotices");

        migrationBuilder.DropTable(
            name: "RefusedSignIns");

        migrationBuilder.DropColumn(
            name: "LastSignInUtc",
            table: "SignInProfiles");

        migrationBuilder.DropColumn(
            name: "LinkId",
            table: "GroupMembers");
    }
}
