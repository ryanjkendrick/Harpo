using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddAccountNotices : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "CredentialStamp",
            table: "UserSessions",
            type: "TEXT",
            nullable: false,
            defaultValue: "");

        migrationBuilder.AddColumn<string>(
            name: "PasswordStamp",
            table: "AccountLinks",
            type: "TEXT",
            nullable: false,
            defaultValue: "");

        migrationBuilder.CreateTable(
            name: "AccountNotices",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                AccountId = table.Column<Guid>(type: "TEXT", nullable: false),
                LinkMadeBy = table.Column<string>(type: "TEXT", nullable: false),
                LinkMadeAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                Seen = table.Column<bool>(type: "INTEGER", nullable: false),
                OriginSiteId = table.Column<string>(type: "TEXT", nullable: false),
                OriginSeq = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                IsDeleted = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AccountNotices", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_AccountNotices_AccountId",
            table: "AccountNotices",
            column: "AccountId");

        migrationBuilder.CreateIndex(
            name: "IX_AccountNotices_OriginSiteId_OriginSeq",
            table: "AccountNotices",
            columns: new[] { "OriginSiteId", "OriginSeq" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "AccountNotices");

        migrationBuilder.DropColumn(
            name: "CredentialStamp",
            table: "UserSessions");

        migrationBuilder.DropColumn(
            name: "PasswordStamp",
            table: "AccountLinks");
    }
}
