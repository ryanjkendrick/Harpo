using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddExtensionConnections : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "ExtensionConnections",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                SessionId = table.Column<string>(type: "TEXT", nullable: false),
                TokenHash = table.Column<string>(type: "TEXT", nullable: false),
                ExtensionId = table.Column<string>(type: "TEXT", nullable: false),
                Browser = table.Column<string>(type: "TEXT", nullable: false),
                ConnectedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                LastUsedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ExtensionConnections", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_ExtensionConnections_SessionId",
            table: "ExtensionConnections",
            column: "SessionId",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_ExtensionConnections_TokenHash",
            table: "ExtensionConnections",
            column: "TokenHash",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "ExtensionConnections");
    }
}
