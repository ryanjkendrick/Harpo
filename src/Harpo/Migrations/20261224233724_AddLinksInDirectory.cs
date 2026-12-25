using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddLinksInDirectory : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "InDirectory",
            table: "SignInLinkStates",
            type: "INTEGER",
            nullable: false,
            defaultValue: false);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "InDirectory",
            table: "SignInLinkStates");
    }
}
