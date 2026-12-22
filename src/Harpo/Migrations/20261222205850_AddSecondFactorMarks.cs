using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Harpo.Migrations;

/// <inheritdoc />
public partial class AddSecondFactorMarks : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTime>(
            name: "RemovedAtUtc",
            table: "SecondFactors",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "RemovedBy",
            table: "SecondFactors",
            type: "TEXT",
            nullable: false,
            defaultValue: "");

        migrationBuilder.CreateTable(
            name: "SecondFactorMarks",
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
                table.PrimaryKey("PK_SecondFactorMarks", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_SecondFactorMarks_OriginSiteId_OriginSeq",
            table: "SecondFactorMarks",
            columns: new[] { "OriginSiteId", "OriginSeq" });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "SecondFactorMarks");

        migrationBuilder.DropColumn(
            name: "RemovedAtUtc",
            table: "SecondFactors");

        migrationBuilder.DropColumn(
            name: "RemovedBy",
            table: "SecondFactors");
    }
}
