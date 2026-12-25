using System.Text;
using Harpo.Data;
using Harpo.Import;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Tests;

/// <summary>What reads or erases many entries at once: with more of them than SQLite takes parameters, and with damaged ones.</summary>
public class LargeAndDamagedVaultTests : IDisposable
{
    private readonly TestSite _site = new("alpha");
    private static readonly UserContext Alice = TestSite.User("alice", siteAdmin: true);

    public LargeAndDamagedVaultTests() => _site.ExportOptions.AllGroupsEnabled = true;

    public void Dispose() => _site.Dispose();

    [Fact]
    public async Task A_vault_with_more_entries_than_SQLite_takes_parameters_works_everywhere()
    {
        const int Entries = 33_000;
        var group = await _site.Groups.CreateGroupAsync(Alice, "Ops", "");
        await _site.Vault.CreateEntryAsync(Alice, group.Id, "First", "", "", "", "", "pw");
        await using (var db = _site.Db.CreateDbContext())
        {
            await db.Database.ExecuteSqlAsync($"""
                WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM n WHERE i < {Entries})
                INSERT INTO PasswordEntries (Id, GroupId, Name, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, IsPurged, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
                SELECT printf('%08X-0000-0000-0000-000000000000', i), GroupId, 'Entry ' || i, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, 0, OriginSiteId, 1000000 + i, UpdatedAtUtc, 0
                FROM n, (SELECT * FROM PasswordEntries)
                """);
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO PasswordRevisions (Id, EntryId, EncryptedPassword, CreatedBy, CreatedAtUtc, Fingerprint, Strength, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
                SELECT e.Id, e.Id, r.EncryptedPassword, r.CreatedBy, r.CreatedAtUtc, r.Fingerprint, r.Strength, r.OriginSiteId, e.OriginSeq, r.UpdatedAtUtc, 0
                FROM PasswordEntries e, (SELECT * FROM PasswordRevisions LIMIT 1) r WHERE e.Name LIKE 'Entry %'
                """);
        }

        Assert.Equal(Entries, (await _site.Health.GetReportAsync(Alice))!.Analyzed);
        Assert.Equal(Entries, (await _site.Vault.GetOfflineDataAsync(Alice)).Entries.Count(e => e.Password == "pw"));
        Assert.Equal(Entries, (await _site.Vault.GetEntriesAsync(Alice, group.Id)).Count(v => v.PasswordUpdatedAtUtc is not null));
        Assert.Equal(Entries, (await _site.Vault.ExportVaultAsync(Alice, group.Id, ExportFormat.Csv)).EntryCount);
        Assert.Equal(Entries, (await _site.Vault.ExportAllGroupsAsync(Alice, ExportFormat.Csv)).EntryCount);

        await using (var db = _site.Db.CreateDbContext())
        {
            await db.Database.ExecuteSqlAsync($"UPDATE PasswordEntries SET IsDeleted = 1 WHERE Name <> 'First'");
        }
        Assert.Equal(Entries - 1, await _site.Purge.EmptyRecycleBinAsync(Alice, group.Id));
        await using (var db = _site.Db.CreateDbContext())
        {
            Assert.Equal("First", (await db.PasswordEntries.SingleAsync(e => db.PasswordRevisions.Any(r => r.EntryId == e.Id))).Name);
        }
    }

    [Fact]
    public async Task A_value_that_cannot_be_decrypted_is_named_and_costs_nobody_the_others()
    {
        var group = await _site.Groups.CreateGroupAsync(Alice, "Ops", "");
        await _site.Vault.CreateEntryAsync(Alice, group.Id, "Fine", "", "", "", "a note", "pw 1", "JBSWY3DPEHPK3PXP");
        await _site.Vault.CreateEntryAsync(Alice, group.Id, "No password", "", "", "", "rack 4", "pw 2", "JBSWY3DPEHPK3PXP");
        await _site.Vault.CreateEntryAsync(Alice, group.Id, "Nothing", "", "", "", "secret", "pw 3", "JBSWY3DPEHPK3PXP");
        var foreign = new CryptoService("another key").Encrypt("x");
        await using (var db = _site.Db.CreateDbContext())
        {
            var broken = db.PasswordEntries.Where(e => e.Name != "Fine");
            await db.PasswordRevisions.Where(r => broken.Any(e => e.Id == r.EntryId)).ExecuteUpdateAsync(s => s.SetProperty(r => r.EncryptedPassword, foreign));
            await db.PasswordEntries.Where(e => e.Name == "Nothing").ExecuteUpdateAsync(s => s
                .SetProperty(e => e.EncryptedNotes, ProtectedNotes.Marker + foreign).SetProperty(e => e.EncryptedTotpSecret, "damaged"));
        }
        const string NoPassword = "[Missing: Harpo could not decrypt this entry's password.]\nrack 4";
        const string Nothing = "[Missing: Harpo could not decrypt this entry's password and 2FA secret and notes.]";

        var offline = (await _site.Vault.GetOfflineDataAsync(Alice)).Entries.Select(e => (e.Name, e.Password, e.Totp, e.Notes));
        Assert.Equal([("Fine", "pw 1", "JBSWY3DPEHPK3PXP", "a note"), ("No password", null, "JBSWY3DPEHPK3PXP", NoPassword), ("Nothing", null, null, Nothing)], offline);

        foreach (var format in new[] { ExportFormat.Csv, ExportFormat.Json })
        {
            var file = await _site.Vault.ExportVaultAsync(Alice, group.Id, format);
            var table = ImportReader.Read(file.FileName, ImportReader.Decode(file.Content));
            var rows = ImportReader.BuildRows(table, ImportReader.GuessMapping(table.Columns));
            Assert.Equal([("Fine", "pw 1", "a note"), ("No password", "", NoPassword), ("Nothing", "", Nothing)], rows.Select(r => (r.Name, r.Password, r.Notes)));
        }
        Assert.Equal(3, (await _site.Vault.ExportAllGroupsAsync(Alice, ExportFormat.Csv)).EntryCount);
        await using var after = _site.Db.CreateDbContext();
        Assert.All(await after.AuditEvents.Where(e => e.Action == AuditActions.VaultExport || e.Action == AuditActions.SiteExport).ToListAsync(),
            e => Assert.EndsWith("3 entries, 2 not fully readable", e.Detail));
        await _site.Health.GetReportAsync(Alice);
    }

    [Fact]
    public async Task Thousands_of_equal_rows_are_imported_quickly_and_get_the_ids_they_always_got()
    {
        var group = await _site.Groups.CreateGroupAsync(Alice, "Ops", "");
        ImportRow Row(int i) => new(i, i % 2 == 0 ? "same" : " SAME", "user", "pw", "", "", "");
        await _site.Vault.ImportEntriesAsync(Alice, group.Id, [Row(1), Row(2)], skipDuplicates: false);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var result = await _site.Vault.ImportEntriesAsync(Alice, group.Id,
            Enumerable.Range(1, ImportReader.MaxRows).Select(Row).ToList(), skipDuplicates: false);

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(8), $"took {watch.Elapsed}"); // 12.5 million hashes before
        Assert.Equal(ImportReader.MaxRows, result.Created);
        await using var db = _site.Db.CreateDbContext();
        Assert.Equal(Enumerable.Range(0, ImportReader.MaxRows + 2).Select(i => VaultService.ImportedEntryId(group.Id, "same", "user", i)).Order(),
            (await db.PasswordEntries.Select(e => e.Id).ToListAsync()).Order());
    }
}
