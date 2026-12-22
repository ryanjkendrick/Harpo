using Harpo.Data;
using Harpo.Import;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Xunit.Abstractions;

namespace Harpo.Tests;

public class RotationTests(ITestOutputHelper output) : IDisposable
{
    private readonly TestSite _site = new("test");
    private readonly UserContext _alice = TestSite.User("alice");
    private readonly UserContext _bob = TestSite.User("bob");
    private readonly UserContext _carol = TestSite.User("carol");
    private readonly UserContext _root = TestSite.User("root", siteAdmin: true);

    public void Dispose() => _site.Dispose();

    // ---- what counts as knowing a password ----

    [Fact]
    public async Task Seeing_a_password_lists_it_until_it_is_rotated()
    {
        var (group, router) = await GroupWithBobAsync("Router", "first-secret-1");
        await _site.Vault.CreateEntryAsync(_alice, group.Id, "Switch", "🔐", "", "", "", "never-opened-2");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        var seenAt = Now;
        Tick();
        await _site.Groups.RemoveMemberAsync(_alice, group.Id, "bob");

        var report = await ReportAsync("bob");
        var row = Assert.Single(report.Known);
        Assert.Equal(("Router", KnownHow.SawIt, (DateTime?)seenAt, false), (row.Name, row.How, row.LastUtc, row.IsMember));
        // Harpo has no record of Switch being opened, and says no more than that.
        Assert.Equal("Switch", Assert.Single(report.Possible).Name);

        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "second-secret-2");
        report = await ReportAsync("bob");
        Assert.Empty(report.Known);
        Assert.DoesNotContain(report.Possible, p => p.Name == "Router");
    }

    [Fact]
    public async Task Copying_and_setting_count_and_the_ways_add_up()
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Vault.ChangePasswordAsync(_bob, router.Id, "bobs-own-secret-2");
        Assert.Equal(KnownHow.SetIt, Assert.Single((await ReportAsync("bob")).Known).How);

        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id, RevealPurpose.Copy);
        var row = Assert.Single((await ReportAsync("bob")).Known);
        Assert.Equal(KnownHow.SetIt | KnownHow.SawIt, row.How);
        Assert.Equal(Now, row.LastUtc);
    }

    [Fact]
    public async Task A_password_changed_back_to_one_they_saw_is_listed_again()
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "second-secret-2");
        Assert.Empty((await ReportAsync("bob")).Known);
        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "first-secret-1");

        Assert.Equal(KnownHow.SawIt, Assert.Single((await ReportAsync("bob")).Known).How);
    }

    [Fact]
    public async Task The_same_password_on_an_entry_they_never_opened_is_listed()
    {
        var (_, router) = await GroupWithBobAsync("Router", "shared-secret-1");
        var other = await _site.Groups.CreateGroupAsync(_alice, "Finance", "");
        await _site.Vault.CreateEntryAsync(_alice, other.Id, "Bank", "🔐", "", "", "", "shared-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);

        var bank = Assert.Single((await ReportAsync("bob")).Known, k => k.Name == "Bank");
        Assert.Equal((KnownHow.SamePassword, "Router"), (bank.How, bank.SameAs));
    }

    [Fact]
    public async Task An_old_password_seen_in_the_history_is_the_one_that_counts()
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "second-secret-2");
        Tick();
        var old = (await _site.Vault.GetHistoryAsync(_bob, router.Id)).Single(r => !r.IsCurrent);
        await _site.Vault.RevealRevisionAsync(_bob, router.Id, old.RevisionId);
        Assert.Empty((await ReportAsync("bob")).Known); // they saw the first one, not the current one

        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "first-secret-1");
        Assert.Equal("Router", Assert.Single((await ReportAsync("bob")).Known).Name);
    }

    [Fact]
    public async Task An_export_covers_what_was_in_the_vault_at_that_moment()
    {
        var (group, router) = await GroupWithBobAsync("Router", "first-secret-1", GroupRole.Admin);
        var rotated = await _site.Vault.CreateEntryAsync(_alice, group.Id, "Rotated since", "🔐", "", "", "", "old-secret-3");
        Tick();
        await _site.Vault.ExportVaultAsync(_bob, group.Id, ExportFormat.Csv);
        Tick();
        await _site.Vault.CreateEntryAsync(_alice, group.Id, "Added since", "🔐", "", "", "", "new-secret-4");
        await _site.Vault.ChangePasswordAsync(_alice, rotated.Id, "new-secret-5");

        var row = Assert.Single((await ReportAsync("bob")).Known);
        Assert.Equal((router.Id, KnownHow.ExportedIt), (row.EntryId, row.How));
    }

    [Fact]
    public async Task An_export_of_every_group_covers_shared_groups_only()
    {
        await GroupWithBobAsync("Router", "first-secret-1");
        var vault = await PersonalVaultAsync(_carol);
        await _site.Vault.CreateEntryAsync(_carol, vault.Id, "Private", "🔐", "", "", "", "private-secret-1");
        Tick();
        await RecordAsync("root", AuditActions.SiteExport);
        Tick();
        await _site.Groups.TakeOverPersonalVaultAsync(_root, vault.Id, "Carol's old vault");

        // Private became a shared entry only after the export.
        Assert.Equal("Router", Assert.Single((await ReportAsync("root")).Known).Name);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task An_offline_copy_counts_unless_they_had_already_been_removed(bool syncFirst, bool listed)
    {
        var (group, _) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        if (syncFirst)
        {
            await RecordAsync("bob", AuditActions.OfflineSync);
            Tick();
        }
        await _site.Groups.RemoveMemberAsync(_alice, group.Id, "bob");
        if (!syncFirst)
        {
            Tick();
            await RecordAsync("bob", AuditActions.OfflineSync);
        }

        var known = (await ReportAsync("bob")).Known;
        Assert.Equal(listed ? [KnownHow.OfflineCopy] : [], known.Select(k => k.How));
    }

    [Fact]
    public async Task Someone_who_was_never_there_with_a_password_is_not_listed_for_it()
    {
        var (group, _) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Groups.RemoveMemberAsync(_alice, group.Id, "bob");
        Tick();
        await _site.Vault.CreateEntryAsync(_alice, group.Id, "Added later", "🔐", "", "", "", "later-secret-2");

        var report = await ReportAsync("bob");
        Assert.Empty(report.Known);
        Assert.Equal("Router", Assert.Single(report.Possible).Name);
    }

    [Theory]
    [InlineData("test", 1, false)]  // the same clock: the order is certain
    [InlineData("other", 1, true)]  // another site's clock may be a little off
    [InlineData("other", 10, false)]
    public async Task Clocks_of_different_sites_get_five_minutes(string site, int minutesAfterRotation, bool oldOneCounts)
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "second-secret-2");
        _site.Time.Advance(TimeSpan.FromMinutes(minutesAfterRotation));
        await RecordAsync("bob", AuditActions.PasswordReveal, router, site);
        Tick();
        // Back to the first password: is that one they may have seen?
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "first-secret-1");

        Assert.Equal(oldOneCounts, (await ReportAsync("bob")).Known.Count == 1);
    }

    [Theory]
    [InlineData("test", 1, false)]
    [InlineData("other", 1, true)] // it may really have been just after: listed until it is changed again
    [InlineData("other", 10, false)]
    public async Task A_password_seen_on_another_site_just_before_it_was_changed_stays_listed(string site, int minutesBeforeRotation, bool listed)
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await RecordAsync("bob", AuditActions.PasswordReveal, router, site);
        _site.Time.Advance(TimeSpan.FromMinutes(minutesBeforeRotation));
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "second-secret-2");
        Assert.Equal(listed, (await ReportAsync("bob")).Known.Count == 1);

        Tick();
        await _site.Vault.ChangePasswordAsync(_alice, router.Id, "third-secret-3");
        Assert.Empty((await ReportAsync("bob")).Known);
    }

    [Fact]
    public async Task Passwords_without_a_fingerprint_are_matched_and_get_one()
    {
        var (group, router) = await GroupWithBobAsync("Router", "shared-secret-1");
        await _site.Vault.CreateEntryAsync(_alice, group.Id, "Switch", "🔐", "", "", "", "shared-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        long seqBefore;
        await using (var db = _site.Db.CreateDbContext())
        {
            db.SuppressReplicationStamping = true;
            await db.PasswordRevisions.ExecuteUpdateAsync(s => s.SetProperty(r => r.Fingerprint, (string?)null));
            seqBefore = await db.PasswordRevisions.MaxAsync(r => r.OriginSeq);
        }

        Assert.Equal(["Router", "Switch"], (await ReportAsync("bob")).Known.Select(k => k.Name));

        await using var after = _site.Db.CreateDbContext();
        Assert.False(await after.PasswordRevisions.AnyAsync(r => r.Fingerprint == null));
        Assert.Equal(seqBefore, await after.PasswordRevisions.MaxAsync(r => r.OriginSeq));
    }

    [Fact]
    public async Task When_the_events_are_gone_the_password_is_still_a_possible_one()
    {
        var (_, router) = await GroupWithBobAsync("Router", "first-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        await using (var db = _site.Db.CreateDbContext())
        {
            await db.AuditEvents.ExecuteDeleteAsync();
        }

        var report = await ReportAsync("bob");
        Assert.Empty(report.Known);
        Assert.Equal("Router", Assert.Single(report.Possible).Name);
        Assert.Null(report.EventsSinceUtc);
    }

    // ---- 2FA ----

    [Fact]
    public async Task An_export_holds_the_2fa_secret_until_that_is_changed_but_a_code_does_not()
    {
        const string Seed = "JBSWY3DPEHPK3PXP";
        var (group, _) = await GroupWithBobAsync("Plain", "first-secret-1", GroupRole.Admin);
        var entry = await _site.Vault.CreateEntryAsync(_alice, group.Id, "With 2FA", "🔐", "", "", "", "second-secret-2", Seed);
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, entry.Id);
        await RecordAsync("bob", AuditActions.TotpReveal, entry);
        Assert.False(Assert.Single((await ReportAsync("bob")).Known).TotpToo);

        Tick();
        await _site.Vault.ExportVaultAsync(_bob, group.Id, ExportFormat.Csv);
        Assert.Equal([("Plain", false), ("With 2FA", true)], (await ReportAsync("bob")).Known.Select(k => (k.Name, k.TotpToo)));

        Tick();
        await _site.Vault.UpdateEntryAsync(_alice, entry.Id, "With 2FA", "🔐", "", "", "", "KRSXG5CTMVRXEZLU");
        Assert.All((await ReportAsync("bob")).Known, k => Assert.False(k.TotpToo));
    }

    // ---- who may see what ----

    [Fact]
    public async Task A_group_admin_sees_their_groups_and_no_names_from_others()
    {
        var (_, router) = await GroupWithBobAsync("Router", "shared-secret-1");
        var finance = await _site.Groups.CreateGroupAsync(_alice, "Finance", "");
        await _site.Groups.AddMemberAsync(_alice, finance.Id, "carol", "", GroupRole.Admin);
        await _site.Vault.CreateEntryAsync(_alice, finance.Id, "Bank", "🔐", "", "", "", "shared-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        await _site.Vault.RevealPasswordAsync(_carol, (await EntryAsync("Bank")).Id);

        // Bob is not known in Finance, so carol cannot ask about them.
        Assert.DoesNotContain(await PeopleAsync(_carol), p => p.Username == "bob");
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _site.Rotation.GetReportAsync(_carol, "bob"));

        await _site.Groups.AddMemberAsync(_alice, finance.Id, "bob", "", GroupRole.Viewer);
        var row = Assert.Single((await _site.Rotation.GetReportAsync(_carol, "bob"))!.Known);
        Assert.Equal(("Bank", KnownHow.SamePassword, null), (row.Name, row.How, row.SameAs));
    }

    [Fact]
    public async Task People_who_administer_nothing_get_nothing()
    {
        await GroupWithBobAsync("Router", "first-secret-1");
        Assert.Null(await _site.Rotation.GetPeopleAsync(_bob));
        Assert.Null(await _site.Rotation.GetReportAsync(_bob, "alice"));
    }

    [Fact]
    public async Task Personal_vaults_are_neither_listed_nor_used()
    {
        await GroupWithBobAsync("Router", "shared-secret-1");
        var vault = await PersonalVaultAsync(_bob);
        var mine = await _site.Vault.CreateEntryAsync(_bob, vault.Id, "Private", "🔐", "", "", "", "shared-secret-1");
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, mine.Id);

        var report = await ReportAsync("bob");
        Assert.Empty(report.Known); // a match would tell an admin what is in there
        Assert.Equal("Router", Assert.Single(report.Possible).Name);
    }

    [Fact]
    public async Task The_people_are_members_former_members_and_whoever_left_a_trace()
    {
        var (group, router) = await GroupWithBobAsync("Router", "first-secret-1");
        await _site.Groups.RemoveMemberAsync(_alice, group.Id, "bob");
        await _site.Vault.RevealPasswordAsync(_root, router.Id); // a site admin, never a member

        var people = await PeopleAsync(_alice);
        Assert.Equal([("alice", false), ("bob", true), ("root", false)], people.Select(p => (p.Username, p.Former)));
    }

    [Fact]
    public async Task Opening_the_report_is_a_background_event_that_names_the_person()
    {
        await GroupWithBobAsync("Router", "first-secret-1");
        await ReportAsync("bob");

        await using var db = _site.Db.CreateDbContext();
        var recorded = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.ExposureReport);
        Assert.Equal(("root", "bob: 0 known, 1 more possible"), (recorded.Username, recorded.Detail));
        Assert.Contains(AuditActions.ExposureReport, AuditActions.Background);
    }

    // ---- speed ----

    [Fact]
    public async Task A_large_site_is_answered_quickly()
    {
        const int Entries = 5_000, Events = 250_000;
        var (group, router) = await GroupWithBobAsync("Router", "first-secret-1");
        await using (var db = _site.Db.CreateDbContext())
        {
            await db.Database.ExecuteSqlAsync($"""
                WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {Entries})
                INSERT INTO PasswordEntries (Id, GroupId, Name, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, IsPurged, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
                SELECT printf('%08X-0000-0000-0000-000000000000', i), GroupId, 'Entry ' || i, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, 0, OriginSiteId, 1000000 + i, UpdatedAtUtc, 0
                FROM n, (SELECT * FROM PasswordEntries WHERE Name = 'Router')
                """);
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO PasswordRevisions (Id, EntryId, EncryptedPassword, CreatedBy, CreatedAtUtc, Fingerprint, Strength, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
                SELECT e.Id, e.Id, r.EncryptedPassword, r.CreatedBy, r.CreatedAtUtc, 'print ' || e.Name, 4, r.OriginSiteId, e.OriginSeq, r.UpdatedAtUtc, 0
                FROM PasswordEntries e, (SELECT * FROM PasswordRevisions LIMIT 1) r WHERE e.Name LIKE 'Entry %'
                """);
        }
        Tick();
        await _site.Vault.RevealPasswordAsync(_bob, router.Id);
        await using (var db = _site.Db.CreateDbContext())
        {
            // A fifth of all events are bob's, over every entry.
            await db.Database.ExecuteSqlAsync($"""
                WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {Events})
                INSERT INTO AuditEvents (Id, OccurredAtUtc, Username, Action, Target, Detail, ClientAddress, GroupId, EntryId, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted)
                SELECT printf('%08X-0000-0000-0000-000000000000', i), OccurredAtUtc,
                       CASE i % 5 WHEN 0 THEN 'bob' ELSE 'user' || (i % 100) END, 'password.reveal', Target, '', '', GroupId,
                       printf('%08X-0000-0000-0000-000000000000', 1 + (i / 5) % {Entries}), OriginSiteId, 1000000 + i, UpdatedAtUtc, 0
                FROM n, (SELECT * FROM AuditEvents WHERE Action = 'password.reveal' LIMIT 1)
                """);
        }

        await ReportAsync("bob"); // warm up
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var report = await ReportAsync("bob");
        watch.Stop();

        Assert.Equal(Entries + 1, report.Known.Count);
        output.WriteLine($"report: {watch.ElapsedMilliseconds} ms");
        // The target is one second; the limit leaves room for a busy build server.
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"took {watch.Elapsed}");
    }

    // ---- helpers ----

    private DateTime Now => _site.Time.GetUtcNow().UtcDateTime;

    private void Tick() => _site.Time.Advance(TimeSpan.FromHours(1));

    private async Task<(Group Group, PasswordEntry Entry)> GroupWithBobAsync(string entry, string password, GroupRole role = GroupRole.Member)
    {
        var group = await _site.Groups.CreateGroupAsync(_alice, "Infra", "");
        await _site.Groups.AddMemberAsync(_alice, group.Id, "bob", "", role);
        return (group, await _site.Vault.CreateEntryAsync(_alice, group.Id, entry, "🔐", "", "", "", password));
    }

    private async Task<Group> PersonalVaultAsync(UserContext owner)
    {
        await _site.Groups.EnsurePersonalVaultAsync(owner);
        await using var db = _site.Db.CreateDbContext();
        return await db.Groups.SingleAsync(g => g.OwnerUsername == owner.Username);
    }

    private async Task<PasswordEntry> EntryAsync(string name)
    {
        await using var db = _site.Db.CreateDbContext();
        return await db.PasswordEntries.SingleAsync(e => e.Name == name);
    }

    private async Task<RotationReport> ReportAsync(string username) => (await _site.Rotation.GetReportAsync(_root, username))!;

    private async Task<List<RotationPerson>> PeopleAsync(UserContext user) => (await _site.Rotation.GetPeopleAsync(user))!;

    /// <summary>An event as if <paramref name="site"/> had recorded it now, by its own clock.</summary>
    private async Task RecordAsync(string username, string action, PasswordEntry? entry = null, string site = "test")
    {
        await using var db = _site.Db.CreateDbContext();
        db.SuppressReplicationStamping = true;
        db.AuditEvents.Add(new AuditEvent
        {
            Id = Guid.NewGuid(), Username = username, Action = action, OccurredAtUtc = Now, UpdatedAtUtc = Now,
            EntryId = entry?.Id, GroupId = entry?.GroupId, OriginSiteId = site,
            OriginSeq = 1 + (await db.AuditEvents.MaxAsync(e => (long?)e.OriginSeq) ?? 0),
        });
        await db.SaveChangesAsync();
    }
}
