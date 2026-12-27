using Harpo.Backups;
using Harpo.Data;
using Harpo.Replication;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>
/// A site restored from a backup, while its peers know what it did after that backup.
/// Whatever it writes before it has heard from them all, every site ends up with the same,
/// and with everything. See <see cref="OwnRows"/>.
/// </summary>
public sealed class RestoredBackupTests : IDisposable
{
    private readonly ManualTime _clock = new();
    private readonly string _dir = Directory.CreateTempSubdirectory("harpo-restore-").FullName;
    private readonly List<TestSite> _sites = [];
    private static readonly UserContext Alice = TestSite.User("alice", siteAdmin: true);

    private TestSite Site(string id, string? file = null)
    {
        var site = new TestSite(id, _clock, databasePath: file ?? Path.Combine(_dir, $"{id}-{_sites.Count}.db"));
        _sites.Add(site);
        return site;
    }

    public void Dispose()
    {
        _sites.ForEach(s => s.Dispose());
        Directory.Delete(_dir, recursive: true);
    }

    private async Task<string> BackUpAsync(TestSite site)
    {
        var copy = Path.Combine(_dir, $"backup-{Guid.NewGuid():N}.db");
        await using var db = site.Db.CreateDbContext();
        await db.Database.ExecuteSqlAsync($"VACUUM INTO {copy}");
        return copy;
    }

    private async Task WriteAsync(TestSite site, params string[] names)
    {
        foreach (var name in names)
        {
            _clock.Advance(TimeSpan.FromSeconds(1));
            await site.Groups.CreateGroupAsync(Alice, name, "");
        }
    }

    private static async Task SyncAsync(params TestSite[] sites)
    {
        for (var round = 0; round < 3; round++)
        {
            foreach (var a in sites)
            {
                foreach (var b in sites.Where(b => b != a))
                {
                    await a.PullFromAsync(b, viaJson: true);
                }
            }
        }
    }

    private static async Task<string> GroupsAsync(TestSite site)
    {
        await using var db = site.Db.CreateDbContext();
        return string.Join(",", (await db.Groups.Where(g => !g.IsDeleted).Select(g => g.Name).ToListAsync()).Order(StringComparer.Ordinal));
    }

    /// <summary>What every table has, without the stamps: those may differ in who sent a row last.</summary>
    private static async Task<string> ContentAsync(TestSite site)
    {
        await using var db = site.Db.CreateDbContext();
        var rows = (await db.Groups.ToListAsync()).Select(g => $"{g.Id} {g.Name} {g.Description} {g.IsDeleted} {g.UpdatedAtUtc:O}")
            .Concat((await db.GroupMembers.ToListAsync()).Select(m => $"{m.Id} {m.Username} {m.Role} {m.IsDeleted}"))
            .Concat((await db.PasswordEntries.ToListAsync()).Select(e => $"{e.Id} {e.Name} {e.IsDeleted} {e.IsPurged} {e.UpdatedAtUtc:O}"))
            .Concat((await db.PasswordRevisions.ToListAsync()).Select(r => $"{r.Id} {site.Crypto.Decrypt(r.EncryptedPassword)}"))
            .Concat((await db.AuditEvents.ToListAsync()).Select(a => $"{a.Id} {a.Action}"))
            .Concat((await db.Accounts.ToListAsync()).Select(a => $"{a.Id} {a.Username} {a.IsDeleted} {a.UpdatedAtUtc:O}"))
            .Concat((await db.SignInLinks.ToListAsync()).Select(l => $"{l.Id} {l.Username}"));
        return string.Join("\n", rows.Order(StringComparer.Ordinal));
    }

    private static async Task AssertSameAsync(string groups, params TestSite[] sites)
    {
        foreach (var site in sites)
        {
            Assert.Equal(groups, await GroupsAsync(site));
            Assert.Equal(await ContentAsync(sites[0]), await ContentAsync(site));
        }
    }

    private static async Task<List<string>> NamesAsync(TestSite site)
    {
        await using var db = site.Db.CreateDbContext();
        return await OwnRows.NamesAsync(db, TestContext.Current.CancellationToken);
    }

    /// <summary>hq with a backup of it, then more at hq that only branch knows, and the backup restored.</summary>
    private async Task<(TestSite Restored, TestSite Branch)> RestoreAsync()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await WriteAsync(hq, "a");
        await SyncAsync(hq, branch);
        var backup = await BackUpAsync(hq);
        await WriteAsync(hq, "lost 1", "lost 2");
        await branch.PullFromAsync(hq);
        return (Site("hq", backup), branch);
    }

    /// <summary>With Harpo's own backup and the restore command, rather than a copy of the file.</summary>
    [Fact]
    public async Task What_a_site_restored_with_the_command_forgot_comes_back()
    {
        var ct = TestContext.Current.CancellationToken;
        var file = Path.Combine(_dir, "hq.db");
        var hq = Site("hq", file);
        var branch = Site("branch");
        await WriteAsync(hq, "a");
        await SyncAsync(hq, branch);
        var settings = new BackupSettings(new BackupOptions(), file, null);
        var backup = await new BackupService(settings, hq.Crypto, Options.Create(new SiteOptions { SiteId = "hq" }), _clock,
            NullLogger<BackupService>.Instance) { FreeSpace = _ => null }.MakeAsync(ct: ct);
        await WriteAsync(hq, "lost 1", "lost 2");
        await branch.PullFromAsync(hq);
        hq.Dispose();
        _sites.Remove(hq);

        await new BackupRestore(settings, hq.Crypto, "hq", _clock, NullLogger.Instance).RestoreAsync(Path.Combine(settings.Folder, backup.Name), ct);
        hq = Site("hq", file);
        Assert.Equal("a", await GroupsAsync(hq));
        await WriteAsync(hq, "new");
        await SyncAsync(hq, branch);

        await AssertSameAsync("a,lost 1,lost 2,new", hq, branch);
    }

    [Fact]
    public async Task What_a_restored_site_forgot_comes_back()
    {
        var (hq, branch) = await RestoreAsync();

        await SyncAsync(hq, branch);

        await AssertSameAsync("a,lost 1,lost 2", hq, branch);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(5)] // more than it forgot
    public async Task Nothing_written_before_the_first_sync_is_lost_and_nothing_else_is(int written)
    {
        var (hq, branch) = await RestoreAsync();
        await WriteAsync(hq, Enumerable.Range(1, written).Select(i => $"new {i}").ToArray());

        await SyncAsync(hq, branch);
        await WriteAsync(hq, "after");
        await WriteAsync(branch, "at branch");
        await SyncAsync(hq, branch);

        await AssertSameAsync("a,after,at branch,lost 1,lost 2," + string.Join(",", Enumerable.Range(1, written).Select(i => $"new {i}")), hq, branch);
        Assert.Equal(2, (await NamesAsync(hq)).Count);
        Assert.Equal(["branch"], await NamesAsync(branch));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_third_site_that_was_behind_and_syncs_first_misses_nothing(bool thirdPullsFirst)
    {
        var hq = Site("hq");
        var branch = Site("branch");
        var third = Site("third");
        await WriteAsync(hq, "a");
        await SyncAsync(hq, branch, third);
        var backup = await BackUpAsync(hq);
        await WriteAsync(hq, "lost 1");
        await third.PullFromAsync(hq);
        await WriteAsync(hq, "lost 2", "lost 3");
        await branch.PullFromAsync(hq);
        var restored = Site("hq", backup);
        await WriteAsync(restored, "new 1", "new 2", "new 3", "new 4");

        if (thirdPullsFirst)
        {
            await third.PullFromAsync(restored); // takes what has numbers above those it has
        }
        await restored.PullFromAsync(third);
        await WriteAsync(restored, "new 5");
        await third.PullFromAsync(restored);
        await SyncAsync(restored, branch, third);

        await AssertSameAsync("a,lost 1,lost 2,lost 3,new 1,new 2,new 3,new 4,new 5", restored, branch, third);
    }

    [Fact]
    public async Task A_site_that_only_hears_of_it_through_another_misses_nothing()
    {
        var (hq, branch) = await RestoreAsync();
        var far = Site("far");
        await far.PullFromAsync(branch);
        await WriteAsync(hq, "new 1", "new 2", "new 3");

        for (var i = 0; i < 3; i++)
        {
            await SyncAsync(hq, branch);
            await SyncAsync(branch, far);
        }

        await AssertSameAsync("a,lost 1,lost 2,new 1,new 2,new 3", hq, branch, far);
    }

    [Fact]
    public async Task An_edit_and_a_password_from_both_lives_settle_by_time_and_nothing_is_lost_from_the_history()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        var group = await hq.Groups.CreateGroupAsync(Alice, "a", "");
        var entry = await hq.Vault.CreateEntryAsync(Alice, group.Id, "router", "", "", "", "", "first");
        await SyncAsync(hq, branch);
        var backup = await BackUpAsync(hq);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await hq.Vault.ChangePasswordAsync(Alice, entry.Id, "forgotten");
        await branch.PullFromAsync(hq);
        var restored = Site("hq", backup);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await restored.Vault.ChangePasswordAsync(Alice, entry.Id, "newest");

        await SyncAsync(restored, branch);

        await AssertSameAsync("a", restored, branch);
        foreach (var site in new[] { restored, branch })
        {
            Assert.Equal("newest", await site.Vault.RevealPasswordAsync(Alice, entry.Id));
            await using var db = site.Db.CreateDbContext();
            Assert.Equal(3, await db.PasswordRevisions.CountAsync(r => r.EntryId == entry.Id));
        }
    }

    [Fact]
    public async Task Accounts_and_links_are_sent_again_too()
    {
        var (hq, branch) = await RestoreAsync();
        foreach (var (site, name) in new[] { (hq, "new"), (branch, "other") })
        {
            await using var db = site.Db.CreateDbContext();
            db.Accounts.Add(new Account { Id = Guid.NewGuid(), Username = name });
            db.SignInLinks.Add(new SignInLink { Id = SignInLink.IdFor("https://p", name, name), Provider = "https://p", Subject = name, Username = name });
            await db.SaveChangesAsync();
        }

        await SyncAsync(hq, branch);

        await AssertSameAsync("a,lost 1,lost 2", hq, branch);
        await using var there = branch.Db.CreateDbContext();
        Assert.Equal(["new", "other"], (await there.Accounts.Select(a => a.Username).ToListAsync()).Order());
        Assert.Equal(["new", "other"], (await there.SignInLinks.Select(a => a.Username).ToListAsync()).Order());
    }

    /// <summary>
    /// Then no other site has a row that shows that the site was restored. What it writes
    /// must not get a number that the other site has seen: that would never ask for it.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Nothing_is_lost_if_all_that_the_restored_site_forgot_was_changed_again_elsewhere(bool changedElsewhere, bool thirdFirst)
    {
        var hq = Site("hq");
        var branch = Site("branch");
        var third = Site("third");
        var group = await hq.Groups.CreateGroupAsync(Alice, "a", "");
        await hq.Groups.AddMemberAsync(Alice, group.Id, "bob", "Bob", GroupRole.Member);
        var router = await hq.Vault.CreateEntryAsync(Alice, group.Id, "router", "", "", "", "", "pw");
        await SyncAsync(hq, branch, third);
        var backup = await BackUpAsync(hq);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await hq.Vault.UpdateEntryAsync(Alice, router.Id, "router", "", "", "", "rack 4");
        await branch.PullFromAsync(hq);
        _clock.Advance(TimeSpan.FromMinutes(1));
        if (changedElsewhere)
        {
            await branch.Vault.UpdateEntryAsync(Alice, router.Id, "router", "", "", "", "rack 5");
        }

        var restored = Site("hq", backup);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await restored.Groups.RemoveMemberAsync(Alice, group.Id, "bob");
        await restored.Vault.CreateEntryAsync(Alice, group.Id, "switch", "", "", "", "", "new");
        if (thirdFirst)
        {
            await third.PullFromAsync(restored);
        }
        await SyncAsync(restored, branch, third);

        await AssertSameAsync("a", restored, branch, third);
        await using var there = branch.Db.CreateDbContext();
        Assert.Equal(["router", "switch"], (await there.PasswordEntries.Select(e => e.Name).ToListAsync()).Order());
        Assert.True((await there.GroupMembers.SingleAsync(m => m.Username == "bob")).IsDeleted);
    }

    [Fact]
    public void Numbers_follow_the_clock_and_never_go_back()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 10, DateTimeKind.Utc);
        var counter = new SiteCounter { NextSeq = 7 };
        Assert.Equal([10_000, 10_001, 10_002], Enumerable.Range(0, 3).Select(_ => counter.Take(now)));
        Assert.Equal(10_003, counter.Take(now.AddYears(-1))); // set back
        Assert.Equal(20_000, counter.Take(now.AddSeconds(10)));
    }

    [Fact]
    public async Task Restoring_the_same_backup_twice_works_too()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await WriteAsync(hq, "a");
        await SyncAsync(hq, branch);
        var backup = await BackUpAsync(hq);
        var again = backup + ".2";
        File.Copy(backup, again);
        await WriteAsync(hq, "lost 1");
        await branch.PullFromAsync(hq);
        var first = Site("hq", backup);
        await WriteAsync(first, "new 1", "new 2");
        await SyncAsync(first, branch);
        await WriteAsync(first, "lost 2");
        await branch.PullFromAsync(first);

        var second = Site("hq", again);
        await WriteAsync(second, "new 3", "new 4");
        await SyncAsync(second, branch);
        await WriteAsync(second, "after");
        await SyncAsync(second, branch);

        await AssertSameAsync("a,after,lost 1,lost 2,new 1,new 2,new 3,new 4", second, branch);
    }

    [Fact]
    public async Task A_site_that_lost_its_database_gets_everything_back_under_its_old_id()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await WriteAsync(hq, "a", "b", "c");
        await SyncAsync(hq, branch);

        var empty = Site("hq");
        await WriteAsync(empty, "new");
        await SyncAsync(empty, branch);

        await AssertSameAsync("a,b,c,new", empty, branch);
    }

    [Fact]
    public async Task In_ordinary_use_no_site_takes_a_new_name_and_quiet_sites_send_nothing()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        var third = Site("third");
        var group = await hq.Groups.CreateGroupAsync(Alice, "a", "");
        for (var i = 0; i < 4; i++)
        {
            foreach (var site in new[] { hq, branch, third })
            {
                _clock.Advance(TimeSpan.FromSeconds(1));
                if (i > 0)
                {
                    var entry = await site.Vault.CreateEntryAsync(Alice, group.Id, $"{site.SiteId} {i}", "", "", "", "", "pw");
                    await site.Vault.ChangePasswordAsync(Alice, entry.Id, "pw 2");
                    await site.Vault.DeleteEntryAsync(Alice, entry.Id);
                    await site.Purge.PurgeEntryAsync(Alice, entry.Id);
                    await site.Groups.UpdateGroupAsync(Alice, group.Id, $"by {site.SiteId} {i}", "");
                }
                await third.PullFromAsync(hq);
                await hq.PullFromAsync(branch);
            }
            await SyncAsync(hq, branch, third);
        }

        foreach (var site in new[] { hq, branch, third })
        {
            Assert.Equal([site.SiteId], await NamesAsync(site));
            Assert.Equal(await ContentAsync(hq), await ContentAsync(site));
            foreach (var peer in new[] { hq, branch, third }.Where(p => p != site))
            {
                Assert.Equal(0, (await peer.Engine.BuildResponseAsync(await site.Engine.BuildRequestAsync(peer.SiteId))).RowCount);
            }
        }
    }

    [Fact]
    public async Task Audit_events_past_their_time_do_not_count_as_forgotten()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await hq.Audit.RecordAsync(Alice, AuditActions.VaultExport, "old", "");
        await branch.PullFromAsync(hq);
        await using (var db = hq.Db.CreateDbContext())
        {
            Assert.Equal(1, await db.AuditEvents.ExecuteDeleteAsync());
        }

        await SyncAsync(hq, branch);

        Assert.Equal(["hq"], await NamesAsync(hq));
    }

    [Fact]
    public async Task The_history_of_a_purged_entry_does_not_count_as_forgotten()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        var group = await hq.Groups.CreateGroupAsync(Alice, "a", "");
        var entry = await hq.Vault.CreateEntryAsync(Alice, group.Id, "router", "", "", "", "", "pw");
        await branch.PullFromAsync(hq);
        await hq.Vault.DeleteEntryAsync(Alice, entry.Id);
        await hq.Purge.PurgeEntryAsync(Alice, entry.Id);

        await SyncAsync(hq, branch);

        Assert.Equal(["hq"], await NamesAsync(hq));
    }

    [Fact]
    public async Task An_account_is_sent_again_even_if_only_other_rows_show_that_the_site_was_restored()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await WriteAsync(hq, "a");
        await SyncAsync(hq, branch);
        var backup = await BackUpAsync(hq);
        await AddAccountAsync(hq, "lost");
        await WriteAsync(hq, "lost 1");
        await branch.PullFromAsync(hq);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await using (var db = branch.Db.CreateDbContext())
        {
            (await db.Accounts.SingleAsync()).DisplayName = "changed at branch"; // now a row of branch's
            await db.SaveChangesAsync();
        }
        var restored = Site("hq", backup);
        await AddAccountAsync(restored, "new"); // with the number the lost one had

        await SyncAsync(restored, branch);

        await AssertSameAsync("a,lost 1", restored, branch);
        await using var there = branch.Db.CreateDbContext();
        Assert.Equal(["lost", "new"], (await there.Accounts.Select(a => a.Username).ToListAsync()).Order());
    }

    private static async Task AddAccountAsync(TestSite site, string username)
    {
        await using var db = site.Db.CreateDbContext();
        db.Accounts.Add(new Account { Id = Guid.NewGuid(), Username = username });
        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task A_database_from_an_earlier_version_does_not_ask_for_everything_it_ever_wrote()
    {
        var hq = Site("hq");
        var branch = Site("branch");
        await WriteAsync(hq, "a", "b");
        await branch.PullFromAsync(hq);

        await OwnRows.PrepareAsync(hq.Db);
        Assert.Equal(0, (await branch.Engine.BuildResponseAsync(await hq.Engine.BuildRequestAsync("branch"))).RowCount);

        await WriteAsync(hq, "c");
        await OwnRows.PrepareAsync(hq.Db); // at every start, but it counts only once
        await branch.PullFromAsync(hq);
        Assert.NotEqual(0, (await branch.Engine.BuildResponseAsync(await hq.Engine.BuildRequestAsync("branch"))).RowCount);
    }

    public static TheoryData<int> Seeds() =>
        [.. Enumerable.Range(int.Parse(Environment.GetEnvironmentVariable("HARPO_SEED") ?? "1"), int.Parse(Environment.GetEnvironmentVariable("HARPO_SEEDS") ?? "8"))];

    /// <summary>Set HARPO_SEEDS (and HARPO_SEED, the first) to try many more.</summary>
    [Theory]
    [MemberData(nameof(Seeds))]
    public async Task Whatever_three_sites_write_sync_back_up_and_restore_in_any_order_they_end_up_the_same(int seed)
    {
        var random = new Random(seed);
        var sites = new[] { Site("hq"), Site("branch"), Site("third") };
        var backups = new List<(int Site, string File)>();
        var expected = new HashSet<string>();
        var steps = new List<string>();
        for (var step = 0; step < 40; step++)
        {
            var i = random.Next(3);
            _clock.Advance(TimeSpan.FromSeconds(random.Next(1, 100)));
            switch (random.Next(20))
            {
                case < 8:
                    var name = $"{sites[i].SiteId} {step}";
                    await WriteAsync(sites[i], name);
                    expected.Add(name);
                    steps.Add($"write {name}");
                    break;
                case < 10:
                    await using (var db = sites[i].Db.CreateDbContext())
                    {
                        if (await db.Groups.OrderBy(g => g.Id).FirstOrDefaultAsync() is { } group)
                        {
                            group.Description = $"edited {step}"; // one row, without an audit event
                            await db.SaveChangesAsync();
                            steps.Add($"{sites[i].SiteId} edits {group.Name}");
                        }
                    }
                    break;
                case < 16:
                    var from = (i + random.Next(1, 3)) % 3;
                    await sites[i].PullFromAsync(sites[from]);
                    steps.Add($"{sites[i].SiteId} pulls from {sites[from].SiteId}");
                    break;
                case < 18:
                    backups.Add((i, await BackUpAsync(sites[i])));
                    steps.Add($"backup {backups.Count} of {sites[i].SiteId}");
                    break;
                default:
                    if (backups.Count > 0)
                    {
                        var which = random.Next(backups.Count);
                        var (site, file) = backups[which];
                        var copy = Path.Combine(_dir, $"restored-{step}.db");
                        File.Copy(file, copy);
                        sites[site] = Site(sites[site].SiteId, copy);
                        steps.Add($"restore backup {which + 1} of {sites[site].SiteId}");
                        // What no other site had heard of, and the backup lacks, is gone.
                        expected = (await Task.WhenAll(sites.Select(GroupsAsync))).SelectMany(n => n.Split(',')).Where(n => n.Length > 0).ToHashSet();
                    }
                    break;
            }
        }

        await SyncAsync(sites);

        var log = string.Join("; ", steps);
        foreach (var site in sites)
        {
            Assert.True(string.Join(",", expected.Order(StringComparer.Ordinal)) == await GroupsAsync(site), $"{site.SiteId} has {await GroupsAsync(site)} after {log}");
            Assert.True(await ContentAsync(sites[0]) == await ContentAsync(site), $"{site.SiteId} differs after {log}");
        }
    }

    [Fact]
    public void People_see_the_site_and_not_its_new_name()
    {
        Assert.Equal("hq", OwnRows.SiteOf("hq~20261224061500"));
        Assert.Equal("hq", OwnRows.SiteOf("hq"));
        Assert.Equal("hq~2", OwnRows.SiteOf("hq~2")); // somebody's own choice
    }
}
