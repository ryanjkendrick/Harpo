using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>Who is who for people from an OpenID Connect provider, at one site and between several.</summary>
public class SignInLinkTests : IDisposable
{
    private const string Provider = "https://login.example.com/tenant/v2.0";
    private static readonly UserContext Root = TestSite.User("root", siteAdmin: true);

    private readonly ManualTime _clock = new();
    private readonly LinkSite _hq;
    private readonly LinkSite _branch;

    public SignInLinkTests()
    {
        _hq = new LinkSite("hq", _clock);
        _branch = new LinkSite("branch", _clock);
    }

    public void Dispose()
    {
        _hq.Dispose();
        _branch.Dispose();
    }

    /// <summary>A site with local accounts beside the links.</summary>
    private sealed class LinkSite : IDisposable
    {
        public LocalSite Local { get; }
        public TestSite Site => Local.Site;
        public SignInLinkService Links { get; }

        public LinkSite(string siteId, ManualTime clock)
        {
            Local = new LocalSite(siteId, clock);
            Links = new SignInLinkService(Site.Db, Local.Sessions, Site.Audit, Local.Tracker, Options.Create(Local.Replication), clock);
        }

        public Task<LinkOutcome> ArriveAsync(string subject, string username, string displayName = "", string provider = Provider) =>
            Links.ResolveAsync(new ProviderPerson(provider, subject, username, displayName));

        public async Task<string> NameAsync(string subject, string username)
        {
            var outcome = await ArriveAsync(subject, username);
            Assert.Equal(LinkRefusal.None, outcome.Refusal);
            return outcome.Username;
        }

        public async Task<LinkRefusal> RefusalAsync(string subject, string username) => (await ArriveAsync(subject, username)).Refusal;

        public async Task EditAsync(Func<HarpoDbContext, Task> edit)
        {
            await using var db = Site.Db.CreateDbContext();
            await edit(db);
            await db.SaveChangesAsync();
        }

        /// <summary>Everything about links this site holds, stamps included.</summary>
        public async Task<List<string>> DumpAsync()
        {
            await using var db = Site.Db.CreateDbContext();
            return (await db.SignInLinks.ToListAsync()).Cast<IReplicatedRow>().Concat(await db.SignInProfiles.ToListAsync())
                .Select(r => r.GetType().Name + System.Text.Json.JsonSerializer.Serialize(r, r.GetType())).Order().ToList();
        }

        public void Dispose() => Local.Dispose();
    }

    private static async Task SyncAsync(LinkSite a, LinkSite b)
    {
        await a.Site.PullFromAsync(b.Site, viaJson: true);
        await b.Site.PullFromAsync(a.Site, viaJson: true);
    }

    // ---- one site ----

    [Fact]
    public async Task Someone_new_gets_the_whole_name_in_lower_case()
    {
        var first = await _hq.ArriveAsync("1", "Sam@A.example", "Sam A");

        Assert.Equal(new LinkOutcome("sam@a.example", IsNew: true), first);
        Assert.Equal(new LinkOutcome("sam@a.example"), await _hq.ArriveAsync("1", "Sam@A.example", "Sam A"));
        Assert.Equal("sam@b.example", await _hq.NameAsync("2", "sam@b.example")); // another person
        Assert.Equal("sam", await _hq.NameAsync("3", "sam"));
        await using var db = _hq.Site.Db.CreateDbContext();
        var made = (await db.AuditEvents.OrderBy(e => e.OriginSeq).ToListAsync())[0];
        Assert.Equal(("sam@a.example", AuditActions.SignInLinkMake, "sam@a.example"), (made.Username, made.Action, made.Target));
        Assert.Equal(3, await db.AuditEvents.CountAsync());
    }

    [Fact]
    public async Task Someone_renamed_at_the_provider_keeps_their_username_and_nobody_gets_it_after_them()
    {
        await _hq.NameAsync("1", "ann.smith");

        Assert.Equal("ann.smith", await _hq.NameAsync("1", "ann.jones"));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("2", "ann.smith")); // a new Ann Smith
        Assert.Equal("ann.jones", await _hq.NameAsync("3", "ann.jones")); // never was hers here
    }

    [Fact]
    public async Task Ids_are_compared_exactly_and_only_within_one_provider()
    {
        await _hq.NameAsync("abc", "ann");

        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("ABC", "ann"));
        Assert.Equal(LinkRefusal.NameInUse, (await _hq.ArriveAsync("abc", "ann", provider: "https://other.example")).Refusal);
        await Assert.ThrowsAsync<ArgumentException>(() => _hq.ArriveAsync("", "bob"));
        await Assert.ThrowsAsync<ArgumentException>(() => _hq.ArriveAsync("5", "bob", provider: ""));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ann")]
    [InlineData("ann\n")]
    [InlineData("ann smith")]
    [InlineData("@example.com")]
    [InlineData("EXAMPLE\\ann")]
    [InlineData("\u0430nn")] // a Cyrillic letter that looks like an "a"
    [InlineData("\u212Aim")] // the Kelvin sign, which becomes a plain "k" in lower case
    [InlineData("jos\u00E9")]
    [InlineData("ann\u200B")]
    public async Task A_name_with_unusual_characters_is_refused(string name)
    {
        Assert.Equal(new LinkOutcome(name, LinkRefusal.BadName), await _hq.ArriveAsync("1", name));
        Assert.Empty(await _hq.DumpAsync());
    }

    [Fact]
    public async Task A_name_may_be_as_long_as_an_address_and_no_longer()
    {
        Assert.Equal(LinkRefusal.None, await _hq.RefusalAsync("1", new string('a', 254)));
        Assert.Equal(LinkRefusal.BadName, await _hq.RefusalAsync("2", new string('a', 255)));
        Assert.Equal("first.last+tag_1@sub-domain.example", await _hq.NameAsync("3", "first.last+tag_1@sub-domain.example"));
    }

    [Theory]
    [InlineData("vault", true)]
    [InlineData("codes", true)]
    [InlineData("checked", true)]
    [InlineData("not known whether checked", true)]
    [InlineData("group in the recycle bin", true)]
    [InlineData("account", true)]
    [InlineData("removed account", true)]
    [InlineData("typed", false)]
    [InlineData("removed member", false)]
    [InlineData("purged group", false)]
    [InlineData("removed codes", false)]
    public async Task A_name_that_belongs_to_somebody_is_refused(string what, bool refused)
    {
        var group = Guid.NewGuid();
        await _hq.EditAsync(async db =>
        {
            void Member(bool? verified, bool deleted = false) => db.GroupMembers.Add(new GroupMember
            {
                Id = Guid.NewGuid(), GroupId = group, Username = "ann", Verified = verified, IsDeleted = deleted,
            });
            void Shared(bool deleted = false, bool purged = false) =>
                db.Groups.Add(new Group { Id = group, Name = purged ? "" : "Ops", IsDeleted = deleted || purged, IsPurged = purged });
            switch (what)
            {
                case "vault": db.Groups.Add(new Group { Id = group, Name = "Personal", OwnerUsername = "ann" }); break;
                case "codes": db.SecondFactors.Add(new SecondFactor { Id = Guid.NewGuid(), Username = "ann", EncryptedSecret = "x" }); break;
                case "removed codes": db.SecondFactors.Add(new SecondFactor { Id = Guid.NewGuid(), Username = "ann", IsDeleted = true }); break;
                case "checked": Shared(); Member(true); break;
                case "not known whether checked": Shared(); Member(null); break;
                case "group in the recycle bin": Shared(deleted: true); Member(true); break;
                case "purged group": Shared(purged: true); Member(true); break;
                case "typed": Shared(); Member(false); break;
                case "removed member": Shared(); Member(true, deleted: true); break;
                case "account": db.Accounts.Add(new Account { Id = Guid.NewGuid(), Username = "ann" }); break;
                case "removed account": db.Accounts.Add(new Account { Id = Guid.NewGuid(), Username = "ann", IsDeleted = true }); break;
            }
            await Task.CompletedTask;
        });

        Assert.Equal(refused ? LinkRefusal.NameInUse : LinkRefusal.None, await _hq.RefusalAsync("1", "Ann"));
        Assert.Equal(LinkRefusal.None, await _hq.RefusalAsync("2", "bob")); // not everybody
    }

    [Fact]
    public async Task Whoever_was_linked_before_something_belonged_to_them_stays()
    {
        await _hq.NameAsync("1", "ann");
        await _hq.Site.Groups.EnsurePersonalVaultAsync(TestSite.User("ann"));

        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task Removing_a_link_ends_the_sessions_and_leaves_what_belonged_to_the_name()
    {
        await _hq.NameAsync("1", "bob");
        var bob = await _hq.Site.SignInAsync("bob");
        await _hq.Site.Groups.EnsurePersonalVaultAsync(bob);
        await _hq.NameAsync("2", "cat"); // who has nothing here
        await using var db = _hq.Site.Db.CreateDbContext();
        var links = await db.SignInLinks.ToDictionaryAsync(l => l.Username, l => l.Id);

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.RemoveAsync(bob, links["bob"]));
        await _hq.Links.RemoveAsync(Root, links["bob"]);
        await _hq.Links.RemoveAsync(Root, links["cat"]);

        Assert.False(await _hq.Local.IsLiveAsync(bob));
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _hq.Links.RemoveAsync(Root, links["bob"]));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "bob")); // a site admin has to link them now
        Assert.Equal("cat", await _hq.NameAsync("3", "cat"));
        Assert.Equal("cat2", await _hq.NameAsync("2", "cat2")); // the same row again, for a new name
        Assert.Equal(2, await db.AuditEvents.CountAsync(e => e.Action == AuditActions.SignInLinkRemove && e.Username == "root"));
    }

    [Fact]
    public async Task Signing_in_again_writes_nothing_unless_the_name_changed()
    {
        await _hq.ArriveAsync("1", "ann", "Ann Smith");
        var before = await _hq.DumpAsync();
        _clock.Advance(TimeSpan.FromDays(1));

        await _hq.ArriveAsync("1", "ann", " Ann Smith ");
        Assert.Equal(before, await _hq.DumpAsync());

        await _hq.ArriveAsync("1", "ann", "Ann " + new string('x', 200));
        await using var db = _hq.Site.Db.CreateDbContext();
        Assert.Equal(100, (await db.SignInProfiles.SingleAsync()).DisplayName.Length);
        Assert.Equal(1, (await db.SignInLinks.SingleAsync()).OriginSeq);

        await _hq.ArriveAsync("1", "ann", new string('x', 99) + "\U0001F511"); // cut before a character of two halves
        Assert.Equal(new string('x', 99), (await db.SignInProfiles.AsNoTracking().SingleAsync()).DisplayName);
    }

    // ---- beside local accounts ----

    [Fact]
    public async Task No_local_account_can_be_made_with_the_name_of_someone_linked()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.NameAsync("1", "ann");

        var refused = await Assert.ThrowsAsync<VaultValidationException>(
            () => _hq.Local.Accounts.CreateAsync(ada, "ann", "", false, confirmNameInUse: true));
        Assert.Contains("single sign-on", refused.Message);
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("2", "ada"));
    }

    [Fact]
    public async Task A_link_and_an_account_made_at_two_sites_block_each_other_until_one_is_removed()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "ann");
        var ann = (await _hq.Local.TrySignInAsync("ann"))!;
        await _branch.NameAsync("1", "ann");

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));
        Assert.Equal(LinkRefusal.Clash, await _branch.RefusalAsync("1", "ann"));
        Assert.Null(await _hq.Local.TrySignInAsync("ann"));
        await _hq.Local.Sessions.EndOutdatedAsync();
        Assert.False(await _hq.Local.IsLiveAsync(ann));
        Assert.True(await _hq.Local.IsLiveAsync(ada));
        var listed = (await _hq.Local.Accounts.GetAccountsAsync(ada)).Single(a => a.Username == "ann");
        Assert.True(listed.Clashes);

        await _hq.Local.Accounts.RemoveAsync(ada, listed.Id);
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task Recovery_from_the_server_works_for_an_account_that_a_link_blocks()
    {
        await _hq.Local.SetUpAsync();
        await _branch.NameAsync("1", "ada");
        await SyncAsync(_hq, _branch);
        Assert.Null(await _hq.Local.TrySignInAsync("ada"));

        await _hq.Local.Accounts.RecoverAsync("ada", "another fine long one", default);

        Assert.NotNull(await _hq.Local.TrySignInAsync("ada", "another fine long one"));
        Assert.Contains("unlinked from single sign-on", (await _hq.Local.AuditAsync()).Single(e => e.Action == AuditActions.AccountRecover).Detail);
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "ada"));
    }

    // ---- between sites ----

    [Fact]
    public async Task Links_arrive_whole_and_a_name_taken_at_one_site_is_taken_at_all()
    {
        await _hq.ArriveAsync("1", "ann", "Ann Smith");

        await _branch.Site.PullFromAsync(_hq.Site, viaJson: true);

        Assert.Equal(2, (await _branch.DumpAsync()).Count);
        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
        Assert.Equal(LinkRefusal.NameInUse, await _branch.RefusalAsync("2", "ann"));
        Assert.Equal("ann", await _branch.NameAsync("1", "renamed"));
        Assert.Equal(0, (await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync())).RowCount);
        // Nor is a site sent what it wrote itself.
        Assert.Empty((await _branch.Site.Engine.BuildResponseAsync(await _hq.Site.Engine.BuildRequestAsync())).SignInLinks);
    }

    [Fact]
    public async Task The_same_person_at_two_sites_is_one_link()
    {
        await _hq.NameAsync("1", "ann");
        await _branch.NameAsync("1", "ann");

        await SyncAsync(_hq, _branch);

        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
        Assert.Equal(2, (await _hq.DumpAsync()).Count);
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
        Assert.Equal("ann", await _branch.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task Two_people_linked_to_one_name_at_two_sites_are_both_blocked_until_one_is_removed()
    {
        await _hq.NameAsync("1", "sam");
        await _branch.NameAsync("2", "sam");

        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("1", "sam"));
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("2", "sam"));
        }
        await _hq.Links.RemoveAsync(Root, SignInLink.IdFor(Provider, "2"));
        await SyncAsync(_hq, _branch);
        Assert.Equal("sam", await _branch.NameAsync("1", "sam"));
        Assert.Equal(LinkRefusal.NameInUse, await _branch.RefusalAsync("2", "sam"));
    }

    [Fact]
    public async Task A_link_stays_removed_when_a_new_display_name_arrives_later_from_elsewhere()
    {
        await _hq.ArriveAsync("1", "ann", "Ann Smith");
        await _branch.Site.PullFromAsync(_hq.Site);
        await _hq.Links.RemoveAsync(Root, SignInLink.IdFor(Provider, "1"));
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.ArriveAsync("1", "ann", "Ann Jones");

        await SyncAsync(_hq, _branch);

        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
        await using var db = _branch.Site.Db.CreateDbContext();
        Assert.True((await db.SignInLinks.SingleAsync()).IsDeleted);
    }

    /// <summary>A pull as a site on 0.10 makes it: it knows accounts, but no later stream, and drops what it does not know.</summary>
    private static async Task<PullResponse> PullAsVersion010Async(LinkSite old, LinkSite source)
    {
        var request = await old.Site.Engine.BuildRequestAsync();
        request.Streams.Clear();
        var response = await source.Site.Engine.BuildResponseAsync(request);
        await old.Site.Engine.ApplyAsync(response);
        return response;
    }

    [Fact]
    public async Task Links_reach_a_site_through_one_that_was_upgraded_later()
    {
        using var middle = new LinkSite("middle", _clock);
        await _hq.NameAsync("1", "ann");
        await _hq.Local.SetUpAsync(); // written after the link, so both marks of the old version pass it
        var response = await PullAsVersion010Async(middle, _hq);
        Assert.NotEmpty(response.Accounts);
        Assert.Empty(response.SignInLinks);
        Assert.Contains("links", response.Streams);
        await _branch.Site.PullFromAsync(middle.Site);
        Assert.Empty(await _branch.DumpAsync());

        await middle.Site.PullFromAsync(_hq.Site); // upgraded
        await _branch.Site.PullFromAsync(middle.Site);

        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
        Assert.Equal(2, (await _branch.DumpAsync()).Count);
    }

    [Fact]
    public async Task More_links_than_fit_one_batch_all_arrive()
    {
        for (var i = 0; i < 70; i++) // 140 rows; a test site's batch is 100
        {
            await _hq.NameAsync($"{i}", $"user{i}");
        }
        Assert.True((await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync())).HasMore);

        await _branch.Site.PullFromAsync(_hq.Site);

        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
    }

    [Fact]
    public async Task A_site_rebuilt_from_nothing_gets_its_links_back_and_never_reuses_their_numbers()
    {
        await _hq.NameAsync("1", "ann");
        await _hq.EditAsync(async db => db.AuditEvents.RemoveRange(await db.AuditEvents.ToListAsync())); // its number would do instead
        await _branch.Site.PullFromAsync(_hq.Site);

        using var rebuilt = new LinkSite("hq", _clock);
        await PullAsVersion010Async(rebuilt, _branch); // first from a peer that passes on everything but links
        await rebuilt.Site.PullFromAsync(_branch.Site);
        Assert.Equal(await _branch.DumpAsync(), await rebuilt.DumpAsync());

        await rebuilt.NameAsync("2", "bob");
        await _branch.Site.PullFromAsync(rebuilt.Site);
        Assert.Equal(4, (await _branch.DumpAsync()).Count);
        Assert.Equal(await rebuilt.DumpAsync(), await _branch.DumpAsync());
    }

    [Fact]
    public async Task A_link_dated_far_in_the_future_is_refused()
    {
        await _hq.NameAsync("1", "ann");
        var response = await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync());
        response.SignInLinks[0].UpdatedAtUtc = DateTime.UtcNow.AddDays(1);

        await Assert.ThrowsAsync<InvalidOperationException>(() => _branch.Site.Engine.ApplyAsync(response));
        Assert.Empty(await _branch.DumpAsync());
    }

    [Fact]
    public async Task Nobody_new_is_linked_while_a_site_is_older_but_everybody_else_goes_on()
    {
        await _hq.NameAsync("1", "ann");
        _hq.Local.Tracker.NoteSite("branch", knowsAccounts: true, knowsLinks: false);

        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
        var outcome = await _hq.ArriveAsync("2", "bob");
        Assert.Equal(LinkRefusal.OlderSite, outcome.Refusal);
        Assert.Equal([new BlockingSite("branch", IsOlder: true)], outcome.Sites);
        Assert.Empty(await _hq.Local.Accounts.GetBlockingSitesAsync()); // local accounts are fine there

        _hq.Local.Tracker.NoteSite("branch", knowsAccounts: true, knowsLinks: true);
        Assert.Equal("bob", await _hq.NameAsync("2", "bob"));
    }

    [Fact]
    public async Task A_peer_that_is_down_counts_as_it_was_last_seen()
    {
        _hq.Local.Replication.Peers.Add(new ReplicationOptions.Peer { Name = "branch", Url = "http://branch" });
        Assert.Equal([new BlockingSite("branch", IsOlder: false)], (await _hq.ArriveAsync("1", "ann")).Sites);

        await _hq.Site.Engine.RememberPeerAsync("branch", knowsAccounts: true, knowsLinks: false);
        Assert.Equal([new BlockingSite("branch", IsOlder: true)], (await _hq.ArriveAsync("1", "ann")).Sites);

        await _hq.Site.Engine.RememberPeerAsync("branch", knowsAccounts: true, knowsLinks: true);
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task Every_replicated_table_is_sent_and_counted()
    {
        // One that is left out of ReplicatedTables would never reach another site, and nothing would say so.
        await using var db = _hq.Site.Db.CreateDbContext();
        var written = db.Model.GetEntityTypes().Select(t => t.ClrType).Where(t => t.IsAssignableTo(typeof(IReplicatedRow))).ToList();
        var response = new PullResponse();
        var lists = typeof(PullResponse).GetProperties().Where(p => typeof(System.Collections.IList).IsAssignableFrom(p.PropertyType))
            .ToDictionary(p => p.PropertyType.GetGenericArguments()[0], p => (System.Collections.IList)p.GetValue(response)!);

        foreach (var type in written)
        {
            var before = response.RowCount;
            lists[type].Add(Activator.CreateInstance(type)!);
            Assert.True(response.RowCount == before + 1, $"{type.Name} is not counted");
        }
    }

    [Fact]
    public async Task A_0_10_database_can_be_migrated()
    {
        var path = Path.Combine(Path.GetTempPath(), $"harpo-links-{Guid.NewGuid():N}.db");
        var options = new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite($"Data Source={path};Pooling=False").Options;
        try
        {
            await using var db = new TestDbFactory(options, _clock, "hq").CreateDbContext();
            await db.GetService<IMigrator>().MigrateAsync("AddRecoveryCodesAndRemovals");
            await db.GetService<IMigrator>().MigrateAsync();

            db.SignInLinks.Add(new SignInLink { Id = SignInLink.IdFor(Provider, "1"), Provider = Provider, Subject = "1", Username = "ann" });
            db.SignInProfiles.Add(new SignInProfile { Id = SignInLink.IdFor(Provider, "1") });
            db.StreamCursors.Add(new StreamCursor { Stream = "links", OriginSiteId = "branch", LastSeq = 4 });
            await db.SaveChangesAsync();
            Assert.False(db.Database.HasPendingModelChanges());
        }
        finally
        {
            foreach (var file in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + "*"))
            {
                File.Delete(file);
            }
        }
    }
}
