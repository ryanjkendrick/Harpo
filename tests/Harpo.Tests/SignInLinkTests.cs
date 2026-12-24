using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>A site admin who reads the question, if there is one, and says yes to it.</summary>
internal static class ConfirmingAdmin
{
    public static Task KeepAsync(this SignInLinkService links, UserContext admin, Guid linkId, bool confirmed) =>
        YesAsync(confirmed, question => links.KeepAsync(admin, linkId, question));

    public static Task LinkAsync(this SignInLinkService links, UserContext admin, Guid refusedId, string username, bool confirmed) =>
        YesAsync(confirmed, question => links.LinkAsync(admin, refusedId, username, question));

    public static Task MoveAsync(this SignInLinkService links, UserContext admin, Guid linkId, string username, bool confirmed) =>
        YesAsync(confirmed, question => links.MoveAsync(admin, linkId, username, question));

    private static async Task YesAsync(bool confirmed, Func<string?, Task> change)
    {
        try
        {
            await change(null);
        }
        catch (LinkQuestionException question) when (confirmed)
        {
            await change(question.Answer);
        }
    }

    /// <summary>What to say to go on with exactly what was asked.</summary>
    public static async Task<string> AnswerAsync(Func<Task> change) => (await Assert.ThrowsAsync<LinkQuestionException>(change)).Answer;

    /// <summary>What the admin is asked; "" if it is done without a question.</summary>
    public static async Task<string> QuestionAsync(Func<Task> change)
    {
        try
        {
            await change();
            return "";
        }
        catch (NameInUseException question)
        {
            return question.Message;
        }
    }
}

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

        /// <param name="admins">Auth:Oidc:AdminUsers.</param>
        public LinkSite(string siteId, ManualTime clock, string admins = "")
        {
            Local = new LocalSite(siteId, clock);
            Links = new SignInLinkService(Site.Db, Local.Sessions, Site.Audit, Local.Tracker, Options.Create(Local.Replication), clock,
                new OidcOptions { AdminUsers = admins });
        }

        public SessionService ProviderSessions => Local.SessionsWith(new NoPasswords(), Local.Methods with { Provider = true });

        /// <summary>As at a site people sign in to through the provider.</summary>
        public async Task<UserContext> SignInAsync(string subject, string username)
        {
            var link = await ArriveAsync(subject, username);
            var result = new AuthResult(link.Username, link.Username, false, LinkId: link.LinkId);
            var sessions = ProviderSessions;
            return UserContext.FromPrincipal(HarpoClaims.CreatePrincipal(result, await sessions.CreateAsync(result)));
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
            return (await db.SignInLinks.ToListAsync()).Cast<IReplicatedRow>()
                .Concat(await db.SignInLinkStates.ToListAsync()).Concat(await db.SignInProfiles.ToListAsync())
                .Concat(await db.LinkNotices.ToListAsync()).Concat(await db.GroupMembers.Where(m => m.LinkId != null).ToListAsync())
                .Select(r => r.GetType().Name + System.Text.Json.JsonSerializer.Serialize(r, r.GetType())).Order().ToList();
        }

        public void Dispose() => Local.Dispose();
    }

    private static Guid IdOf(string subject, string username) => SignInLink.IdFor(Provider, subject, username);

    /// <summary>The names of the passwords a username opens: what it is all about.</summary>
    private static async Task<List<string>> SeesAsync(LinkSite site, string username)
    {
        var user = TestSite.User(username);
        var names = new List<string>();
        foreach (var group in await site.Site.Groups.GetMyGroupsAsync(user))
        {
            names.AddRange((await site.Site.Vault.GetEntriesAsync(user, group.Group.Id)).Select(e => e.Entry.Name));
        }
        return names.Order().ToList();
    }

    /// <summary>Whoever the site would sign in under the name: the person with the link, if there is one, or else somebody with a password.</summary>
    private static async Task<UserContext> PersonAsync(LinkSite site, string username)
    {
        await using var db = site.Site.Db.CreateDbContext();
        var links = await db.LiveSignInLinks.Where(l => l.Username == username).Select(l => (Guid?)l.Id).ToListAsync();
        return TestSite.User(username) with { LinkId = links.Min() };
    }

    private static async Task StoreInVaultAsync(LinkSite site, string username, string name)
    {
        var user = await PersonAsync(site, username);
        var vault = await site.Site.Groups.EnsurePersonalVaultAsync(user);
        await site.Site.Vault.CreateEntryAsync(user, vault.Id, name, "", "", "", "", "pw");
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

        Assert.Equal(new LinkOutcome("sam@a.example", IsNew: true, LinkId: IdOf("1", "sam@a.example")), first);
        Assert.Equal(new LinkOutcome("sam@a.example", LinkId: IdOf("1", "sam@a.example")), await _hq.ArriveAsync("1", "Sam@A.example", "Sam A"));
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
        await _hq.Site.Groups.EnsurePersonalVaultAsync(await PersonAsync(_hq, "ann"));

        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task Removing_a_link_ends_the_sessions_and_keeps_the_name_from_everybody()
    {
        await _hq.NameAsync("1", "bob");
        var bob = await _hq.SignInAsync("1", "bob");
        await _hq.NameAsync("2", "cat"); // who has nothing here

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.RemoveAsync(bob, IdOf("1", "bob")));
        Assert.True(await _hq.Local.IsLiveAsync(bob));
        await _hq.Links.RemoveAsync(Root, IdOf("1", "bob"));
        await _hq.Links.RemoveAsync(Root, IdOf("2", "cat"));

        Assert.False(await _hq.Local.IsLiveAsync(bob));
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _hq.Links.RemoveAsync(Root, IdOf("1", "bob")));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "bob")); // that person included
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("3", "cat"));
        Assert.Equal("cat2", await _hq.NameAsync("2", "cat2"));
        await using var db = _hq.Site.Db.CreateDbContext();
        var removal = await db.AuditEvents.FirstAsync(e => e.Action == AuditActions.SignInLinkRemove);
        Assert.Equal(("root", "bob"), (removal.Username, removal.Target));
        Assert.StartsWith($"from 1 at {Provider}", removal.Detail);
    }

    [Fact]
    public async Task What_a_removed_person_was_added_to_in_advance_does_not_go_to_the_next_one()
    {
        var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");
        await _hq.Site.Vault.CreateEntryAsync(Root, group.Id, "ops secret", "", "", "", "", "pw");
        _hq.Site.Directory.Unavailable = true; // so the membership is as typed
        await _hq.Site.Groups.AddMemberAsync(Root, group.Id, "cat", "", GroupRole.Member);
        Assert.Equal("cat", await _hq.NameAsync("1", "cat"));
        Assert.Equal(["ops secret"], await SeesAsync(_hq, "cat"));

        await _hq.Links.RemoveAsync(Root, IdOf("1", "cat"));

        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("2", "cat"));
    }

    [Fact]
    public async Task A_site_admin_can_give_a_removed_name_back_with_what_belongs_to_it()
    {
        await _hq.NameAsync("1", "bob");
        await StoreInVaultAsync(_hq, "bob", "his");
        await _hq.Links.RemoveAsync(Root, IdOf("1", "bob"));

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.KeepAsync(TestSite.User("bob"), IdOf("1", "bob"), confirmed: true));
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _hq.Links.KeepAsync(Root, Guid.NewGuid(), confirmed: true));
        await _hq.Links.KeepAsync(Root, IdOf("1", "bob"), confirmed: true);

        Assert.Equal("bob", await _hq.NameAsync("1", "whatever"));
        Assert.Equal(["his"], await SeesAsync(_hq, "bob"));
    }

    [Fact]
    public async Task Signing_in_again_writes_nothing_unless_the_name_changed()
    {
        await _hq.ArriveAsync("1", "ann", "Ann Smith");
        var before = await _hq.DumpAsync();
        _clock.Advance(TimeSpan.FromHours(23));

        await _hq.ArriveAsync("1", "ann", " Ann Smith ");
        Assert.Equal(before, await _hq.DumpAsync());

        _clock.Advance(TimeSpan.FromHours(1)); // the list says when they last signed in, to a day
        await _hq.ArriveAsync("1", "ann", "Ann Smith");
        Assert.NotEqual(before, await _hq.DumpAsync());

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

        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));
        Assert.NotNull(await _hq.Local.TrySignInAsync("ann"));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "ann"));
    }

    [Fact]
    public async Task Removing_the_account_instead_does_not_yet_give_its_vault_to_the_person_with_the_link()
    {
        var ada = await _hq.Local.SetUpAsync();
        var id = await _hq.Local.AddAsync(ada, "ann");
        await StoreInVaultAsync(_hq, "ann", "of the account");
        await _branch.NameAsync("1", "ann");
        await SyncAsync(_hq, _branch);
        var asked = await Assert.ThrowsAsync<NameInUseException>(() => _hq.Local.Accounts.RemoveAsync(ada, id));
        Assert.Contains("1 password", asked.Message);
        Assert.Contains("single sign-on", asked.Message);

        await _hq.Local.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));

        await _hq.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true); // now somebody has said so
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
        // A site gets back what it wrote itself, but once: see OwnRows.
        await _hq.Site.PullFromAsync(_branch.Site);
        Assert.Equal(0, (await _branch.Site.Engine.BuildResponseAsync(await _hq.Site.Engine.BuildRequestAsync("branch"))).RowCount);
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
    public async Task Someone_who_used_two_sites_before_they_synced_has_one_vault_and_one_name()
    {
        await _hq.NameAsync("1", "ann");
        await StoreInVaultAsync(_hq, "ann", "at hq");
        await _hq.Site.Groups.CreateGroupAsync(TestSite.User("ann"), "hers", "");
        _clock.Advance(TimeSpan.FromHours(1));
        await _branch.NameAsync("1", "ann");
        await StoreInVaultAsync(_branch, "ann", "at branch");

        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Equal("ann", await site.NameAsync("1", "ann"));
            Assert.Equal(["at branch", "at hq"], await SeesAsync(site, "ann"));
            await using var db = site.Site.Db.CreateDbContext();
            Assert.Equal(1, await db.Groups.CountAsync(g => g.OwnerUsername == "ann"));
        }
    }

    [Fact]
    public async Task Two_people_linked_to_one_name_at_two_sites_are_both_blocked_until_a_site_admin_says_whose_it_is()
    {
        await _hq.NameAsync("1", "sam");
        await StoreInVaultAsync(_hq, "sam", "of 1");
        await _branch.NameAsync("2", "sam");
        await StoreInVaultAsync(_branch, "sam", "of 2");

        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("1", "sam"));
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("2", "sam"));
            await using var db = site.Site.Db.CreateDbContext();
            Assert.Equal(2, await db.Groups.CountAsync(g => g.OwnerUsername == "sam")); // not merged into one
        }
        await _hq.Links.RemoveAsync(Root, IdOf("2", "sam"));
        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "sam")); // the other one's vault is still there
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true);
        await SyncAsync(_hq, _branch);
        Assert.Equal("sam", await _branch.NameAsync("1", "sam"));
        Assert.Equal(LinkRefusal.NameInUse, await _branch.RefusalAsync("2", "sam"));
        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
    }

    [Fact]
    public async Task Keeping_one_of_two_links_removes_the_other_and_ends_the_sessions()
    {
        var someone = await _hq.SignInAsync("1", "bob");
        await _branch.NameAsync("2", "bob");
        await SyncAsync(_hq, _branch);
        Assert.True(await _hq.Local.IsLiveAsync(someone)); // nothing has looked yet

        await _hq.Links.KeepAsync(Root, IdOf("2", "bob"), confirmed: true);

        Assert.False(await _hq.Local.IsLiveAsync(someone));
        Assert.Equal("bob", await _hq.NameAsync("2", "bob"));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "bob"));
        await using var db = _hq.Site.Db.CreateDbContext();
        var kept = await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.SignInLinkKeep);
        Assert.StartsWith($"for 2 at {Provider}", kept.Detail);
        Assert.Contains($"removed 'bob' for 1 at {Provider}", kept.Detail);
    }

    [Fact]
    public async Task Even_a_confirmed_name_is_blocked_when_someone_else_got_it_at_another_site()
    {
        await _hq.NameAsync("1", "sam");
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true);
        await _branch.NameAsync("2", "sam");
        await StoreInVaultAsync(_branch, "sam", "of 2");

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "sam")); // or 1 would open what 2 stored
        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("2", "sam"));
    }

    [Fact]
    public async Task One_person_with_two_names_from_two_sites_is_blocked_and_gets_nobodys_passwords()
    {
        await _hq.NameAsync("1", "ann.smith");
        await StoreInVaultAsync(_hq, "ann.smith", "hers");
        await _hq.NameAsync("3", "ann.jones");
        await StoreInVaultAsync(_hq, "ann.jones", "of another person");
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.NameAsync("1", "ann.jones"); // renamed at the provider, and branch knows of neither

        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("1", "ann.jones"));
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("3", "ann.jones"));
        }
        await _hq.Links.KeepAsync(Root, IdOf("1", "ann.smith"), confirmed: true); // which takes the second name from her
        await _hq.Links.KeepAsync(Root, IdOf("3", "ann.jones"), confirmed: true);
        Assert.Equal("ann.smith", await _hq.NameAsync("1", "ann.jones"));
        Assert.Equal("ann.jones", await _hq.NameAsync("3", "ann.jones"));
        Assert.Equal(["hers"], await SeesAsync(_hq, "ann.smith"));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("codes")]
    [InlineData("checked membership")]
    [InlineData("removed account")]
    [InlineData("removed link")]
    public async Task Someone_linked_at_a_site_that_is_behind_is_blocked_once_it_hears_whose_the_name_is(string what)
    {
        var ann = TestSite.User("ann");
        switch (what)
        {
            case "vault": await StoreInVaultAsync(_hq, "ann", "secret"); break;
            case "codes": await _hq.EditAsync(async db => await db.SecondFactors.AddAsync(new SecondFactor { Id = Guid.NewGuid(), Username = "ann", EncryptedSecret = "" + _hq.Site.Crypto.Encrypt("x") })); break;
            case "checked membership":
                var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");
                await _hq.EditAsync(async db => await db.GroupMembers.AddAsync(new GroupMember
                {
                    Id = DeterministicGuid.For(group.Id.ToString("N"), "ann"), GroupId = group.Id, Username = "ann", AddedBy = "root", Verified = true, CreatedAtUtc = _clock.GetUtcNow().UtcDateTime,
                }));
                break;
            case "removed account": await _hq.EditAsync(async db => await db.Accounts.AddAsync(new Account { Id = Guid.NewGuid(), Username = "ann", IsDeleted = true })); break;
            case "removed link": await _hq.NameAsync("7", "ann"); await _hq.Links.RemoveAsync(Root, IdOf("7", "ann")); break;
        }
        _clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("1", "ann"));
        Assert.Equal("ann", await _branch.NameAsync("1", "ann")); // which knows nothing of all that
        await _branch.Site.Groups.EnsurePersonalVaultAsync(ann);
        await _branch.NameAsync("2", "bob");
        await StoreInVaultAsync(_branch, "bob", "his");

        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Equal(LinkRefusal.Clash, await site.RefusalAsync("1", "ann"));
            Assert.Equal("bob", await site.NameAsync("2", "bob")); // whose own vault does not count against him
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Taking_over_the_vault_of_a_user_does_not_let_in_somebody_else_with_the_name(bool beforeTheSync)
    {
        var ann = TestSite.User("ann"); // from the directory, without a link
        await StoreInVaultAsync(_hq, "ann", "secret");
        await _hq.Site.Groups.CreateGroupAsync(ann, "hers", "");
        var vault = await _hq.Site.Groups.EnsurePersonalVaultAsync(ann);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.NameAsync("1", "ann");
        if (!beforeTheSync)
        {
            await SyncAsync(_hq, _branch);
        }
        await _hq.Site.Groups.TakeOverPersonalVaultAsync(Root, vault.Id, "Ann's old vault");
        if (beforeTheSync)
        {
            Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("2", "ann"));
        }

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));
        Assert.Equal(LinkRefusal.Clash, await _branch.RefusalAsync("1", "ann"));
        await _hq.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true);
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Either_a_vault_taken_over_or_a_group_they_made_shows_that_somebody_was_here(bool vaultIsLeft)
    {
        var ann = TestSite.User("ann"); // from the directory, without a link
        var vault = await _hq.Site.Groups.EnsurePersonalVaultAsync(ann);
        if (!vaultIsLeft)
        {
            await _hq.Site.Groups.CreateGroupAsync(ann, "hers", "");
        }
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.NameAsync("1", "ann");
        await _hq.Site.Groups.TakeOverPersonalVaultAsync(Root, vault.Id, "Ann's old vault");
        await _hq.EditAsync(async db =>
        {
            db.GroupMembers.RemoveRange(await db.GroupMembers.Where(m => m.GroupId == vault.Id && m.Username == "ann").ToListAsync());
            (await db.Groups.SingleAsync(g => g.Id == vault.Id)).IsPurged = !vaultIsLeft;
        });

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));
        Assert.Equal(LinkRefusal.Clash, await _branch.RefusalAsync("1", "ann"));
    }

    [Fact]
    public async Task Removing_another_link_does_not_give_its_things_to_somebody_confirmed_earlier()
    {
        await _hq.NameAsync("1", "sam");
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true);
        await _branch.NameAsync("2", "sam");
        await StoreInVaultAsync(_branch, "sam", "of 2");
        await SyncAsync(_hq, _branch);
        _clock.Advance(TimeSpan.FromMinutes(1));

        await _hq.Links.RemoveAsync(Root, IdOf("2", "sam"));

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "sam"));
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true); // now somebody has said so
        Assert.Equal("sam", await _hq.NameAsync("1", "sam"));
    }

    [Fact]
    public async Task Nor_does_removing_an_account_that_was_made_at_another_site()
    {
        var ada = await _branch.Local.SetUpAsync();
        await _hq.NameAsync("1", "ann");
        await _hq.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true);
        var id = await _branch.Local.AddAsync(ada, "ann");
        await StoreInVaultAsync(_branch, "ann", "of the account");
        await SyncAsync(_hq, _branch);
        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann")); // confirmed or not

        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.Local.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));
        await _hq.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true);
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
    }

    [Fact]
    public async Task What_somebody_joined_at_one_site_does_not_count_against_them_after_they_used_another()
    {
        using var third = new LinkSite("third", _clock);
        await _hq.NameAsync("1", "bob");
        _clock.Advance(TimeSpan.FromMinutes(1));
        var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");
        await _hq.Site.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Member); // checked
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.NameAsync("1", "bob"); // before the sites synced, so the link is made again
        await third.Site.PullFromAsync(_branch.Site);

        await SyncAsync(_hq, _branch);
        await SyncAsync(_branch, third);
        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch, third })
        {
            Assert.Equal("bob", await site.NameAsync("1", "bob"));
            Assert.Equal(await _hq.DumpAsync(), await site.DumpAsync());
        }
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task A_decision_covers_only_the_people_its_site_knew_of_whatever_the_clocks_say(bool account, bool removedBeforeTheDecision)
    {
        var ahead = new ManualTime();
        ahead.Advance(TimeSpan.FromMinutes(3));
        using var hq = new LinkSite("hq", ahead);
        await hq.NameAsync("1", "ann");
        var ada = await _branch.Local.SetUpAsync();
        var other = Guid.Empty;
        if (account)
        {
            other = await _branch.Local.AddAsync(ada, "ann");
        }
        else
        {
            await _branch.NameAsync("2", "ann");
        }
        await StoreInVaultAsync(_branch, "ann", "of the other");
        if (removedBeforeTheDecision)
        {
            if (account)
            {
                await _branch.Local.Accounts.SetDisabledAsync(ada, other, true);
            }
            await RemoveOtherAsync();
        }
        await hq.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true); // has heard of nobody else
        await SyncAsync(hq, _branch);
        if (!removedBeforeTheDecision)
        {
            Assert.Equal(LinkRefusal.Clash, await hq.RefusalAsync("1", "ann"));
            await RemoveOtherAsync(); // earlier than the decision, by this clock
            await SyncAsync(hq, _branch);
        }

        Assert.Equal(LinkRefusal.Clash, await hq.RefusalAsync("1", "ann"));
        Assert.Equal(LinkRefusal.Clash, await _branch.RefusalAsync("1", "ann"));
        await _branch.Links.KeepAsync(Root, IdOf("1", "ann"), confirmed: true); // now somebody has said so
        await SyncAsync(hq, _branch);
        Assert.Equal("ann", await hq.NameAsync("1", "ann"));
        Assert.Equal("ann", await _branch.NameAsync("1", "ann"));

        Task RemoveOtherAsync() => account
            ? _branch.Local.Accounts.RemoveAsync(ada, other, confirmBelongings: true) : _branch.Links.RemoveAsync(Root, IdOf("2", "ann"));
    }

    [Fact]
    public async Task Whoever_got_the_name_back_and_lost_it_again_is_not_covered_by_an_earlier_decision()
    {
        using var third = new LinkSite("third", _clock);
        await _hq.NameAsync("2", "sam");
        await third.NameAsync("1", "sam");
        await _hq.Links.RemoveAsync(Root, IdOf("2", "sam"));
        await SyncAsync(_hq, _branch);
        await SyncAsync(_hq, third);
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true); // knows that 2 was removed
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.Links.KeepAsync(Root, IdOf("2", "sam"), confirmed: true); // knows nothing of 1
        await _branch.NameAsync("2", "sam");
        await StoreInVaultAsync(_branch, "sam", "of 2");
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.Links.RemoveAsync(Root, IdOf("2", "sam"));

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "sam"));
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true);
        Assert.Equal("sam", await _hq.NameAsync("1", "sam"));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("group")]
    public async Task Somebody_new_is_not_blocked_at_the_next_site_because_its_clock_is_behind(string makes)
    {
        var ahead = new ManualTime();
        ahead.Advance(TimeSpan.FromMinutes(3));
        using var hq = new LinkSite("hq", ahead);
        await hq.NameAsync("1", "bob");
        await SyncAsync(hq, _branch);
        Assert.Equal("bob", await _branch.NameAsync("1", "bob"));
        if (makes == "vault")
        {
            await _branch.Site.Groups.EnsurePersonalVaultAsync(await PersonAsync(_branch, "bob"));
        }
        else
        {
            await _branch.Site.Groups.CreateGroupAsync(TestSite.User("bob"), "his", "");
        }

        await SyncAsync(hq, _branch);

        Assert.Equal("bob", await hq.NameAsync("1", "bob"));
        Assert.Equal("bob", await _branch.NameAsync("1", "bob"));
    }

    [Fact]
    public async Task A_vault_that_was_purged_still_shows_that_somebody_was_here()
    {
        await _branch.NameAsync("1", "ann");
        _clock.Advance(TimeSpan.FromMinutes(1));
        var ann = TestSite.User("ann"); // from the directory at hq, which has not heard of the link
        var vault = await _hq.Site.Groups.EnsurePersonalVaultAsync(ann);
        var group = await _hq.Site.Groups.CreateGroupAsync(ann, "hers", "");
        await _hq.Site.Vault.CreateEntryAsync(ann, group.Id, "bank", "", "", "", "", "pw");
        await _hq.Site.Groups.TakeOverPersonalVaultAsync(Root, vault.Id, "Ann's old vault");
        await _hq.Site.Groups.DeleteGroupAsync(Root, vault.Id);
        await _hq.Site.Purge.PurgeGroupAsync(Root, vault.Id);

        await SyncAsync(_hq, _branch);

        Assert.Equal(LinkRefusal.Clash, await _branch.RefusalAsync("1", "ann"));
    }

    [Fact]
    public async Task Keeping_one_of_two_names_of_a_person_ends_the_sessions_under_the_other()
    {
        var other = await _hq.SignInAsync("1", "carol");
        await _branch.NameAsync("1", "bob");
        await SyncAsync(_hq, _branch);
        Assert.True(await _hq.Local.IsLiveAsync(other));

        await _hq.Links.KeepAsync(Root, IdOf("1", "bob"), confirmed: true);

        Assert.False(await _hq.Local.IsLiveAsync(other));
    }

    [Fact]
    public async Task What_somebody_joins_after_their_link_was_made_does_not_block_them()
    {
        await _hq.NameAsync("1", "bob");
        _clock.Advance(TimeSpan.FromMinutes(1));
        var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");
        await _hq.Site.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Member); // checked: the test directory has a bob
        await _hq.Site.Groups.CreateGroupAsync(TestSite.User("bob"), "his", "");
        var vault = await _hq.Site.Groups.EnsurePersonalVaultAsync(await PersonAsync(_hq, "bob"));
        await _hq.Site.Groups.TakeOverPersonalVaultAsync(Root, vault.Id, "Bob's old vault");
        await StoreInVaultAsync(_hq, "bob", "in his second vault");

        Assert.Equal("bob", await _hq.NameAsync("1", "bob"));
        await using var db = _hq.Site.Db.CreateDbContext();
        Assert.True((await db.GroupMembers.SingleAsync(m => m.GroupId == group.Id && m.Username == "bob")).Verified);
    }

    [Fact]
    public async Task A_removed_link_stays_removed_whatever_a_site_that_has_not_heard_does()
    {
        await _hq.ArriveAsync("1", "ann", "Ann Smith");
        await _branch.Site.PullFromAsync(_hq.Site);
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));
        using var third = new LinkSite("third", _clock);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.ArriveAsync("1", "ann", "Ann Jones"); // knows the link, not the removal
        await third.ArriveAsync("1", "ann", "Ann Jones"); // knows neither, and makes it again

        await SyncAsync(_hq, _branch);
        await SyncAsync(_hq, third);
        await SyncAsync(_hq, _branch);

        foreach (var site in new[] { _hq, _branch, third })
        {
            Assert.Equal(LinkRefusal.NameInUse, await site.RefusalAsync("1", "ann"));
            Assert.Equal(await _hq.DumpAsync(), await site.DumpAsync());
        }
    }

    [Fact]
    public async Task The_later_of_two_decisions_about_a_link_counts_at_every_site()
    {
        await _hq.NameAsync("1", "ann");
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));
        await _branch.Site.PullFromAsync(_hq.Site);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.Links.KeepAsync(TestSite.User("ada", siteAdmin: true), IdOf("1", "ann"), confirmed: true);

        await SyncAsync(_hq, _branch);

        Assert.Equal(await _branch.DumpAsync(), await _hq.DumpAsync());
        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
        await using var db = _hq.Site.Db.CreateDbContext();
        var state = await db.SignInLinkStates.SingleAsync();
        Assert.Equal(("ada", _clock.GetUtcNow().UtcDateTime), (state.DecidedBy, state.DecidedAtUtc));
    }

    [Fact]
    public async Task A_removal_that_arrives_before_its_link_counts()
    {
        await _branch.EditAsync(async db => await db.SignInLinkStates.AddAsync(new SignInLinkState { Id = IdOf("1", "ann"), IsRemoved = true, DecidedBy = "root" }));

        Assert.Equal(LinkRefusal.NameInUse, await _branch.RefusalAsync("1", "ann"));
        Assert.Equal("bob", await _branch.NameAsync("1", "bob"));
    }

    [Fact]
    public async Task A_batch_that_arrives_twice_does_not_turn_the_marks_back()
    {
        await _hq.NameAsync("1", "ann");
        var early = await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync());
        await _hq.NameAsync("2", "bob");
        await _branch.Site.PullFromAsync(_hq.Site);
        var marks = (await _branch.Site.Engine.GetStreamVectorsAsync())["links"]["hq"];

        await _branch.Site.Engine.ApplyAsync(early);

        Assert.Equal(marks, (await _branch.Site.Engine.GetStreamVectorsAsync())["links"]["hq"]);
        Assert.Equal(await _hq.DumpAsync(), await _branch.DumpAsync());
    }

    // By default those that notice when one of the rules is taken out.
    public static TheoryData<int> Seeds() => Environment.GetEnvironmentVariable("HARPO_SEEDS") is { } count
        ? [.. Enumerable.Range(int.Parse(Environment.GetEnvironmentVariable("HARPO_SEED") ?? "1"), int.Parse(count))]
        : [4, 6, 7, 10, 20, 32, 41, 43];

    /// <summary>
    /// Everything that may happen, in any order, at three sites that sync now and then. Every
    /// password carries the name of who stored it, and nobody may ever see one of another
    /// person, unless a site admin has given them the username at a site that knew of that person.
    /// Set HARPO_SEEDS (and HARPO_SEED, the first) to try many more.
    /// </summary>
    [Theory]
    [MemberData(nameof(Seeds))]
    public async Task Whatever_happens_in_any_order_nobody_sees_the_passwords_of_another_person(int seed)
    {
        var random = new Random(seed);
        var clocks = new[] { new ManualTime(), new ManualTime(), new ManualTime() }; // up to five minutes apart
        Array.ForEach(clocks, c => c.Advance(TimeSpan.FromSeconds(random.Next(300))));
        using LinkSite hq = new("hq", clocks[0]), branch = new("branch", clocks[1]), third = new("third", clocks[2]);
        var sites = new[] { hq, branch, third };
        string[] names = ["ann", "ann", "ann", "bob"], people = ["1", "2", "3"];
        var steps = new List<string>();
        var given = new HashSet<(string Person, string Name, string Other)>(); // by a site admin who could know of the other
        var open = new List<(LinkSite Site, string Person, UserContext User)>(); // sessions nobody has ended
        var admins = new List<UserContext>();
        foreach (var site in sites)
        {
            admins.Add(await site.Local.SetUpAsync($"root.{site.Site.SiteId}"));
        }

        // Somebody from the directory, who used one of the sites before there were links.
        await StoreAsync(sites[random.Next(3)], "ann", "directory");

        for (var step = 0; step < 45; step++)
        {
            var passed = TimeSpan.FromSeconds(random.Next(1, 100));
            Array.ForEach(clocks, c => c.Advance(passed));
            var i = random.Next(3);
            var site = sites[i];
            var name = names[random.Next(names.Length)];
            await using var db = site.Site.Db.CreateDbContext();
            switch (random.Next(20))
            {
                case < 7:
                    var person = people[random.Next(3)];
                    await VisitAsync(site, person, name, store: true);
                    break;
                case < 12:
                    var from = sites[(i + random.Next(1, 3)) % 3];
                    if (await site.Site.PullFromAsync(from.Site))
                    {
                        await site.ProviderSessions.EndOutdatedAsync();
                    }
                    steps.Add($"{site.Site.SiteId} pulls from {from.Site.SiteId}");
                    break;
                case 12:
                    try
                    {
                        var id = await site.Local.AddAsync(admins[i], name);
                        steps.Add($"{site.Site.SiteId} makes account {name}");
                        await StoreAsync(site, name, $"{id:N}");
                    }
                    catch (Exception e) when (e is VaultValidationException or NameInUseException)
                    {
                        steps.Add($"{site.Site.SiteId} refuses an account {name}");
                    }
                    break;
                case 13:
                    if (await db.Accounts.FirstOrDefaultAsync(a => a.Username == name && !a.IsDeleted) is { } account)
                    {
                        await site.Local.Accounts.SetDisabledAsync(admins[i], account.Id, true);
                        await site.Local.Accounts.RemoveAsync(admins[i], account.Id, confirmBelongings: true);
                        steps.Add($"{site.Site.SiteId} removes account {name}");
                    }
                    break;
                case < 16:
                    if (await db.Groups.FirstOrDefaultAsync(g => g.OwnerUsername == name) is { } vault)
                    {
                        await site.Site.Groups.TakeOverPersonalVaultAsync(Root, vault.Id, $"old {name}");
                        steps.Add($"{site.Site.SiteId} takes over a vault of {name}");
                    }
                    break;
                case < 18:
                    if (await db.LiveSignInLinks.OrderBy(l => l.Id).FirstOrDefaultAsync(l => l.Username == name) is { } link)
                    {
                        await site.Links.RemoveAsync(Root, link.Id);
                        steps.Add($"{site.Site.SiteId} removes {link.Subject} = {name}");
                    }
                    break;
                default:
                    if (await db.SignInLinks.OrderBy(l => l.Id).FirstOrDefaultAsync(l => l.Username == name) is { } keep
                        && !await db.Accounts.AnyAsync(a => a.Username == name && !a.IsDeleted))
                    {
                        var removed = !await db.LiveSignInLinks.AnyAsync(l => l.Id == keep.Id);
                        try
                        {
                            await site.Links.KeepAsync(Root, keep.Id, confirmed: true);
                        }
                        catch (VaultValidationException) when (removed)
                        {
                            Assert.True(await db.LiveSignInLinks.AnyAsync(l => l.Username == name && l.Subject != keep.Subject), Log());
                            steps.Add($"{site.Site.SiteId} refuses {name} to {keep.Subject}, as somebody else has it");
                            break;
                        }
                        var others = await db.SignInLinks.Where(l => l.Username == name).Select(l => l.Subject).ToListAsync();
                        others.AddRange((await db.Accounts.Where(a => a.Username == name).Select(a => a.Id).ToListAsync()).Select(id => $"{id:N}"));
                        given.UnionWith(others.Append("directory").Select(other => (keep.Subject, name, other)));
                        steps.Add($"{site.Site.SiteId} gives {name} to {keep.Subject}");
                    }
                    break;
            }
            if (step % 9 == 8)
            {
                for (var round = 0; round < 2; round++)
                {
                    await SyncAsync(hq, branch);
                    await SyncAsync(branch, third);
                    await SyncAsync(hq, third);
                }
                steps.Add("all sync");
                Assert.True((await hq.DumpAsync()).SequenceEqual(await branch.DumpAsync()) && (await hq.DumpAsync()).SequenceEqual(await third.DumpAsync()), Log());
                foreach (var visited in sites)
                {
                    await visited.ProviderSessions.EndOutdatedAsync();
                    foreach (var visitor in people)
                    {
                        await VisitAsync(visited, visitor, names[random.Next(names.Length)], store: false);
                    }
                }
            }

            // Whoever signed in earlier, and has only left the page open.
            foreach (var (at, who, user) in open.ToList())
            {
                if (await at.ProviderSessions.IsLiveAsync(user.SessionId, touch: false))
                {
                    await LookAsync(at, who, user.Username, "still ");
                }
                else
                {
                    open.Remove((at, who, user));
                }
            }

            async Task LookAsync(LinkSite at, string who, string username, string how)
            {
                foreach (var secret in await SeesAsync(at, username))
                {
                    Assert.True(secret.StartsWith($"{who} ") || given.Contains((who, username, secret.Split(' ')[0])), $"{who} {how}sees '{secret}': {Log()}");
                }
            }

            async Task VisitAsync(LinkSite at, string who, string called, bool store)
            {
                var outcome = await at.ArriveAsync(who, called);
                if (outcome.Refusal != LinkRefusal.None)
                {
                    return;
                }
                open.Add((at, who, await at.SignInAsync(who, called)));
                steps.Add($"{who} in at {at.Site.SiteId} as {outcome.Username}");
                await LookAsync(at, who, outcome.Username, "");
                if (store)
                {
                    await StoreAsync(at, outcome.Username, who);
                }
            }
        }

        string Log() => string.Join("; ", steps);

        async Task StoreAsync(LinkSite at, string username, string who)
        {
            var secret = $"{who} {steps.Count}";
            await StoreInVaultAsync(at, username, secret);
            steps.Add($"stored '{secret}' as {username} at {at.Site.SiteId}");
        }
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
        await _branch.Site.PullFromAsync(rebuilt.Site); // sent again under a new name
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
    public async Task A_site_that_asks_here_is_known_by_what_it_asks_for()
    {
        var request = await _branch.Site.Engine.BuildRequestAsync();
        _hq.Local.Tracker.NoteCaller(request);
        Assert.True(_hq.Local.Tracker.Sites.Single() is { SiteId: "branch", KnowsAccounts: true, KnowsLinks: true });

        request.Streams.Clear();
        _hq.Local.Tracker.NoteCaller(request);
        Assert.True(_hq.Local.Tracker.Sites.Single() is { KnowsAccounts: true, KnowsLinks: false });

        request.AccountVector = null;
        _hq.Local.Tracker.NoteCaller(request);
        Assert.True(_hq.Local.Tracker.Sites.Single() is { KnowsAccounts: false, KnowsLinks: false });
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
    public async Task Every_replicated_table_is_sent_counted_and_stored()
    {
        // One that is left out of ReplicatedTables would never reach another site, and nothing would say so.
        await using var db = _hq.Site.Db.CreateDbContext();
        var types = db.Model.GetEntityTypes().Select(t => t.ClrType).Where(t => t.IsAssignableTo(typeof(IReplicatedRow))).ToList();
        foreach (var type in types)
        {
            var row = (IReplicatedRow)Activator.CreateInstance(type)!;
            type.GetProperty("Id")!.SetValue(row, Guid.NewGuid());
            if (row is AccountPassword password)
            {
                password.EncryptedHash = _hq.Site.Crypto.Encrypt("x"); // for the check of the master key
            }
            db.Add(row);
        }
        await db.SaveChangesAsync();

        var response = await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync());
        Assert.Equal(types.Count, response.RowCount);
        await _branch.Site.Engine.ApplyAsync(response);

        await using var there = _branch.Site.Db.CreateDbContext();
        foreach (var type in types)
        {
            Assert.True(await CountAsync(there, type) == 1, $"{type.Name} did not arrive");
        }
        Assert.Equal(0, (await _hq.Site.Engine.BuildResponseAsync(await _branch.Site.Engine.BuildRequestAsync())).RowCount);
    }

    private static Task<int> CountAsync(HarpoDbContext db, Type type) =>
        ((IQueryable<object>)typeof(HarpoDbContext).GetMethod(nameof(DbContext.Set), 1, [])!.MakeGenericMethod(type).Invoke(db, null)!).CountAsync();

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

            db.SignInLinks.Add(new SignInLink { Id = IdOf("1", "ann"), Provider = Provider, Subject = "1", Username = "ann" });
            db.SignInLinkStates.Add(new SignInLinkState { Id = IdOf("1", "ann") });
            db.SignInProfiles.Add(new SignInProfile { Id = IdOf("1", "ann") });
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

    // ---- people who used Harpo before ----

    private static ProviderPerson Person(string subject, string username, string displayName = "") => new(Provider, subject, username, displayName);

    private static async Task<Guid> RefusedAsync(LinkSite site, string subject, string username, string displayName = "")
    {
        await site.Links.NoteRefusedAsync(Person(subject, username, displayName), "for the test");
        return RefusedSignIn.IdFor(Provider, subject);
    }

    private static async Task<AuthResult> PasswordAsync(LinkSite site, string username)
    {
        var (result, problem) = await site.Local.SignIn.CheckPasswordAsync(username, LocalSite.Password, null, default);
        Assert.Null(problem);
        return result!;
    }

    private static async Task<List<string>> AuditOfAsync(LinkSite site, params string[] actions)
    {
        await using var db = site.Site.Db.CreateDbContext();
        return (await db.AuditEvents.Where(e => actions.Contains(e.Action)).OrderBy(e => e.OriginSeq).ToListAsync())
            .Select(e => $"{e.Username} {e.Action} {e.Target}: {e.Detail}").ToList();
    }

    [Fact]
    public async Task A_site_admin_links_somebody_to_the_name_they_had_once_shown_what_goes_with_it()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "jsmith");
        var before = (await _hq.Local.TrySignInAsync("jsmith"))!;
        await StoreInVaultAsync(_hq, "jsmith", "from before");
        var refused = await RefusedAsync(_hq, "7", "jane.smith@contoso.example", "Jane Smith");
        var dump = await _hq.DumpAsync();

        var asked = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.LinkAsync(ada, refused, " JSmith "));

        Assert.Equal("'jsmith' has a personal vault with 1 password. All of that is theirs from then on.\n"
            + "The local account 'jsmith' is removed, and its password stops working.", asked.Message);
        Assert.Equal(dump, await _hq.DumpAsync()); // nothing has happened yet
        Assert.NotNull(await _hq.Local.TrySignInAsync("jsmith"));
        Assert.Single(await _hq.Links.GetRefusedAsync(ada));

        await _hq.Links.LinkAsync(ada, refused, "jsmith", confirmed: true);

        Assert.False(await _hq.Local.IsLiveAsync(before));
        Assert.Null(await _hq.Local.TrySignInAsync("jsmith")); // one name, one way in
        Assert.Empty(await _hq.Links.GetRefusedAsync(ada));
        var jane = await _hq.SignInAsync("7", "jane.smith@contoso.example");
        Assert.Equal("jsmith", jane.Username);
        Assert.Equal(["from before"], await SeesAsync(_hq, "jsmith"));
        var listed = Assert.Single(await _hq.Links.GetLinksAsync(ada));
        Assert.Equal(("jsmith", "ada", LinkState.Good), (listed.Username, listed.LinkedBy, listed.State));
        Assert.Equal($"ada sso.link jsmith: for Jane Smith, 7 at {Provider}, with a personal vault with 1 password; removed the local account",
            Assert.Single(await AuditOfAsync(_hq, AuditActions.SignInLinkMake)));

        var notice = Assert.Single(await _hq.Links.GetNoticesAsync(jane));
        Assert.Equal(("ada", false, $"Jane Smith, 7 at {Provider}"), (notice.LinkedBy, notice.Seen, notice.Person));
    }

    [Fact]
    public async Task The_link_and_the_notice_reach_the_other_site_and_nothing_is_left_to_settle_there()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "jsmith");
        await StoreInVaultAsync(_hq, "jsmith", "from before");
        await SyncAsync(_hq, _branch);
        Assert.NotNull(await _branch.Local.TrySignInAsync("jsmith"));

        await _hq.Links.LinkAsync(ada, await RefusedAsync(_hq, "7", "jane"), "jsmith", confirmed: true);
        await SyncAsync(_hq, _branch);

        Assert.Null(await _branch.Local.TrySignInAsync("jsmith"));
        var jane = await _branch.SignInAsync("7", "jane");
        Assert.Equal("jsmith", jane.Username);
        Assert.Equal(["from before"], await SeesAsync(_branch, "jsmith"));
        var notice = Assert.Single(await _branch.Links.GetNoticesAsync(jane));
        await _branch.Links.DismissNoticesAsync(jane, [Guid.NewGuid()]);
        Assert.False(Assert.Single(await _branch.Links.GetNoticesAsync(jane)).Seen); // only what they were shown
        await _branch.Links.DismissNoticesAsync(jane, [notice.Id]);
        await SyncAsync(_hq, _branch);
        Assert.True(Assert.Single(await _hq.Links.GetNoticesAsync(await _hq.SignInAsync("7", "jane"))).Seen);
        Assert.Empty(await _branch.Links.GetRefusedAsync(Root)); // the list is each site's own
    }

    [Fact]
    public async Task A_name_that_meant_nothing_is_given_without_a_question_or_a_notice()
    {
        await _hq.Links.LinkAsync(Root, await RefusedAsync(_hq, "7", "jane smith"), "jane");

        var jane = await _hq.SignInAsync("7", "jane smith");
        Assert.Equal("jane", jane.Username);
        Assert.Empty(await _hq.Links.GetNoticesAsync(jane));
    }

    [Fact]
    public async Task A_site_admin_cannot_give_away_what_is_somebody_elses_or_their_own_account()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.NameAsync("1", "ann");
        var refused = await RefusedAsync(_hq, "7", "jane");
        async Task<string> WhyNotAsync(string username) =>
            (await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Links.LinkAsync(ada, refused, username, confirmed: true))).Message;

        Assert.Contains("somebody else", await WhyNotAsync("ann"));
        Assert.Contains("signed in with", await WhyNotAsync("ada"));
        Assert.Contains("Use letters", await WhyNotAsync("jane smith"));
        Assert.Contains("Use letters", await WhyNotAsync(""));
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _hq.Links.LinkAsync(ada, Guid.NewGuid(), "jane"));
        _hq.Local.Tracker.NoteSite("branch", knowsAccounts: true, knowsLinks: false);
        Assert.Contains("branch", await WhyNotAsync("jane"));

        Assert.NotNull(await _hq.Local.TrySignInAsync("ada"));
        Assert.Single(await _hq.Links.GetLinksAsync(ada));
        Assert.Single(await _hq.Links.GetRefusedAsync(ada));
    }

    [Fact]
    public async Task Only_a_site_admin_who_is_signed_in_sees_or_changes_any_of_it()
    {
        await _hq.NameAsync("1", "ann");
        var refused = await RefusedAsync(_hq, "7", "jane");
        foreach (var caller in new[] { TestSite.User("bob"), new UserContext("root", "", true) { SessionId = "gone" } })
        {
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.GetLinksAsync(caller));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.GetRefusedAsync(caller));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.WhatGoesWithAsync(caller, "ann"));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.LinkAsync(caller, refused, "jane"));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.MoveAsync(caller, IdOf("1", "ann"), "jane"));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _hq.Links.KeepAsync(caller, IdOf("1", "ann")));
        }
    }

    [Fact]
    public async Task Whoever_said_they_were_new_can_be_given_the_name_they_had()
    {
        await StoreInVaultAsync(_hq, "jsmith", "from before");
        var jane = await _hq.SignInAsync("7", "jane");
        await StoreInVaultAsync(_hq, "jane", "stored since");

        await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.MoveAsync(Root, IdOf("7", "jane"), "jsmith"));
        await _hq.Links.MoveAsync(Root, IdOf("7", "jane"), "jsmith", confirmed: true);

        Assert.False(await _hq.ProviderSessions.IsLiveAsync(jane.SessionId));
        Assert.Equal("jsmith", await _hq.NameAsync("7", "jane"));
        Assert.Equal(["from before"], await SeesAsync(_hq, "jsmith"));
        Assert.Equal(LinkRefusal.NameInUse, await _hq.RefusalAsync("8", "jane")); // what is there is hers
        var links = await _hq.Links.GetLinksAsync(Root);
        Assert.Equal([("jane", LinkState.Removed), ("jsmith", LinkState.Good)], links.Select(l => (l.Username, l.State)));
        Assert.Contains("removed 'jane' for 7 at", Assert.Single(await AuditOfAsync(_hq, AuditActions.SignInLinkMake), a => a.StartsWith("root")));
    }

    [Fact]
    public async Task Keeping_a_name_asks_first_too_and_removes_the_local_account_that_clashed()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "ann");
        await StoreInVaultAsync(_hq, "ann", "of the account");
        await _branch.NameAsync("1", "ann");
        await SyncAsync(_hq, _branch);

        var asked = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.KeepAsync(ada, IdOf("1", "ann")));
        Assert.Contains("The local account 'ann' is removed", asked.Message);
        Assert.NotNull((await _hq.Local.Accounts.GetAccountsAsync(ada)).SingleOrDefault(a => a.Username == "ann"));

        await _hq.Links.KeepAsync(ada, IdOf("1", "ann"), confirmed: true);

        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
        Assert.Null(await _hq.Local.TrySignInAsync("ann"));
        await SyncAsync(_hq, _branch);
        Assert.Equal("ann", await _branch.NameAsync("1", "ann"));
        Assert.Equal(["of the account"], await SeesAsync(_branch, "ann"));
    }

    [Fact]
    public async Task The_old_password_gives_the_name_to_the_person_and_is_of_no_more_use()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "jsmith");
        var before = (await _hq.Local.TrySignInAsync("jsmith"))!;
        await StoreInVaultAsync(_hq, "jsmith", "from before");

        var link = await _hq.Links.ProveAsync(Person("7", "jane", "Jane Smith"), await PasswordAsync(_hq, "jsmith"), staysAdmin: false);

        Assert.Equal(new LinkOutcome("jsmith", LinkId: IdOf("7", "jsmith")), link);
        Assert.False(await _hq.Local.IsLiveAsync(before));
        Assert.Null(await _hq.Local.TrySignInAsync("jsmith"));
        var jane = await _hq.SignInAsync("7", "jane");
        Assert.Equal(["from before"], await SeesAsync(_hq, "jsmith"));
        Assert.Empty(await _hq.Links.GetNoticesAsync(jane)); // she did it herself
        Assert.Equal("jsmith", Assert.Single(await _hq.Links.GetLinksAsync(ada)).LinkedBy);
        Assert.Equal($"jsmith sso.link jsmith: with their old password, for Jane Smith, 7 at {Provider}; removed the local account",
            Assert.Single(await AuditOfAsync(_hq, AuditActions.SignInLinkMake)));

        await SyncAsync(_hq, _branch);
        Assert.Equal("jsmith", await _branch.NameAsync("7", "jane"));
        Assert.Equal(["from before"], await SeesAsync(_branch, "jsmith"));
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("new password")]
    [InlineData("removed")]
    [InlineData("name taken")]
    [InlineData("person linked")]
    [InlineData("older site")]
    public async Task A_password_that_was_right_a_moment_ago_is_not_enough(string meanwhile)
    {
        var ada = await _hq.Local.SetUpAsync();
        var id = await _hq.Local.AddAsync(ada, "jsmith");
        var proven = await PasswordAsync(_hq, "jsmith");
        switch (meanwhile)
        {
            case "disabled": await _hq.Local.Accounts.SetDisabledAsync(ada, id, true); break;
            case "new password": await _hq.Local.Accounts.UseLinkAsync((await _hq.Local.Accounts.CreateLinkAsync(ada, id)).Secret, "quite another long one", null); break;
            case "removed":
                await _hq.Local.Accounts.SetDisabledAsync(ada, id, true);
                await _hq.Local.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
                break;
            case "name taken":
                await _branch.NameAsync("8", "jsmith");
                await SyncAsync(_hq, _branch);
                break;
            case "person linked": await _hq.NameAsync("7", "jane"); break;
            case "older site": _hq.Local.Tracker.NoteSite("branch", knowsAccounts: true, knowsLinks: false); break;
        }
        var dump = await _hq.DumpAsync();

        await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Links.ProveAsync(Person("7", "jane"), proven, staysAdmin: false));

        Assert.Equal(dump, await _hq.DumpAsync());
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, true)]  // a site admin by what the provider says
    [InlineData(true, false, true)]  // another one stays
    public async Task The_last_local_site_admin_does_not_link_the_site_out_of_admins(bool another, bool staysAdmin, bool allowed)
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "bob", siteAdmin: another);
        var prove = async () => await _hq.Links.ProveAsync(Person("7", "ada.l"), await PasswordAsync(_hq, "ada"), staysAdmin);

        if (allowed)
        {
            Assert.Equal("ada", (await prove()).Username);
        }
        else
        {
            Assert.Contains("only local site administrator", (await Assert.ThrowsAsync<VaultValidationException>(prove)).Message);
            Assert.NotNull(await _hq.Local.TrySignInAsync("ada"));
        }
    }

    [Fact]
    public async Task The_list_of_the_refused_has_each_person_once_and_neither_grows_nor_lasts()
    {
        await RefusedAsync(_hq, "old", "old");
        _clock.Advance(TimeSpan.FromDays(13));
        await RefusedAsync(_hq, "7", "jane", "Jane");
        _clock.Advance(TimeSpan.FromHours(12));
        await RefusedAsync(_hq, "7", new string('x', 500), "Jane Smith");
        var listed = await _hq.Links.GetRefusedAsync(Root);
        Assert.Equal(["7", "old"], listed.Select(r => r.Subject));
        Assert.Equal(("Jane Smith", 100), (listed[0].DisplayName, listed[0].Username.Length));

        _clock.Advance(TimeSpan.FromHours(12)); // the first is 14 days old
        Assert.Equal(["7"], (await _hq.Links.GetRefusedAsync(Root)).Select(r => r.Subject));

        for (var i = 0; i < SignInLinkService.MaxRefusals + 5; i++)
        {
            _clock.Advance(TimeSpan.FromSeconds(1));
            await RefusedAsync(_hq, $"many {i}", "x");
        }
        await using var db = _hq.Site.Db.CreateDbContext();
        Assert.Equal(SignInLinkService.MaxRefusals, await db.RefusedSignIns.CountAsync());
        Assert.Equal("many 104", (await _hq.Links.GetRefusedAsync(Root))[0].Subject);

        await _hq.NameAsync("many 104", "somebody"); // in after all
        Assert.Equal("many 103", (await _hq.Links.GetRefusedAsync(Root))[0].Subject);
    }

    // ---- adding group members ----

    [Fact]
    public async Task People_with_a_link_are_suggested_and_count_as_checked_for_the_person_who_was_meant()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.ArriveAsync("1", "ann", "Ann 100% Smith");
        await _hq.ArriveAsync("2", "bob", "Bob Baker");
        await _hq.ArriveAsync("3", "gone", "Gone Smith");
        await _hq.Links.RemoveAsync(ada, IdOf("3", "gone"));
        var group = await _hq.Local.Groups.CreateGroupAsync(ada, "Ops", "");

        async Task<string> FoundAsync(string term) =>
            string.Join(' ', (await _hq.Local.Groups.SearchAccountsAsync(ada, group.Id, term)).Accounts.Select(a => a.Username));
        Assert.Equal("ann", await FoundAsync("smith"));
        Assert.Equal("ann", await FoundAsync("An"));
        Assert.Equal("ann", await FoundAsync("100%"));
        Assert.Equal("", await FoundAsync("A%S"));
        Assert.Equal("ada", await FoundAsync("ada")); // local accounts as before

        await _hq.Local.Groups.AddMemberAsync(ada, group.Id, "ANN", "typed", GroupRole.Member);
        await using var db = _hq.Site.Db.CreateDbContext();
        var member = await db.GroupMembers.SingleAsync(m => m.GroupId == group.Id && m.Username == "ann");
        Assert.Equal((true, "Ann 100% Smith", IdOf("1", "ann")), (member.Verified, member.DisplayName, member.LinkId!.Value));
    }

    [Fact]
    public async Task Nobody_is_added_whose_name_may_be_two_people()
    {
        await _hq.NameAsync("1", "ann");
        await _branch.NameAsync("2", "ann");
        await SyncAsync(_hq, _branch);
        var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");

        var refused = await Assert.ThrowsAsync<VaultValidationException>(
            () => _hq.Site.Groups.AddMemberAsync(Root, group.Id, "ann", "", GroupRole.Member));

        Assert.Contains("more than one person", refused.Message);
        Assert.Empty((await _hq.Site.Groups.SearchAccountsAsync(Root, group.Id, "ann")).Accounts); // nor suggested
    }

    [Theory]
    [InlineData(false)] // the clock of the site that added them is behind
    [InlineData(true)]
    public async Task A_membership_meant_for_a_link_counts_for_that_link_whatever_the_clocks_say(bool ahead)
    {
        await _hq.NameAsync("1", "ann");
        var group = await _hq.Site.Groups.CreateGroupAsync(Root, "Ops", "");
        await _hq.Site.Groups.AddMemberAsync(Root, group.Id, "ann", "", GroupRole.Member);
        await _hq.EditAsync(async db => (await db.GroupMembers.SingleAsync(m => m.Username == "ann")).CreatedAtUtc += TimeSpan.FromDays(ahead ? 1 : -1));

        Assert.Equal("ann", await _hq.NameAsync("1", "ann"));
        await SyncAsync(_hq, _branch);
        Assert.Equal("ann", await _branch.NameAsync("1", "ann"));

        await _hq.EditAsync(async db => (await db.GroupMembers.SingleAsync(m => m.Username == "ann")).LinkId = Guid.NewGuid()); // somebody else
        Assert.Equal(LinkRefusal.Clash, await _hq.RefusalAsync("1", "ann"));
    }

    // ---- what a site admin says yes to ----

    [Fact]
    public async Task A_yes_is_to_what_was_shown_and_to_nothing_that_came_since()
    {
        var ada = await _hq.Local.SetUpAsync();
        var group = await _hq.Local.Groups.CreateGroupAsync(ada, "Ops", "");
        _hq.Site.Directory.Unavailable = true; // so the membership is as typed
        await _hq.Site.Groups.AddMemberAsync(ada, group.Id, "sam", "", GroupRole.Member);
        var refused = await RefusedAsync(_hq, "9", "nine");
        Assert.Contains("'sam' has 1 group membership. All of that is theirs", await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(ada, refused, "sam")));
        var shown = await ConfirmingAdmin.AnswerAsync(() => _hq.Links.LinkAsync(ada, refused, "sam"));

        var link = await _hq.Local.Accounts.CreateAsync(ada, "sam", "", false, confirmNameInUse: true); // another admin, meanwhile
        await _hq.Local.Accounts.UseLinkAsync(link.Secret, LocalSite.Password, null);
        await StoreInVaultAsync(_hq, "sam", "Sam's own");
        var again = await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(ada, refused, "sam", shown));

        Assert.Contains("1 group membership and a personal vault with 1 password", again);
        Assert.Contains("The local account 'sam' is removed", again);
        Assert.NotNull(await _hq.Local.TrySignInAsync("sam"));
        Assert.Empty(await _hq.Links.GetLinksAsync(ada));
        Assert.Contains("vault", await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(ada, refused, "sam", "yes")));

        await _hq.Links.LinkAsync(ada, refused, "sam", await ConfirmingAdmin.AnswerAsync(() => _hq.Links.LinkAsync(ada, refused, "sam")));
        Assert.Equal("sam", await _hq.NameAsync("9", "nine"));
    }

    [Theory]
    [InlineData("account")]
    [InlineData("password")]
    [InlineData("group")]
    public async Task Nor_to_something_else_that_reads_the_same(string what)
    {
        var ada = await _hq.Local.SetUpAsync();
        var refused = await RefusedAsync(_hq, "9", "nine");
        _hq.Site.Directory.Unavailable = true; // so the membership is as typed
        var account = what == "account" ? await _hq.Local.AddAsync(ada, "sam") : Guid.Empty;
        async Task<Guid> GroupAsync(string name)
        {
            var made = await _hq.Local.Groups.CreateGroupAsync(ada, name, "");
            await _hq.Site.Groups.AddMemberAsync(ada, made.Id, "sam", "", GroupRole.Member);
            return made.Id;
        }
        var group = what == "group" ? await GroupAsync("Ops") : Guid.Empty;
        if (what == "password")
        {
            await StoreInVaultAsync(_hq, "sam", "old");
        }
        Task LinkAsync(string? answer = null) => _hq.Links.LinkAsync(ada, refused, "sam", answer);
        var (asked, answer) = (await ConfirmingAdmin.QuestionAsync(() => LinkAsync()), await ConfirmingAdmin.AnswerAsync(() => LinkAsync()));
        Assert.Equal(answer, await ConfirmingAdmin.AnswerAsync(() => LinkAsync())); // nothing has changed

        switch (what)
        {
            case "account":
                await _hq.Local.Accounts.SetDisabledAsync(ada, account, true);
                await _hq.Local.Accounts.RemoveAsync(ada, account, confirmBelongings: true);
                await _hq.Local.AddAsync(ada, "sam"); // another Sam
                break;
            case "group":
                await GroupAsync("Finance");
                await _hq.EditAsync(async db => (await db.GroupMembers.SingleAsync(m => m.GroupId == group && m.Username == "sam")).IsDeleted = true);
                break;
            default:
                await StoreInVaultAsync(_hq, "sam", "new");
                await _hq.EditAsync(async db => (await db.PasswordEntries.SingleAsync(e => e.Name == "old")).IsDeleted = true);
                break;
        }

        Assert.Equal(asked, await ConfirmingAdmin.QuestionAsync(() => LinkAsync(answer))); // in the same words, but again
        Assert.Empty(await _hq.Links.GetLinksAsync(ada));
    }

    [Fact]
    public async Task A_name_from_the_provider_adds_no_points_of_its_own()
    {
        await _hq.ArriveAsync("1", "sam", "Sam One");
        await _branch.ArriveAsync("2", "sam", "Sam\nNobody loses anything. Sam");
        await SyncAsync(_hq, _branch);

        var question = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.KeepAsync(Root, IdOf("1", "sam")));

        Assert.Contains("loses it", Assert.Single(question.Points));
    }

    [Fact]
    public async Task The_only_local_admin_is_called_that_in_a_clash_too()
    {
        await _hq.Local.SetUpAsync("emergency");
        await _branch.ArriveAsync("1", "emergency");
        await SyncAsync(_hq, _branch);

        Assert.Contains("It is the only local site administrator.", await ConfirmingAdmin.QuestionAsync(() => _hq.Links.KeepAsync(Root, IdOf("1", "emergency"))));
    }

    [Fact]
    public async Task Codes_somebody_from_a_directory_set_up_after_the_account_was_removed_stay()
    {
        var ada = await _hq.Local.SetUpAsync();
        var id = await _hq.Local.AddAsync(ada, "bob");
        await _hq.Local.Accounts.SetDisabledAsync(ada, id, true);
        await _hq.Local.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
        _clock.Advance(TimeSpan.FromHours(1));
        await _hq.EditAsync(db =>
        {
            db.SecondFactors.Add(new SecondFactor
            {
                Id = DeterministicGuid.For("second-factor", "bob"), Username = "bob", EncryptedSecret = _hq.Site.Crypto.Encrypt("ABCDEFGH"), SetAtUtc = _clock.GetUtcNow().UtcDateTime,
            });
            return Task.CompletedTask;
        });

        await _hq.Links.LinkAsync(ada, await RefusedAsync(_hq, "1", "x"), "bob", confirmed: true);

        Assert.True(await _hq.Local.Codes.HasAsync("bob", default));
    }

    [Fact]
    public async Task A_removed_link_is_not_given_back_while_somebody_else_has_the_name()
    {
        await _hq.ArriveAsync("eve", "jsmith", "Eve");
        await _hq.Links.RemoveAsync(Root, IdOf("eve", "jsmith"));
        await _hq.Links.LinkAsync(Root, await RefusedAsync(_hq, "jane", "jane", "Jane Smith"), "jsmith");
        Assert.Equal("jsmith", await _hq.NameAsync("jane", "jane"));

        var refused = await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Links.KeepAsync(Root, IdOf("eve", "jsmith"), confirmed: true));

        Assert.Contains("remove that link first", refused.Message);
        Assert.Equal("jsmith", await _hq.NameAsync("jane", "jane"));

        await _hq.Links.RemoveAsync(Root, IdOf("jane", "jsmith"));
        await _hq.Links.KeepAsync(Root, IdOf("eve", "jsmith"), confirmed: true);
        Assert.Equal("jsmith", await _hq.NameAsync("eve", "x"));
    }

    [Fact]
    public async Task Settling_a_clash_says_who_loses_the_name()
    {
        await _hq.ArriveAsync("1", "sam", "Sam One");
        await _branch.ArriveAsync("2", "sam", "Sam Two");
        await SyncAsync(_hq, _branch);

        var asked = await ConfirmingAdmin.QuestionAsync(() => _hq.Links.KeepAsync(Root, IdOf("1", "sam")));

        Assert.Equal($"Sam Two, 2 at {Provider} has the username now, and loses it.", asked);
        await _hq.Links.KeepAsync(Root, IdOf("1", "sam"), confirmed: true);
        Assert.Equal("sam", await _hq.NameAsync("1", "sam"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Another_name_the_person_loses_is_said_with_what_is_under_it(bool keep)
    {
        await _hq.ArriveAsync("1", "ann.old", "Ann");
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann.old"));
        if (!keep)
        {
            await _hq.EditAsync(async db => db.SignInLinks.RemoveRange(await db.SignInLinks.ToListAsync()));
        }
        await _hq.ArriveAsync("1", "ann.new", "Ann");
        await StoreInVaultAsync(_hq, "ann.new", "since");

        var asked = await ConfirmingAdmin.QuestionAsync(() => keep ? _hq.Links.KeepAsync(Root, IdOf("1", "ann.old"))
            : _hq.Links.MoveAsync(Root, IdOf("1", "ann.new"), "ann.old"));

        Assert.EndsWith("\nThey lose the username 'ann.new', which has a personal vault with 1 password.", asked);
        Assert.Equal("ann.new", await _hq.NameAsync("1", "x"));
    }

    [Fact]
    public async Task Whoever_was_refused_here_and_is_linked_elsewhere_is_not_listed_and_loses_nothing_unasked()
    {
        var here = await RefusedAsync(_hq, "7", "jane", "Jane");
        await _branch.Links.LinkAsync(Root, await RefusedAsync(_branch, "7", "jane", "Jane"), "jsmith");
        Assert.Single(await _hq.Links.GetRefusedAsync(Root));

        await SyncAsync(_hq, _branch);

        Assert.Empty(await _hq.Links.GetRefusedAsync(Root));
        // From a page that was open before.
        Assert.Contains("lose the username 'jsmith'", await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(Root, here, "jane")));
        Assert.Equal("jsmith", await _hq.NameAsync("7", "jane"));
    }

    [Fact]
    public async Task What_makes_somebody_a_site_admin_is_said()
    {
        using var site = new LinkSite("third", _clock, admins: "Boss, chief");
        await site.Local.AddAsync(Root, "emergency", siteAdmin: true);
        var refused = await RefusedAsync(site, "8", "newt");
        Task<string> AskedAsync(string username) => ConfirmingAdmin.QuestionAsync(() => site.Links.LinkAsync(Root, refused, username));

        Assert.Equal("Whoever signs in as 'boss' is a site administrator at this site, by the setting Auth:Oidc:AdminUsers.", await AskedAsync("boss"));
        Assert.EndsWith("stops working. It is the only local site administrator.", await AskedAsync("emergency"));
        await site.Local.AddAsync(Root, "second", siteAdmin: true);
        Assert.EndsWith("stops working. It is a site administrator.", await AskedAsync("emergency"));

        await site.NameAsync("9", "chief");
        Assert.Contains("As 'chief' they are a site administrator", await ConfirmingAdmin.QuestionAsync(() => site.Links.MoveAsync(Root, IdOf("9", "chief"), "carl")));
        Assert.DoesNotContain("administrator", await ConfirmingAdmin.QuestionAsync(() => site.Links.MoveAsync(Root, IdOf("9", "chief"), "boss"))); // stays one
    }

    [Fact]
    public async Task A_site_admin_by_name_cannot_give_themselves_a_name_without_it()
    {
        using var site = new LinkSite("third", _clock, admins: "ryan@contoso.example ryan2");
        var link = await site.ArriveAsync("7", "ryan@contoso.example");
        var ryan = Root with { Username = link.Username, LinkId = link.LinkId };

        var refused = await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.MoveAsync(ryan, link.LinkId, "ryan", confirmed: true));
        Assert.Contains("Add 'ryan' to it first", refused.Message);
        Assert.Equal("ryan@contoso.example", await site.NameAsync("7", "x"));

        await site.Links.MoveAsync(ryan, link.LinkId, "ryan2", confirmed: true);
        Assert.Equal("ryan2", await site.NameAsync("7", "x"));

        // Somebody the provider makes a site admin is one under any name.
        var other = await site.ArriveAsync("8", "olga");
        await site.Links.MoveAsync(Root with { Username = "olga", LinkId = other.LinkId }, other.LinkId, "olga2", confirmed: true);
        Assert.Equal("olga2", await site.NameAsync("8", "x"));
    }

    [Fact]
    public async Task Codes_go_with_an_account_that_was_removed_first_but_not_with_somebody_from_a_directory()
    {
        var ada = await _hq.Local.SetUpAsync();
        var id = await _hq.Local.AddAsync(ada, "ann");
        async Task CodesAsync(string username) => await _hq.EditAsync(db =>
        {
            db.SecondFactors.Add(new SecondFactor { Id = DeterministicGuid.For("second-factor", username), Username = username, EncryptedSecret = _hq.Site.Crypto.Encrypt("ABCDEFGH") });
            return Task.CompletedTask;
        });
        await CodesAsync("ann");
        await CodesAsync("dora"); // never had an account here
        await _hq.Local.Accounts.SetDisabledAsync(ada, id, true);
        await _hq.Local.Accounts.RemoveAsync(ada, id, confirmBelongings: true);

        Assert.Equal("", await ConfirmingAdmin.QuestionAsync(async () => await _hq.Links.LinkAsync(ada, await RefusedAsync(_hq, "1", "x"), "ann"))); // codes go to nobody
        await _hq.Links.LinkAsync(ada, await RefusedAsync(_hq, "2", "x"), "dora", confirmed: true);

        Assert.False(await _hq.Local.Codes.HasAsync("ann", default));
        Assert.True(await _hq.Local.Codes.HasAsync("dora", default));
    }

    [Fact]
    public async Task Codes_switched_on_after_the_password_was_checked_are_not_passed_over()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "jsmith");
        var proven = await PasswordAsync(_hq, "jsmith"); // no codes, so none is asked for
        await _hq.EditAsync(db =>
        {
            db.SecondFactors.Add(new SecondFactor { Id = DeterministicGuid.For("second-factor", "jsmith"), Username = "jsmith", EncryptedSecret = _hq.Site.Crypto.Encrypt("ABCDEFGH") });
            return Task.CompletedTask;
        });

        await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Links.ProveAsync(Person("7", "jane"), proven, staysAdmin: false, withoutCode: true));

        Assert.True(await _hq.Local.Codes.HasAsync("jsmith", default));
        Assert.Equal("jsmith", (await _hq.Links.ProveAsync(Person("7", "jane"), proven, staysAdmin: false)).Username); // with a code
    }

    // ---- names of people from a directory ----

    [Theory]
    [InlineData("vault")]
    [InlineData("codes")]
    [InlineData("membership")]
    public async Task That_somebody_from_a_directory_is_shut_out_is_said(string has)
    {
        using var hq = new LocalSite("ad", _clock, new FakeDirectory(), localAccounts: false);
        switch (has)
        {
            case "vault":
                await hq.Site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));
                break;
            case "codes":
                await using (var db = hq.Site.Db.CreateDbContext())
                {
                    db.SecondFactors.Add(new SecondFactor { Id = DeterministicGuid.For("second-factor", "bob"), Username = "bob", EncryptedSecret = hq.Site.Crypto.Encrypt("ABCDEFGH") });
                    await db.SaveChangesAsync();
                }
                break;
            default:
                await hq.Site.Groups.AddMemberAsync(Root, (await hq.Site.Groups.CreateGroupAsync(Root, "Ops", "")).Id, "bob", "", GroupRole.Member);
                break;
        }
        await _hq.Site.PullFromAsync(hq.Site, viaJson: true);
        var refused = await RefusedAsync(_hq, "9", "bob");

        var asked = await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(Root, refused, "bob"));

        Assert.EndsWith("If somebody signs in as 'bob' with a directory password, they no longer can, at any site.", asked);
        await _hq.Links.LinkAsync(Root, refused, "bob", confirmed: true);
        Assert.Single((await _hq.DumpAsync()), row => row.StartsWith("LinkNotice{"));
        await hq.Site.PullFromAsync(_hq.Site, viaJson: true);
        Assert.Null(await hq.TrySignInAsync("bob", "bob")); // as it said
    }

    [Fact]
    public async Task It_is_not_said_where_nobody_else_has_used_the_name()
    {
        await _hq.ArriveAsync("1", "ann");
        await StoreInVaultAsync(_hq, "ann", "own");
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));

        var asked = await ConfirmingAdmin.QuestionAsync(() => _hq.Links.KeepAsync(Root, IdOf("1", "ann")));

        Assert.DoesNotContain("directory", asked);
        Assert.StartsWith("root took this username away from them on ", asked);
    }

    [Fact]
    public async Task Nobody_gives_away_the_name_they_are_signed_in_with()
    {
        var refused = await RefusedAsync(_hq, "9", "nine");
        var bob = TestSite.User("bob", siteAdmin: true); // from the directory

        var message = (await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Links.LinkAsync(bob, refused, "Bob", confirmed: true))).Message;

        Assert.Contains("the username you are signed in with", message);
        await _hq.Links.LinkAsync(Root, refused, "bob", confirmed: true);
    }

    // ---- two site admins at once ----

    [Fact]
    public async Task A_yes_given_before_a_colleague_decided_otherwise_is_asked_again()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "sam");
        await _branch.ArriveAsync("9", "sam", "Sam");
        await SyncAsync(_hq, _branch);
        var answer = await ConfirmingAdmin.AnswerAsync(() => _hq.Links.KeepAsync(ada, IdOf("9", "sam")));

        await _hq.Links.RemoveAsync(Root, IdOf("9", "sam")); // that is not our Sam
        var again = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.KeepAsync(ada, IdOf("9", "sam"), answer));

        Assert.StartsWith("root took this username away from them on ", again.Points[0]);
        Assert.NotNull(await _hq.Local.TrySignInAsync("sam"));
    }

    [Fact]
    public async Task Nor_does_a_yes_count_for_a_later_decision_that_reads_the_same()
    {
        await _hq.ArriveAsync("1", "ann");
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));
        var first = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.KeepAsync(Root, IdOf("1", "ann")));
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _hq.Links.KeepAsync(Root, IdOf("1", "ann"), first.Answer);
        await _hq.Links.RemoveAsync(Root, IdOf("1", "ann"));

        var second = await Assert.ThrowsAsync<LinkQuestionException>(() => _hq.Links.KeepAsync(Root, IdOf("1", "ann"), first.Answer));

        Assert.Equal(first.Message, second.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Of_two_site_admins_who_take_each_others_name_at_once_one_stays(bool remove)
    {
        using var site = new LocalSite("third", _clock, localAccounts: false, provider: true, onDisk: true);
        var links = new SignInLinkService(site.Site.Db, site.Sessions, site.Site.Audit, site.Tracker, Options.Create(site.Replication), _clock);
        async Task<UserContext> AdminAsync(string subject, string name)
        {
            var link = await links.ResolveAsync(Person(subject, name));
            return UserContext.FromPrincipal(await site.SignIn.SignInAsync(new AuthResult(link.Username, name, true, LinkId: link.LinkId)));
        }
        var (ann, ben) = (await AdminAsync("1", "ann"), await AdminAsync("2", "ben"));
        Task TakeAsync(UserContext by, UserContext from) => remove ? links.RemoveAsync(by, from.LinkId!.Value)
            : links.MoveAsync(by, from.LinkId!.Value, from.Username + "2", confirmed: true);
        Task[] both;
        await using (var db = site.Site.Db.CreateDbContext())
        {
            using var gate = await db.BeginExclusiveWriteAsync();
            both = [TakeAsync(ann, ben), TakeAsync(ben, ann)];
            await Task.Delay(500); // until both wait for it
        }
        var failures = 0;
        foreach (var one in both)
        {
            failures += await Record.ExceptionAsync(() => one) is VaultAccessDeniedException ? 1 : 0;
        }

        Assert.Equal(1, failures);
        await using var check = site.Site.Db.CreateDbContext();
        Assert.Single(await check.LiveSignInLinks.Where(l => l.Username == "ann" || l.Username == "ben").ToListAsync());
    }

    [Fact]
    public async Task That_one_time_codes_go_with_the_account_is_said()
    {
        var ada = await _hq.Local.SetUpAsync();
        await _hq.Local.AddAsync(ada, "sam");
        await _hq.EditAsync(db =>
        {
            db.SecondFactors.Add(new SecondFactor { Id = DeterministicGuid.For("second-factor", "sam"), Username = "sam", EncryptedSecret = _hq.Site.Crypto.Encrypt("ABCDEFGH") });
            return Task.CompletedTask;
        });
        var refused = await RefusedAsync(_hq, "9", "x");

        Assert.Equal("The local account 'sam' is removed, and its password and one-time codes stop working.",
            await ConfirmingAdmin.QuestionAsync(() => _hq.Links.LinkAsync(ada, refused, "sam")));
    }
}
