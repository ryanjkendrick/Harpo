using System.Net;
using Harpo.Components.Pages;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Tests;

/// <summary>"Have you used Harpo before?": the first sign-in through a provider where local accounts are still in use.</summary>
public class FirstSignInTests
{
    private const string Question = "/login/first?ReturnUrl=%2Fgroups";
    private static readonly IPAddress Address = IPAddress.Parse(LocalSite.Address);

    private readonly ManualTime _clock = new();

    private static Someone Jane(string username = "jane.smith@contoso.example") => new("7", username) { Token = { ["name"] = "Jane Smith" } };

    /// <summary>A site where "ada" is the site admin and "jsmith" has a password in the vault.</summary>
    private async Task<(ProviderSite Site, UserContext Ada)> StartAsync(OidcOptions? settings = null)
    {
        var site = await ProviderSite.StartAsync(settings, localAccounts: true, time: _clock);
        var ada = await AdminAsync(site);
        await site.Local.AddAsync(ada, "jsmith");
        var vault = await site.Local.Site.Groups.EnsurePersonalVaultAsync(TestSite.User("jsmith"));
        await site.Local.Site.Vault.CreateEntryAsync(TestSite.User("jsmith"), vault.Id, "from before", "", "", "", "", "pw");
        return (site, ada);
    }

    /// <summary>A site with a provider is not set up with a code: its first site admin comes from there.</summary>
    private static async Task<UserContext> AdminAsync(ProviderSite site)
    {
        await site.Local.AddAsync(TestSite.User("root", siteAdmin: true), "ada", siteAdmin: true);
        return (await site.Local.TrySignInAsync("ada"))!;
    }

    private static async Task<string> AskedAsync(ProviderSite site, Someone person)
    {
        site.NewBrowser();
        Assert.Equal(Question, await site.SignInAsync(person));
        return site.PendingId!;
    }

    private static Task<FirstSignInOutcome> ProveAsync(ProviderSite site, string? id, string username = "jsmith", string password = LocalSite.Password) =>
        site.FirstTimes.ProveAsync(id, username, password, Address, default);

    private static async Task<List<string>> LinksAsync(ProviderSite site)
    {
        await using var db = site.Local.Site.Db.CreateDbContext();
        return await db.SignInLinks.OrderBy(l => l.Username).Select(l => l.Subject + " " + l.Username).ToListAsync();
    }

    [Fact]
    public async Task Somebody_who_used_Harpo_before_keeps_their_name_whatever_the_provider_calls_them()
    {
        var (site, ada) = await StartAsync();
        await using var _ = site;

        var id = await AskedAsync(site, Jane());

        Assert.Empty(await site.WhoAsync()); // not in yet, and nothing is linked
        Assert.Empty(await LinksAsync(site));
        Assert.Equal(new FirstSignIn("Jane Smith", "jane.smith@contoso.example", null, null), await site.FirstTimes.FindAsync(id));

        var outcome = await ProveAsync(site, id, "JSmith");

        var jane = UserContext.FromPrincipal(outcome.Principal!);
        Assert.Equal(("jsmith", "Jane Smith", false), (jane.Username, jane.DisplayName, jane.IsSiteAdmin));
        Assert.True(await site.Local.IsLiveAsync(jane));
        Assert.NotEmpty((await site.SessionsAsync()).Single(s => s.Username == "jsmith").EncryptedRefreshToken); // so she can be asked about
        Assert.Equal(["7 jsmith"], await LinksAsync(site));
        Assert.Null(await site.Local.TrySignInAsync("jsmith"));
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Jane())); // asked once
        Assert.NotNull(await site.Local.TrySignInAsync("ada"));
        Assert.True(await site.Local.IsLiveAsync(ada));
    }

    [Fact]
    public async Task Somebody_new_says_so_and_gets_the_name_from_the_provider()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, new Someone("7", "Jane") { Token = { ["name"] = "Jane Smith", ["roles"] = "Harpo.Admin" } });

        var outcome = await site.FirstTimes.NewAsync(id);

        var jane = UserContext.FromPrincipal(outcome.Principal!);
        Assert.Equal(("jane", true), (jane.Username, jane.IsSiteAdmin));
        Assert.Same(outcome, await site.FirstTimes.NewAsync(id)); // a double click
        Assert.Null((await ProveAsync(site, id)).Principal);      // but nothing else any more
        Assert.Null(await site.FirstTimes.FindAsync(id));
        Assert.Equal(["7 jane"], await LinksAsync(site));
        Assert.Equal(1, (await site.SessionsAsync()).Count(s => s.Username == "jane"));
        Assert.NotNull(await site.Local.TrySignInAsync("jsmith"));
    }

    [Theory]
    [InlineData("jsmith", "jsmith", "the username belongs to somebody")]
    [InlineData("jane smith", null, "preferred_username has characters that no username here can have")]
    public async Task Whoever_gets_no_name_from_the_provider_can_still_prove_theirs_and_is_listed(string username, string? taken, string reason)
    {
        var (site, ada) = await StartAsync();
        await using var _ = site;

        var id = await AskedAsync(site, Jane(username));

        Assert.Equal(new FirstSignIn("Jane Smith", null, taken, null), await site.FirstTimes.FindAsync(id));
        Assert.Null((await site.FirstTimes.NewAsync(id)).Principal); // not by a made-up form either
        Assert.Empty(await LinksAsync(site));
        var listed = Assert.Single(await site.Links.GetRefusedAsync(ada));
        Assert.Equal((username, "Jane Smith", reason), (listed.Username, listed.DisplayName, listed.Reason));
        Assert.Contains(reason, Assert.Single(await site.AuditAsync(AuditActions.SignInLinkRefuse)).Detail);

        Assert.NotNull((await ProveAsync(site, id)).Principal);
        Assert.Empty(await site.Links.GetRefusedAsync(ada));
    }

    [Fact]
    public async Task One_time_codes_are_asked_for_too_and_go_with_the_password()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var before = (await site.Local.TrySignInAsync("jsmith"))!;
        var key = site.Local.Codes.BeginSetup(before).Key;
        await site.Local.Codes.ConfirmSetupAsync(before, CodeOf(), LocalSite.Password, null);
        _clock.Advance(TimeSpan.FromMinutes(1));
        string CodeOf() => Totp.Generate(Totp.Parse(key), _clock.GetUtcNow());
        var id = await AskedAsync(site, Jane());
        Task<FirstSignInOutcome> CodeAsync(string code) => site.FirstTimes.CodeAsync(id, code, Address, default);

        Assert.Null((await CodeAsync(CodeOf())).Principal); // the password comes first
        Assert.Equal(new FirstSignInOutcome(null), await ProveAsync(site, id));
        Assert.Equal("jsmith", (await site.FirstTimes.FindAsync(id))!.Proven);
        Assert.Empty(await LinksAsync(site));
        Assert.NotNull((await CodeAsync("000000")).Problem);
        Assert.Empty(await LinksAsync(site));

        site.FirstTimes.Restart(id);
        Assert.Null((await CodeAsync(CodeOf())).Principal);
        await ProveAsync(site, id);
        Assert.Null((await ProveAsync(site, id, password: "wrong")).Principal); // takes back what was proven
        Assert.Null((await CodeAsync(CodeOf())).Principal);

        await ProveAsync(site, id);
        Assert.NotNull((await CodeAsync(CodeOf())).Principal);
        Assert.False(await site.Local.Codes.HasAsync("jsmith", default));
        Assert.Equal(["7 jsmith"], await LinksAsync(site));
    }

    [Fact]
    public async Task Guessing_is_limited_and_recorded_as_at_the_sign_in_page()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, Jane());

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal("Invalid username or password.", (await ProveAsync(site, id, password: "wrong " + i)).Problem);
        }

        Assert.Contains("Too many", (await ProveAsync(site, id)).Problem); // the right one, too late
        Assert.Null(await site.Local.TrySignInAsync("jsmith"));
        Assert.Empty(await LinksAsync(site));
        Assert.NotEmpty(await site.AuditAsync(AuditActions.LoginFailure));
    }

    [Fact]
    public async Task The_question_is_for_one_browser_and_not_for_long()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, Jane());
        Assert.Equal(64, id.Length);

        foreach (var other in new[] { null, "", id[..63], new string('0', 64) })
        {
            Assert.Null(await site.FirstTimes.FindAsync(other));
            Assert.Null((await ProveAsync(site, other)).Principal);
            Assert.Null((await site.FirstTimes.NewAsync(other)).Principal);
        }
        _clock.Advance(FirstSignInService.Lifetime);
        Assert.Null(await site.FirstTimes.FindAsync(id));
        Assert.Contains("too long", (await ProveAsync(site, id)).Problem);
        Assert.Empty(await LinksAsync(site));

        Assert.Single(site.Provider.RefreshTokens);
        await AskedAsync(site, new Someone("8", "somebody.else")); // tidies up
        await site.Local.Sessions.RevokeEndedAsync();
        Assert.Equal("8", Assert.Single(site.Provider.RefreshTokens).Value.Token["sub"]); // the token nobody will use has been given back
    }

    [Fact]
    public async Task Starting_over_and_over_does_not_pile_up()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var ids = new List<string>();
        for (var i = 0; i < 7; i++)
        {
            _clock.Advance(TimeSpan.FromSeconds(1));
            ids.Add(await AskedAsync(site, Jane()));
        }

        var open = new List<bool>();
        foreach (var id in ids)
        {
            open.Add(await site.FirstTimes.FindAsync(id) is not null);
        }

        Assert.Equal([false, false, true, true, true, true, true], open);
    }

    /// <summary>Keycloak ends whatever Harpo has from the same browser along with it.</summary>
    [Theory]
    [InlineData("asked again")]
    [InlineData("answered since")]
    [InlineData("refused before")]
    [InlineData("moved")]
    public async Task What_came_to_nothing_is_not_given_back_while_the_person_is_here(string what)
    {
        var (site, ada) = await StartAsync();
        await using var _ = site;
        if (what == "refused before")
        {
            site.Local.Replication.Peers.Add(new() { Name = "branch", Url = "http://branch" });
            await site.SignInAsync(Jane());
            site.Local.Replication.Peers.Clear();
        }
        var id = await AskedAsync(site, Jane());
        if (what == "asked again")
        {
            _clock.Advance(FirstSignInService.Lifetime); // she took too long
            id = await AskedAsync(site, Jane());
        }
        if (what != "asked again")
        {
            Assert.NotNull((await site.FirstTimes.NewAsync(id)).Principal);
        }
        if (what == "answered since")
        {
            // An answer to a question she had left open elsewhere, long ago.
            site.Local.Sessions.Discard(site.Local.Site.Crypto.Encrypt("left"), person: new ProviderPerson(FakeProvider.Issuer, "7", "x", ""));
        }
        if (what == "moved")
        {
            await site.Links.MoveAsync(ada, SignInLink.IdFor(FakeProvider.Issuer, "7", "jane.smith@contoso.example"), "jsmith", confirmed: true);
            site.NewBrowser();
            Assert.Equal("/groups", await site.SignInAsync(Jane()));
        }

        await site.Local.Sessions.RevokeEndedAsync();

        Assert.Empty(site.Provider.Revoked);
    }

    [Fact]
    public async Task Once_answered_in_one_tab_the_other_has_nothing_left_to_ask()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var (one, two) = (await AskedAsync(site, Jane()), await AskedAsync(site, Jane()));

        Assert.NotNull((await site.FirstTimes.NewAsync(one)).Principal);

        Assert.Null(await site.FirstTimes.FindAsync(two));
        Assert.Null((await ProveAsync(site, two)).Principal);
        Assert.Equal(["7 jane.smith@contoso.example"], await LinksAsync(site));
        Assert.NotNull(await site.Local.TrySignInAsync("jsmith"));
    }

    [Theory]
    [InlineData("no local accounts", "/groups")]
    [InlineData("nobody can sign in", "/groups")]
    [InlineData("older site", "/login?Problem=OlderSite")]
    public async Task Nobody_is_asked_where_it_would_be_no_use(string why, string expected)
    {
        await using var site = await ProviderSite.StartAsync(localAccounts: why != "no local accounts", time: _clock);
        if (why == "no local accounts")
        {
            using var other = new LocalSite("branch", _clock); // which has some, of no use here
            await other.SetUpAsync();
            await site.Local.Site.PullFromAsync(other.Site);
        }
        if (why == "older site")
        {
            await AdminAsync(site);
            site.Local.Replication.Peers.Add(new() { Name = "branch", Url = "http://branch" });
        }

        Assert.Equal(expected, await site.SignInAsync(Jane()));
        Assert.Null(site.PendingId);
    }

    [Fact]
    public async Task The_cookie_is_closed_to_scripts_and_other_sites_and_goes_nowhere_else()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        await AskedAsync(site, Jane());

        var cookie = site.PendingCookie!;

        Assert.True(cookie.HttpOnly);
        Assert.Equal("/login", cookie.Path);
        Assert.Equal(DateTime.MinValue, cookie.Expires);
        Assert.Contains("samesite=lax", site.LastSetCookies, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Whoever_signs_in_as_a_site_admin_with_an_old_password_is_one_only_if_the_provider_says_so()
    {
        var (site, ada) = await StartAsync();
        await using var _ = site;
        await site.Local.AddAsync(ada, "boss", siteAdmin: true);

        var outcome = await ProveAsync(site, await AskedAsync(site, Jane()), "boss");

        Assert.False(UserContext.FromPrincipal(outcome.Principal!).IsSiteAdmin);
        Assert.NotNull((await ProveAsync(site, await AskedAsync(site, new Someone("8", "ada.l")), "ada")).Problem); // the last one
        Assert.NotNull(await site.Local.TrySignInAsync("ada"));
    }

    [Fact]
    public async Task What_comes_up_during_the_question_is_said_as_it_is()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, Jane());
        site.Local.Replication.Peers.Add(new() { Name = "branch", Url = "http://branch" });

        Assert.Equal(ProviderSignInService.OlderSiteText, (await site.FirstTimes.FindAsync(id))!.Problem);
        Assert.Equal(ProviderSignInService.OlderSiteText, (await site.FirstTimes.NewAsync(id)).Problem);

        site.Local.Replication.Peers.Clear();
        Assert.Null((await site.FirstTimes.FindAsync(id))!.Problem); // and goes again
        await site.Local.Site.Groups.EnsurePersonalVaultAsync(TestSite.User("jane.smith@contoso.example"));
        Assert.Contains("not free any more", (await site.FirstTimes.NewAsync(id)).Problem);
    }

    [Theory]
    [InlineData("ryan@contoso.example", false)]
    [InlineData("ryan@contoso.example, ryan", true)]
    [InlineData("ryan", true)]
    public async Task A_site_admin_by_name_does_not_lose_that_by_proving_another(string admins, bool allowed)
    {
        var settings = ProviderSite.NewSettings();
        (settings.AdminClaim, settings.AdminValue, settings.AdminUsers) = ("", "", admins);
        var (site, ada) = await StartAsync(settings);
        await using var _ = site;
        await site.Local.AddAsync(ada, "ryan");

        var outcome = await ProveAsync(site, await AskedAsync(site, new Someone("7", "Ryan@contoso.example")), "ryan");

        if (allowed)
        {
            Assert.True(UserContext.FromPrincipal(outcome.Principal!).IsSiteAdmin);
        }
        else
        {
            Assert.Contains("Add 'ryan' to it first", outcome.Problem);
            Assert.Empty(await LinksAsync(site));
            Assert.NotNull(await site.Local.TrySignInAsync("ryan"));
        }
    }

    [Fact]
    public async Task Codes_switched_on_while_the_password_is_checked_are_not_passed_over()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, Jane());
        await using (var db = site.Local.Site.Db.CreateDbContext())
        {
            db.SecondFactors.Add(new SecondFactor
            {
                Id = DeterministicGuid.For("second-factor", "jsmith"), Username = "jsmith", EncryptedSecret = site.Local.Site.Crypto.Encrypt("ABCDEFGH"), IsDeleted = true,
            });
            await db.SaveChangesAsync();
        }
        var (looked, switchedOn) = (false, false);
        site.Hook.Before(sql => // after the look whether there are codes, before the link is made
        {
            var now = looked && sql.Contains("FROM \"Accounts\"");
            looked |= sql.Contains("FROM \"SecondFactors\"");
            return now;
        }, async () =>
        {
            await using var db = site.Local.Site.Db.CreateDbContext();
            await db.SecondFactors.ExecuteUpdateAsync(set => set.SetProperty(f => f.IsDeleted, false)); // does not wait for the write gate, which is taken by now
            switchedOn = true;
        });

        var outcome = await ProveAsync(site, id);

        Assert.True(switchedOn);
        Assert.NotNull(outcome.Problem);
        Assert.Empty(await LinksAsync(site));
        Assert.True(await site.Local.Codes.HasAsync("jsmith", default));
    }

    [Fact]
    public async Task Somebody_called_like_a_site_admin_of_here_can_prove_who_they_are()
    {
        var settings = ProviderSite.NewSettings();
        (settings.AdminClaim, settings.AdminValue, settings.AdminUsers) = ("", "", "ada"); // who keeps the account from before
        var (site, _) = await StartAsync(settings);
        await using var __ = site;

        var outcome = await ProveAsync(site, await AskedAsync(site, new Someone("66", "ada")), "jsmith"); // another Ada

        Assert.Null(outcome.Problem);
        var jane = UserContext.FromPrincipal(outcome.Principal!);
        Assert.Equal(("jsmith", false), (jane.Username, jane.IsSiteAdmin));
    }

    [Fact]
    public async Task A_clash_that_comes_up_during_the_question_is_said()
    {
        var (site, _) = await StartAsync();
        await using var __ = site;
        var id = await AskedAsync(site, Jane());
        await using (var db = site.Local.Site.Db.CreateDbContext()) // as another site brings them
        {
            foreach (var subject in new[] { "7", "8" })
            {
                db.SignInLinks.Add(new SignInLink { Id = SignInLink.IdFor(FakeProvider.Issuer, subject, "jane"), Provider = FakeProvider.Issuer, Subject = subject, Username = "jane" });
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(ProviderSignInService.ClashText, (await site.FirstTimes.FindAsync(id))!.Problem);
        Assert.Equal(ProviderSignInService.ClashText, (await site.FirstTimes.NewAsync(id)).Problem);
    }
}
