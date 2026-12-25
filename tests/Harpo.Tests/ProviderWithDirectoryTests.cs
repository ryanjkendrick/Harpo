using System.Net;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>A provider beside Active Directory: the one lets people in, the other says who they are.</summary>
public class ProviderWithDirectoryTests
{
    private static readonly IPAddress Address = IPAddress.Parse(LocalSite.Address);
    private static readonly UserContext Root = TestSite.User("root", siteAdmin: true);
    private static readonly TimeSpan Due = TimeSpan.FromMinutes(16);

    private readonly ManualTime _clock = new();
    private readonly FakeDirectory _ad = new();

    public ProviderWithDirectoryTests() =>
        _ad.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "ada", Password = "ada", DisplayName = "Ada of the directory", IsSiteAdmin = true });

    // Whatever the provider says about names and admins must not matter here.
    private static Someone Bob(string username = "bob.baker@contoso.example") =>
        new("7", username) { Token = { ["name"] = "Bob Baker", ["roles"] = "Harpo.Admin" } };

    private static OidcOptions Settings(string adminUsers = "") => new()
    {
        Authority = FakeProvider.Issuer, ClientId = FakeProvider.ClientId, ClientSecret = FakeProvider.Secret, PublicUrl = "http://localhost",
        UsernameClaim = "preferred_username", AdminClaim = "roles", AdminValue = "Harpo.Admin", AdminUsers = adminUsers, WithDirectory = true,
    };

    private Task<ProviderSite> StartAsync(bool proofOnly = false, bool localAccounts = false, string adminUsers = "") =>
        ProviderSite.StartAsync(Settings(adminUsers), localAccounts, _clock, directory: _ad, proofOnly: proofOnly);

    private static async Task<string> AskedAsync(ProviderSite site, Someone person)
    {
        site.NewBrowser();
        Assert.StartsWith("/login/first", await site.SignInAsync(person));
        return site.PendingId!;
    }

    private static Task<FirstSignInOutcome> ProveAsync(ProviderSite site, string id, string username = "bob", string? password = null) =>
        site.FirstTimes.ProveAsync(id, username, password ?? username, Address, default);

    private static async Task<UserContext> LinkedAsync(ProviderSite site, Someone person, string username = "bob") =>
        UserContext.FromPrincipal((await ProveAsync(site, await AskedAsync(site, person), username)).Principal!);

    /// <summary>The accounts of the directory that are kept under a username, whoever has it.</summary>
    private static async Task<List<string>> HoldersAsync(TestSite site, string username)
    {
        await using var db = site.Db.CreateDbContext();
        return await db.LinkedAccounts.Where(a => !a.IsDeleted && a.Username == username).OrderBy(a => a.FoundAtUtc).Select(a => a.DirectoryId).ToListAsync();
    }

    private string IdInDirectory(string username) => _ad.Users.DevUsers.Single(u => u.Username == username).Id;

    private static async Task<Guid> LinkIdAsync(ProviderSite site, string username) => (await site.Links.GetLinksAsync(Root)).Single(l => l.Username == username).Id;

    // ---- settings ----

    private static IConfiguration Configuration(params (string Key, string Value)[] more) => new ConfigurationBuilder().AddInMemoryCollection(
        new (string Key, string Value)[] { ("Auth:Mode", "Ldap"), ("Auth:Ldap:Server", "dc01"), ("Auth:Ldap:ServiceUser", "svc"), ("Auth:Oidc:Authority", "https://sso.example") }
            .Concat(more).GroupBy(s => s.Key).Select(s => KeyValuePair.Create(s.Key, (string?)s.Last().Value))).Build();

    [Theory]
    [InlineData("Ldap")]
    [InlineData("")]
    public void Both_can_be_set_together(string mode)
    {
        Assert.Equal(new SignInMethods(Directory: true, LocalAccounts: false, Provider: true), SignInMethods.Resolve(Configuration(("Auth:Mode", mode))));
        Assert.Equal(new SignInMethods(Directory: true, LocalAccounts: true, Provider: true, ProofOnly: true),
            SignInMethods.Resolve(Configuration(("Auth:Mode", mode), ("Auth:LocalAccounts", "true"), ("Auth:Ldap:PasswordSignIn", "false"))));
    }

    [Fact]
    public void The_provider_makes_nobody_a_site_admin_and_adding_the_directory_ends_the_sessions_from_before()
    {
        var claims = new ProviderClaims().Add([new System.Security.Claims.Claim("roles", "Harpo.Admin")]);
        Assert.True(ProviderSite.NewSettings().IsSiteAdmin(claims, "bob"));
        Assert.False(Settings().IsSiteAdmin(claims, "bob"));
        Assert.NotEqual(ProviderSite.NewSettings().SettingsStamp, Settings().SettingsStamp); // the same but for the directory
    }

    [Theory]
    [InlineData("Auth:Ldap:ServiceUser", " ", "Auth:Ldap:ServiceUser is missing")]
    [InlineData("Auth:Oidc:Authority", "", "Auth:Ldap:PasswordSignIn is false")] // or nobody could sign in
    [InlineData("Auth:Mode", "Oidc", "Auth:Ldap:PasswordSignIn is false")]
    public void What_would_keep_people_out_stops_the_start(string name, string value, string expected) => Assert.Contains(expected,
        Assert.Throws<InvalidOperationException>(() => SignInMethods.Resolve(Configuration(("Auth:Ldap:PasswordSignIn", "false"), (name, value)))).Message);

    [Fact]
    public void Settings_about_names_and_admins_are_not_needed_and_not_used()
    {
        var configuration = Configuration(("Auth:Oidc:ClientId", "harpo"), ("Auth:Oidc:ClientSecret", "s"), ("Auth:Oidc:PublicUrl", "https://harpo.example"),
            ("Auth:Oidc:AdminClaim", "roles"), ("Auth:Oidc:AdminUsers", "bob"));
        var beside = OidcOptions.Read(configuration, withDirectory: true);

        Assert.Empty(beside.Problems());
        Assert.Equal(["Auth:Oidc:AdminClaim", "Auth:Oidc:AdminUsers"], beside.Unused);
        Assert.Empty(beside.AdminList);
        Assert.Equal(2, OidcOptions.Read(configuration).Problems().Count); // no username claim, and half of the admin claim
        Assert.NotEqual(OidcOptions.Read(configuration).SettingsStamp, beside.SettingsStamp); // so everybody signs in again after the change
        Assert.Contains("WithDirectory is not a setting", Assert.Single(OidcOptions.Read(Configuration(("Auth:Oidc:ClientId", "harpo"), ("Auth:Oidc:ClientSecret", "s"),
            ("Auth:Oidc:PublicUrl", "https://harpo.example"), ("Auth:Oidc:UsernameClaim", "upn"), ("Auth:Oidc:WithDirectory", "true"))).Problems()));
    }

    [Fact]
    public async Task The_log_says_what_counts_and_that_passwords_still_do()
    {
        await using var site = await StartAsync();
        await using var strict = await StartAsync(proofOnly: true);

        await site.SaysAsync("so these settings do nothing: Auth:Oidc:UsernameClaim, Auth:Oidc:AdminClaim, Auth:Oidc:AdminValue");
        await site.SaysAsync("Site administrators: as Active Directory says");
        await strict.SaysAsync("Site administrators: as Active Directory says");
        Assert.Contains("Set Auth:Ldap:PasswordSignIn to false", site.Log);
        Assert.DoesNotContain("Auth:Ldap:PasswordSignIn", strict.Log);
    }

    // ---- the first time ----

    [Fact]
    public async Task Everybody_says_once_who_they_are_in_the_directory_and_keeps_their_vault()
    {
        await using var site = await StartAsync();
        var before = (await site.Local.TrySignInAsync("bob", "bob"))!;
        var vault = await site.Local.Groups.EnsurePersonalVaultAsync(before);

        var id = await AskedAsync(site, Bob());

        Assert.Empty(await site.WhoAsync());
        Assert.Equal(new FirstSignIn("Bob Baker", null, null, null), await site.FirstTimes.FindAsync(id));
        Assert.Equal("bob.baker@contoso.example", Assert.Single(await site.Links.GetRefusedAsync(Root)).Username); // whom a site admin can link, too
        Assert.Empty(await site.AuditAsync(AuditActions.SignInLinkRefuse));

        var bob = UserContext.FromPrincipal((await ProveAsync(site, id)).Principal!);

        Assert.Equal(("bob", false), (bob.Username, bob.IsSiteAdmin)); // a site admin only by what the provider says
        Assert.Equal(vault.Id, (await site.Local.Groups.EnsurePersonalVaultAsync(bob)).Id);
        Assert.Equal([IdInDirectory("bob")], await HoldersAsync(site.Local.Site, "bob"));
        Assert.Empty(await site.Links.GetRefusedAsync(Root));
        Assert.Contains("with their Active Directory password", Assert.Single(await site.AuditAsync(AuditActions.SignInLinkMake)).Detail);
        Assert.False(await site.Local.IsLiveAsync(before));
        Assert.Null(await site.Local.TrySignInAsync("bob", "bob")); // the password alone no longer does

        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob("renamed")));
        Assert.Contains("harpo:displayname=Bob Baker", await site.WhoAsync());
    }

    [Fact]
    public async Task Nobody_gets_the_name_the_provider_gives_them()
    {
        await using var site = await StartAsync();
        var id = await AskedAsync(site, Bob("ada")); // the site admin of the directory

        Assert.Null((await site.FirstTimes.FindAsync(id))!.NewUsername);
        Assert.Equal("Give your Active Directory username and password.", (await site.FirstTimes.NewAsync(id)).Problem);
        Assert.Equal("Invalid username or password.", (await ProveAsync(site, id, "ada", "bob")).Problem);
        Assert.Empty(await site.Links.GetLinksAsync(Root));
        Assert.Empty(await site.SessionsAsync());
    }

    [Fact]
    public async Task The_directory_says_who_is_a_site_admin()
    {
        await using var site = await StartAsync(adminUsers: "bob");

        Assert.True((await LinkedAsync(site, new Someone("1", "x"), "ada")).IsSiteAdmin);
        Assert.False((await LinkedAsync(site, Bob())).IsSiteAdmin);
        site.NewBrowser();
        await site.SignInAsync(Bob());
        Assert.DoesNotContain(await site.WhoAsync(), c => c.Contains(HarpoClaims.SiteAdminRole));
        site.NewBrowser();
        await site.SignInAsync(new Someone("1", "x"));
        Assert.Contains(await site.WhoAsync(), c => c.Contains(HarpoClaims.SiteAdminRole));
    }

    [Fact]
    public async Task A_name_that_is_linked_already_goes_to_nobody_else_by_password()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());

        var id = await AskedAsync(site, new Someone("8", "other"));

        Assert.Contains("another person's", (await ProveAsync(site, id)).Problem);
        Assert.Single(await site.Links.GetLinksAsync(Root));
    }

    [Fact]
    public async Task Nor_if_two_people_give_the_password_at_the_same_time()
    {
        await using var site = await StartAsync();
        var bob = (await _ad.AuthenticateAsync("bob", "bob", default))!; // both have passed the first check
        await site.Links.ProveAsync(new ProviderPerson(FakeProvider.Issuer, "7", "", "Bob"), bob, staysAdmin: false);

        var refusal = await Assert.ThrowsAsync<VaultValidationException>(() =>
            site.Links.ProveAsync(new ProviderPerson(FakeProvider.Issuer, "8", "", "Another"), bob, staysAdmin: false));

        Assert.Contains("another person's", refusal.Message);
        Assert.Single(await site.Links.GetLinksAsync(Root));
        await Assert.ThrowsAsync<VaultValidationException>(() => // nor without knowing which account it was
            site.Links.ProveAsync(new ProviderPerson(FakeProvider.Issuer, "9", "", "Ada"), new AuthResult("ada", "Ada", false), staysAdmin: false));
    }

    [Fact]
    public async Task Nobody_is_new_here_even_if_a_site_admin_links_them_while_they_are_asked()
    {
        await using var site = await StartAsync();
        var id = await AskedAsync(site, Bob());
        await site.Links.LinkAsync(Root, (await site.Links.GetRefusedAsync(Root)).Single().Id, "bob", confirmed: true);
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Disabled = true;

        Assert.Null(await site.FirstTimes.FindAsync(id)); // the page sends them back to the sign-in, which asks the directory
        Assert.Null((await site.FirstTimes.NewAsync(id)).Principal);
        Assert.Empty(await site.SessionsAsync());
    }

    [Fact]
    public async Task Codes_somebody_set_up_are_asked_for_and_stay()
    {
        await using var site = await StartAsync();
        var before = (await site.Local.TrySignInAsync("bob", "bob"))!;
        var key = site.Local.Codes.BeginSetup(before).Key;
        string Code() => Totp.Generate(Totp.Parse(key), _clock.GetUtcNow());
        await site.Local.Codes.ConfirmSetupAsync(before, Code(), "bob", null);
        _clock.Advance(TimeSpan.FromMinutes(1));
        var id = await AskedAsync(site, Bob());

        Assert.Equal(new FirstSignInOutcome(null), await ProveAsync(site, id));
        Assert.Equal("bob", (await site.FirstTimes.FindAsync(id))!.Proven);
        Assert.NotNull((await site.FirstTimes.CodeAsync(id, "000000", Address, default)).Problem);
        Assert.Empty(await site.Links.GetLinksAsync(Root));
        Assert.NotNull((await site.FirstTimes.CodeAsync(id, Code(), Address, default)).Principal);

        // Theirs, not of an account that is gone now: without the link the password would open Harpo again.
        Assert.True(await site.Local.Codes.HasAsync("bob"));
        await site.Links.MoveAsync(Root, await LinkIdAsync(site, "bob"), "ada", confirmed: true);
        await site.Links.MoveAsync(Root, await LinkIdAsync(site, "ada"), "bob", confirmed: true);
        Assert.True(await site.Local.Codes.HasAsync("bob"));
    }

    [Fact]
    public async Task An_account_kept_in_Harpo_goes_on_by_itself()
    {
        await using var site = await StartAsync(localAccounts: true);
        await site.Local.AddAsync(Root, "emergency", siteAdmin: true);
        var id = await AskedAsync(site, Bob());

        Assert.Contains("kept in Harpo", (await ProveAsync(site, id, "emergency", LocalSite.Password)).Problem);
        var refused = (await site.Links.GetRefusedAsync(Root)).Single().Id;
        Assert.Contains("kept in Harpo", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.LinkAsync(Root, refused, "emergency", confirmed: true))).Message);

        Assert.NotNull(await site.Local.TrySignInAsync("emergency"));
        Assert.NotNull((await ProveAsync(site, id)).Principal);
    }

    // ---- passwords that only say who somebody is ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task With_password_sign_in_off_a_directory_password_only_says_who_somebody_is(bool localAccounts)
    {
        await using var site = await StartAsync(proofOnly: true, localAccounts: localAccounts);
        Assert.Equal(localAccounts, site.Local.Methods.Passwords);

        Assert.Null(await site.Local.TrySignInAsync("bob", "bob"));
        Assert.Null(await site.Local.TrySignInAsync("CORP\\bob", "bob"));
        Assert.Empty(_ad.Asked); // so nobody can try passwords of the directory here either

        Assert.Equal("bob", (await LinkedAsync(site, Bob())).Username);
        if (localAccounts)
        {
            await site.Local.AddAsync(Root, "emergency");
            Assert.NotNull(await site.Local.TrySignInAsync("emergency"));
        }
    }

    [Fact]
    public async Task Turning_password_sign_in_off_ends_what_was_opened_with_a_password()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        var ada = (await site.Local.TrySignInAsync("ada", "ada"))!;

        var after = site.Local.SessionsWith(_ad, site.Local.Methods with { ProofOnly = true });
        await after.EndOutdatedAsync();

        Assert.False(await site.Local.IsLiveAsync(ada));
        Assert.True(await site.Local.IsLiveAsync(bob));
        await Assert.ThrowsAsync<SessionRefusedException>(() => after.CreateAsync(new AuthResult("ada", "Ada", true)));
    }

    [Theory]
    [InlineData(true, false, false, false, typeof(LdapAuthenticator), typeof(LdapAuthenticator))]
    [InlineData(true, true, false, false, typeof(DirectoryAndLocalAuthenticator<LdapAuthenticator>), typeof(DirectoryAndLocalAuthenticator<LdapAuthenticator>))]
    [InlineData(true, false, true, false, typeof(LdapAuthenticator), typeof(LdapAuthenticator))]
    [InlineData(true, false, true, true, typeof(NoPasswords), typeof(LdapAuthenticator))]
    [InlineData(true, true, true, false, typeof(DirectoryAndLocalAuthenticator<LdapAuthenticator>), typeof(DirectoryAndLocalAuthenticator<LdapAuthenticator>))]
    [InlineData(true, true, true, true, typeof(LocalAuthenticator), typeof(DirectoryAndLocalAuthenticator<LdapAuthenticator>))]
    [InlineData(false, true, false, false, typeof(LocalAuthenticator), typeof(LocalAuthenticator))]
    [InlineData(false, false, true, false, typeof(NoPasswords), typeof(NoPasswords))]
    [InlineData(false, true, true, false, typeof(LocalAuthenticator), typeof(LocalAuthenticator))]
    public void What_checks_passwords_on_the_form_and_at_the_question(bool directory, bool local, bool provider, bool proofOnly, Type form, Type question)
    {
        using var site = new TestSite("hq");
        var services = new ServiceCollection().AddLogging().AddSingleton<IDbContextFactory<HarpoDbContext>>(site.Db).AddSingleton(site.Crypto)
            .AddSingleton(new LocalPasswords(site.Crypto, Options.Create(new LocalPasswordOptions())))
            .AddSingleton(Options.Create(new LdapOptions { Server = "dc.invalid", SearchBase = "DC=corp", ServiceUser = "svc", ServicePassword = "x" }));
        using var built = services.AddSignInMethods(new SignInMethods(directory, local, Provider: provider, ProofOnly: proofOnly)).BuildServiceProvider();

        Assert.IsType(form, built.GetRequiredService<IAuthenticator>());
        Assert.IsType(question, built.GetRequiredService<OldPasswords>().Authenticator);
        Assert.IsType(question, built.GetRequiredService<IAccountStatus>()); // who may stay does not depend on how they came in
    }

    // ---- who may stay ----

    [Fact]
    public async Task The_directory_is_asked_who_may_stay_and_the_provider_is_not()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        site.NewBrowser();
        Assert.Equal("openid profile email", site.Provider.Asked(await site.GoAsync("/login/provider"))["scope"]); // no more than it needs
        await site.SignInAsync(Bob());
        Assert.All(await site.SessionsAsync(), s => Assert.Equal("", s.EncryptedRefreshToken));
        var asked = site.Provider.Requests;
        site.Provider.RefreshTokens.Clear();

        await site.SweepAsync(Due);
        Assert.Equal(2, (await site.SessionsAsync()).Count);

        // Busy, they stay as long as anybody from the directory.
        for (var hours = 0; hours < 10; hours++)
        {
            await site.SweepAsync(TimeSpan.FromHours(1));
            Assert.True(await site.Local.IsLiveAsync(bob));
        }
        Assert.Equal(asked, site.Provider.Requests);

        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        await site.SweepAsync(Due);
        Assert.Empty(await site.SessionsAsync());
        Assert.Contains(site.Local.Sessions.TakeEnded(), e => e is { Username: "bob", Reason: EndedSessions.Disabled });
    }

    [Fact]
    public async Task Another_role_in_the_directory_ends_the_session()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());

        _ad.Users.DevUsers.Single(u => u.Username == "bob").IsSiteAdmin = true;
        await site.SweepAsync(Due);

        Assert.False(await site.Local.IsLiveAsync(bob));
        Assert.Contains(site.Local.Sessions.TakeEnded(), e => e.Reason == EndedSessions.RoleChanged);
    }

    [Fact]
    public async Task Whoever_is_disabled_in_the_directory_does_not_get_in_though_the_provider_lets_them()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        site.NewBrowser();

        Assert.Equal("/login?Problem=NotInDirectory", await site.SignInAsync(Bob()));

        Assert.Empty(await site.WhoAsync());
        Assert.Contains("disabled or expired in the directory", Assert.Single(await site.AuditAsync(AuditActions.SignInLinkRefuse)).Detail);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("0", false)]
    [InlineData("9223372036854775807", false)] // both mean never
    [InlineData("not a number", false)]
    [InlineData("134115264000000000", false)] // 2025-12-31, the very moment before
    [InlineData("134115263999999999", true)]
    [InlineData("116444736000000000", true)]
    public void An_account_ends_on_its_date(string? accountExpires, bool expired) =>
        Assert.Equal(expired, LdapAuthenticator.HasExpired(accountExpires, DateTime.FromFileTimeUtc(134115264000000000).AddTicks(-1)));

    /// <summary>"bob" is called "bob.baker" now, and somebody new, a site admin, is "bob".</summary>
    private void RenameAndReuse()
    {
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Username = "bob.baker";
        _ad.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "bob", Password = "robert", DisplayName = "Robert Newman", IsSiteAdmin = true });
    }

    [Fact]
    public void What_the_directory_says_of_a_name_goes_for_one_account_only()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        LdapAuthenticator.FoundAccount bob = new("512", "0", IsSiteAdmin: true, "b"), robert = bob with { Id = "r" };
        RevalidationResult Of(params LdapAuthenticator.FoundAccount[] found) => LdapAuthenticator.Judge(found, now);

        Assert.Equal(RevalidationResult.Active(true, "b"), Of(bob));
        Assert.Equal(RevalidationResult.Disabled, Of());
        Assert.Equal(RevalidationResult.Disabled, Of(bob with { UserAccountControl = "514" }));
        Assert.Equal(RevalidationResult.Disabled, Of(bob with { AccountExpires = now.AddDays(-1).ToFileTimeUtc().ToString() }));
        Assert.Equal(RevalidationResult.Active(true, "b"), Of(bob with { AccountExpires = now.AddDays(1).ToFileTimeUtc().ToString() }));
        Assert.Equal(RevalidationResult.Unavailable, Of(bob with { UserAccountControl = null }));
        Assert.Equal(RevalidationResult.Unavailable, Of(bob, robert));
    }

    [Fact]
    public async Task Whoever_gets_a_username_in_the_directory_later_does_not_share_it_with_the_one_who_had_it()
    {
        await using var site = await StartAsync();
        var before = await LinkedAsync(site, Bob());
        var group = await site.Local.Groups.CreateGroupAsync(Root, "Ops", "");
        RenameAndReuse();

        // Signed in, until the directory is asked the next time.
        await site.SweepAsync(Due);
        Assert.False(await site.Local.IsLiveAsync(before));
        Assert.Contains(site.Local.Sessions.TakeEnded(), e => e is { Username: "bob", Reason: EndedSessions.LinkUnproven, Count: 1 });

        // Not let in again with the rights of the other, but asked who they are, and why.
        var id = await AskedAsync(site, Bob());
        Assert.Empty(await site.SessionsAsync());
        Assert.Equal(new FirstSignIn("Bob Baker", null, null, null, Known: "bob", IsAnother: true), await site.FirstTimes.FindAsync(id));
        Assert.Contains("another account has the username", Assert.Single(await site.AuditAsync(AuditActions.SignInLinkRefuse)).Detail);
        Assert.Contains("already use Harpo as 'bob'", (await ProveAsync(site, id, "bob.baker", "bob")).Problem);
        Assert.NotNull((await site.FirstTimes.NewAsync(id)).Problem);

        // The other cannot take over what is Bob's, and nobody is added to a group by mistake.
        Assert.Contains("another person's", (await ProveAsync(site, await AskedAsync(site, new Someone("8", "robert")), "bob", "robert")).Problem);
        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));
        Assert.Contains("'bob' is Robert Newman now, but in Harpo the name still belongs to Bob Baker",
            (await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer))).Message);

        await site.Links.MoveAsync(Root, await LinkIdAsync(site, "bob"), "bob.baker", confirmed: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));
        Assert.DoesNotContain(await site.WhoAsync(), c => c.Contains(HarpoClaims.SiteAdminRole));
    }

    [Fact]
    public async Task An_account_that_was_deleted_and_made_again_is_confirmed_with_its_password()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        _ad.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "bob", Password = "new", DisplayName = "Bob again" });

        var id = await AskedAsync(site, Bob());
        Assert.NotNull((await ProveAsync(site, id, "bob", "new")).Principal);

        Assert.Equal(2, (await HoldersAsync(site.Local.Site, "bob")).Count);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));
    }

    [Fact]
    public async Task At_a_site_with_another_directory_they_prove_the_name_there_too()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var other = new FakeDirectory();
        other.Users.DevUsers.Single().Password = "other";
        other.Users.DevUsers.Single().IsSiteAdmin = true;
        await using var branch = await ProviderSite.StartAsync(Settings(), time: _clock, directory: other);
        await branch.Local.Site.PullFromAsync(site.Local.Site, viaJson: true);

        var id = await AskedAsync(branch, Bob());
        Assert.NotNull((await ProveAsync(branch, id, "bob", "bob")).Problem);
        Assert.True(UserContext.FromPrincipal((await ProveAsync(branch, id, "bob", "other")).Principal!).IsSiteAdmin);

        // Which does not make the first site ask again.
        await site.Local.Site.PullFromAsync(branch.Local.Site, viaJson: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));
        branch.NewBrowser();
        Assert.Equal("/groups", await branch.SignInAsync(Bob()));
    }

    [Fact]
    public async Task A_sign_in_the_directory_refuses_does_not_count_as_one()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var last = (await site.Links.GetLinksAsync(Root)).Single().LastSignInUtc;
        _clock.Advance(TimeSpan.FromDays(3));
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Disabled = true;
        site.NewBrowser();
        await site.SignInAsync(Bob());
        Assert.Equal(last, (await site.Links.GetLinksAsync(Root)).Single().LastSignInUtc);

        _ad.Users.DevUsers.Single(u => u.Username == "bob").Disabled = false;
        await site.SignInAsync(Bob());
        Assert.Equal(_clock.GetUtcNow().UtcDateTime, (await site.Links.GetLinksAsync(Root)).Single().LastSignInUtc);
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("another")]
    [InlineData("down")]
    [InlineData("no admin")]
    public async Task The_directory_is_asked_again_when_the_code_comes_later_than_the_password(string meanwhile)
    {
        await using var site = await StartAsync();
        var before = (await site.Local.TrySignInAsync("ada", "ada"))!;
        var key = site.Local.Codes.BeginSetup(before).Key;
        string Code() => Totp.Generate(Totp.Parse(key), _clock.GetUtcNow());
        await site.Local.Codes.ConfirmSetupAsync(before, Code(), "ada", null);
        var id = await AskedAsync(site, new Someone("1", "x"));
        Assert.Equal(new FirstSignInOutcome(null), await ProveAsync(site, id, "ada"));
        _clock.Advance(TimeSpan.FromMinutes(5));
        var ada = _ad.Users.DevUsers.Single(u => u.Username == "ada");
        (ada.Disabled, _ad.Down, ada.IsSiteAdmin, ada.Id) = (meanwhile == "disabled", meanwhile == "down", meanwhile != "no admin", meanwhile == "another" ? "another" : ada.Id);

        var outcome = await site.FirstTimes.CodeAsync(id, Code(), Address, default);

        if (meanwhile == "no admin")
        {
            Assert.False(UserContext.FromPrincipal(outcome.Principal!).IsSiteAdmin);
            return;
        }
        Assert.Contains(meanwhile == "down" ? "cannot be reached" : "was changed just now", outcome.Problem);
        Assert.Empty(await site.Links.GetLinksAsync(Root));
        _ad.Down = false;
        Assert.Equal(meanwhile == "down", (await site.FirstTimes.CodeAsync(id, Code(), Address, default)).Principal is not null); // the code was not used up
    }

    [Fact]
    public async Task With_the_directory_down_nobody_gets_in_on_the_word_of_the_provider()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var id = await AskedAsync(site, new Someone("1", "x"));
        _ad.Down = true;
        site.NewBrowser();

        Assert.Equal("/login?Problem=DirectoryUnreachable", await site.SignInAsync(Bob()));
        Assert.Equal("The directory is down.", (await ProveAsync(site, id, "ada")).Problem);

        _ad.Down = false;
        Assert.Equal("/groups", await site.SignInAsync(Bob()));
        Assert.NotNull((await ProveAsync(site, id, "ada")).Principal); // and need not start again
    }

    // ---- a site admin says who somebody is ----

    [Fact]
    public async Task A_site_admin_sees_who_has_the_name_in_the_directory_before_linking()
    {
        await using var site = await StartAsync();
        await AskedAsync(site, Bob());
        var refused = (await site.Links.GetRefusedAsync(Root)).Single().Id;

        var question = await ConfirmingAdmin.QuestionAsync(() => site.Links.LinkAsync(Root, refused, " BOB "));
        Assert.Contains("In Active Directory, 'bob' is Bob of the directory. The Active Directory password alone no longer opens Harpo", question);
        Assert.Contains("'ada' is Ada of the directory, a site administrator.", await ConfirmingAdmin.QuestionAsync(() => site.Links.LinkAsync(Root, refused, "ada")));
        Assert.Contains("no 'nobody' in Active Directory", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.LinkAsync(Root, refused, "nobody"))).Message);

        await site.Links.LinkAsync(Root, refused, "bob", confirmed: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));
        Assert.Contains("harpo:displayname=Bob Baker", await site.WhoAsync());
    }

    [Fact]
    public async Task Without_an_answer_from_the_directory_a_site_admin_links_nobody()
    {
        await using var site = await StartAsync();
        await AskedAsync(site, Bob());
        var refused = (await site.Links.GetRefusedAsync(Root)).Single().Id;
        var answer = await ConfirmingAdmin.AnswerAsync(() => site.Links.LinkAsync(Root, refused, "bob", null));

        _ad.Down = true;
        Assert.Contains("cannot be asked", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.LinkAsync(Root, refused, "bob", answer))).Message);
        _ad.Down = false;
        _ad.Users.DevUsers.Single(u => u.Username == "bob").IsSiteAdmin = true; // somebody more powerful than what the yes was to
        Assert.Contains("a site administrator", await ConfirmingAdmin.QuestionAsync(() => site.Links.LinkAsync(Root, refused, "bob", answer)));
        Assert.Empty(await site.Links.GetLinksAsync(Root));
    }

    [Fact]
    public async Task A_site_admin_does_not_make_themselves_somebody_who_is_none()
    {
        await using var site = await StartAsync();
        var ada = await LinkedAsync(site, new Someone("1", "x"), "ada");

        var refusal = await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.MoveAsync(ada, ada.LinkId!.Value, "bob", confirmed: true));

        Assert.Contains("would not be a site administrator any more", refusal.Message);
        Assert.True(await site.Local.IsLiveAsync(ada));
    }

    [Fact]
    public async Task A_site_admin_links_nobody_to_an_account_that_is_disabled()
    {
        await using var site = await StartAsync();
        await AskedAsync(site, Bob());
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Disabled = true;

        var refusal = await Assert.ThrowsAsync<VaultValidationException>(async () =>
            await site.Links.LinkAsync(Root, (await site.Links.GetRefusedAsync(Root)).Single().Id, "bob", confirmed: true));

        Assert.Contains("disabled in Active Directory", refusal.Message);
        Assert.Empty(await site.Links.GetLinksAsync(Root));
    }

    [Fact]
    public async Task Nor_to_one_that_is_disabled_between_two_questions_to_the_directory()
    {
        await using var site = await StartAsync();
        await AskedAsync(site, Bob());
        _ad.AfterLookup = () => _ad.Users.DevUsers.Single(u => u.Username == "bob").Disabled = true;

        Assert.Contains("disabled in Active Directory", (await Assert.ThrowsAsync<VaultValidationException>(async () =>
            await site.Links.LinkAsync(Root, (await site.Links.GetRefusedAsync(Root)).Single().Id, "bob", null))).Message); // not even a question
    }

    [Fact]
    public async Task A_yes_does_not_count_for_another_account_that_reads_the_same()
    {
        await using var site = await StartAsync();
        await AskedAsync(site, Bob());
        var refused = (await site.Links.GetRefusedAsync(Root)).Single().Id;
        var answer = await ConfirmingAdmin.AnswerAsync(() => site.Links.LinkAsync(Root, refused, "bob", null));
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Id = "another";

        await Assert.ThrowsAsync<LinkQuestionException>(() => site.Links.LinkAsync(Root, refused, "bob", answer));
        // Nor is one account shown and another one linked, if the name changes hands between two questions to the directory.
        _ad.AfterLookup = () => _ad.Users.DevUsers.Single(u => u.Username == "bob").Id = "a third";
        Assert.Contains("cannot be asked", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.LinkAsync(Root, refused, "bob", confirmed: true))).Message);
        Assert.Empty(await site.Links.GetLinksAsync(Root));
    }

    [Fact]
    public async Task The_only_site_admin_can_change_from_the_name_another_site_gave_them()
    {
        await using var elsewhere = await LinkedElsewhereAsync("ada.lovelace");
        await using var site = await StartAsync();
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        var ada = (await site.Local.TrySignInAsync("ada", "ada"))!;
        var link = await LinkIdAsync(site, "ada.lovelace");

        Assert.Contains("or to remove 'ada.lovelace' from single sign-on", (await ProveAsync(site, await AskedAsync(site, Bob()), "ada")).Problem);
        Assert.Contains("first remove 'ada.lovelace' from single sign-on",
            (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.MoveAsync(ada, link, "ada", confirmed: true))).Message);

        await site.Links.RemoveAsync(ada, link);
        Assert.True((await LinkedAsync(site, Bob(), "ada")).IsSiteAdmin);
    }

    [Fact]
    public async Task A_name_that_is_also_a_local_account_is_called_that_and_not_disabled()
    {
        await using var elsewhere = await LinkedElsewhereAsync("bob");
        await using var site = await StartAsync(localAccounts: true);
        var bob = _ad.Users.DevUsers.Single(u => u.Username == "bob");
        _ad.Users.DevUsers.Remove(bob);
        await site.Local.AddAsync(Root, "bob");
        _ad.Users.DevUsers.Add(bob); // the directory came to have the name later
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);

        var refusal = await Assert.ThrowsAsync<VaultValidationException>(async () => await site.Links.KeepAsync(Root, await LinkIdAsync(site, "bob"), confirmed: true));

        Assert.Contains("'bob' is an account kept in Harpo", refusal.Message);
    }

    [Fact]
    public async Task Without_the_provider_the_log_counts_whom_that_shuts_out()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        Assert.Equal(0, await site.Links.CountCutOffAsync());

        var after = new SignInLinkService(site.Local.Site.Db, site.Local.Sessions, site.Local.Site.Audit, site.Local.Tracker, Options.Create(site.Local.Replication), _clock);
        Assert.Equal(1, await after.CountCutOffAsync());
        await after.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        Assert.Equal(0, await after.CountCutOffAsync());
        Assert.NotNull(await site.Local.TrySignInAsync("bob", "bob")); // whose password works again
    }

    [Fact]
    public async Task Somebody_renamed_in_the_directory_is_linked_to_the_new_name()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Username = "bob.baker";
        site.NewBrowser();
        Assert.Equal("/login?Problem=NotInDirectory", await site.SignInAsync(Bob()));

        await site.Links.MoveAsync(Root, await LinkIdAsync(site, "bob"), "bob.baker", confirmed: true);

        Assert.Equal("/groups", await site.SignInAsync(Bob()));
    }

    [Fact]
    public async Task After_a_link_is_removed_the_password_says_again_who_somebody_is()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());

        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));

        Assert.Equal([IdInDirectory("bob")], await HoldersAsync(site.Local.Site, "bob"));
        Assert.Empty(await site.SessionsAsync());
        Assert.NotNull(await site.Local.TrySignInAsync("bob", "bob")); // it is still the same account
        Assert.NotNull((await ProveAsync(site, await AskedAsync(site, Bob()))).Principal);
    }

    // ---- the username of somebody who is not linked to it any more ----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_somebody_leaves_under_a_username_is_not_for_the_next_account_that_gets_it(bool moved)
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        await site.Local.Groups.EnsurePersonalVaultAsync(bob);
        RenameAndReuse();
        var link = await LinkIdAsync(site, "bob");
        await (moved ? site.Links.MoveAsync(Root, link, "bob.baker", confirmed: true) : site.Links.RemoveAsync(Root, link));

        var id = await AskedAsync(site, new Someone("8", "robert"));
        Assert.Contains("Another account had that username before", (await ProveAsync(site, id, "bob", "robert")).Problem);
        var form = await site.Local.SignIn.WithPasswordAsync("bob", "robert", Address, default);
        Assert.Contains("Another account had your username before", form.Error);
        Assert.Null(form.Principal);
        Assert.Empty(await site.SessionsAsync());

        // The one who had it goes on under the new name.
        site.NewBrowser();
        if (!moved)
        {
            Assert.NotNull((await ProveAsync(site, await AskedAsync(site, Bob()), "bob.baker", "bob")).Principal);
        }
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));

        // A site admin is told whose it was, and what comes with it. After that yes nobody is asked again.
        var robert = (await site.Links.GetRefusedAsync(Root)).Single(r => r.Subject == "8").Id;
        var question = await ConfirmingAdmin.QuestionAsync(() => site.Links.LinkAsync(Root, robert, "bob"));
        Assert.Contains("It was another account in Active Directory that 'bob' was for Bob Baker, 7 at", question);
        Assert.Contains("a personal vault", question);
        await site.Links.LinkAsync(Root, robert, "bob", confirmed: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(new Someone("8", "robert")));
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Id = "made-again";
        Assert.NotNull((await ProveAsync(site, await AskedAsync(site, new Someone("8", "robert")), "bob", "robert")).Principal);
    }

    [Fact]
    public async Task An_account_made_again_after_the_link_was_removed_needs_a_site_admin()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        _ad.Users.DevUsers.Single(u => u.Username == "bob").Id = "made-again";

        Assert.Contains("Another account had that username before", (await ProveAsync(site, await AskedAsync(site, Bob()))).Problem);

        Assert.Contains("It was another account", await ConfirmingAdmin.QuestionAsync(async () => await site.Links.KeepAsync(Root, await LinkIdAsync(site, "bob"))));
        await site.Links.KeepAsync(Root, await LinkIdAsync(site, "bob"), confirmed: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(Bob()));

        _ad.Users.DevUsers.Single(u => u.Username == "bob").Id = "and-again"; // while the link is there, the password is enough
        Assert.NotNull((await ProveAsync(site, await AskedAsync(site, Bob()))).Principal);
    }

    [Fact]
    public async Task A_username_two_accounts_have_had_goes_to_neither_by_itself()
    {
        await using var site = await StartAsync();
        await HadByTwoAsync(site);

        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));
        Assert.Contains("Another account had that username before", (await ProveAsync(site, await AskedAsync(site, new Someone("8", "robert")), "bob", "robert")).Problem);
    }

    [Fact]
    public async Task An_account_kept_in_harpo_can_have_a_username_that_was_somebodys_in_the_directory()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        using var branch = new LocalSite("branch", _clock);
        await branch.Site.PullFromAsync(site.Local.Site);

        var link = await branch.Accounts.CreateAsync(Root, "bob", "", false, confirmNameInUse: true);
        await branch.Accounts.UseLinkAsync(link.Secret, LocalSite.Password, LocalSite.Address);

        Assert.NotNull(await branch.TrySignInAsync("bob"));
    }

    [Fact]
    public async Task Giving_a_name_back_says_so_if_the_directory_has_given_it_to_somebody_else()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        RenameAndReuse();

        // Also while the link is there: a yes would make them that account, with its rights.
        var link = await LinkIdAsync(site, "bob");
        Assert.Contains("This one may be another person's", await ConfirmingAdmin.QuestionAsync(() => site.Links.KeepAsync(Root, link)));
        await site.Links.RemoveAsync(Root, link);
        var question = await ConfirmingAdmin.QuestionAsync(() => site.Links.KeepAsync(Root, link));
        Assert.Contains("'bob' is Robert Newman, a site administrator", question);
        Assert.Contains("This one may be another person's", question);
    }

    [Fact]
    public async Task At_a_site_with_passwords_alone_a_site_admin_frees_the_username()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        await site.Local.Groups.EnsurePersonalVaultAsync(bob);
        var link = await LinkIdAsync(site, "bob");
        using var branch = new LocalSite("branch", _clock, _ad, localAccounts: false);
        var links = new SignInLinkService(branch.Site.Db, branch.Sessions, branch.Site.Audit, branch.Tracker, Options.Create(branch.Replication), _clock);
        RenameAndReuse();
        var early = (await branch.TrySignInAsync("bob", "robert"))!; // before the branch has heard of Bob
        await site.Links.MoveAsync(Root, link, "bob.baker", confirmed: true);
        await branch.Site.PullFromAsync(site.Local.Site, viaJson: true);

        _ad.Down = true; // as if there were no service account to ask it with
        await branch.Sessions.EndOutdatedAsync();
        _ad.Down = false;
        Assert.False(await branch.IsLiveAsync(early));
        Assert.Contains(branch.Sessions.TakeEnded(), e => e is { Username: "bob", Reason: EndedSessions.NameReused, Count: 1 });
        Assert.Null(await branch.TrySignInAsync("bob", "robert"));
        var baker = (await branch.SignIn.WithPasswordAsync("bob.baker", "bob", Address, default)).Error;
        Assert.Contains("single sign-on, which this site does not have", baker);

        Assert.Equal([("bob", true), ("bob.baker", true)], (await links.GetLinksAsync(Root)).Select(l => (l.Username, l.HoldsName)));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => links.FreeAsync(TestSite.User("eve"), link));
        await links.FreeAsync(Root, link);
        Assert.False((await links.GetLinksAsync(Root)).First().HoldsName);
        Assert.Contains("free already", (await Assert.ThrowsAsync<VaultValidationException>(() => links.FreeAsync(Root, link))).Message);
        Assert.NotNull(await branch.TrySignInAsync("bob", "robert"));
        await using (var db = branch.Site.Db.CreateDbContext())
        {
            Assert.Contains("for whoever has it in Active Directory, with a personal vault", (await db.AuditEvents.SingleAsync(e => e.Action == AuditActions.SignInLinkFree)).Detail);
        }

        // At every site, and for proving the name there.
        await site.Local.Site.PullFromAsync(branch.Site, viaJson: true);
        Assert.NotNull((await ProveAsync(site, await AskedAsync(site, new Someone("8", "robert")), "bob", "robert")).Principal);
    }

    [Fact]
    public async Task An_account_nobody_can_tell_from_others_gets_no_name_that_was_somebodys()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        site.NewBrowser();
        _ad.HidesIds = true; // objectGUID cannot be read

        Assert.Equal("/login?Problem=DirectoryUnreachable", await site.SignInAsync(Bob()));
        await site.SaysAsync("cannot read objectGUID");
        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        Assert.Null(await site.Local.TrySignInAsync("bob", "bob"));
        Assert.NotNull(await site.Local.TrySignInAsync("ada", "ada")); // whose name was nobody's
    }

    private SignInLinkService LinksOf(LocalSite site) =>
        new(site.Site.Db, site.Sessions, site.Site.Audit, site.Tracker, Options.Create(site.Replication), _clock);

    private static async Task<Guid> RefusedIdAsync(ProviderSite site, string subject) => (await site.Links.GetRefusedAsync(Root)).Single(r => r.Subject == subject).Id;

    private static async Task SyncAsync(ProviderSite one, ProviderSite other)
    {
        await one.Local.Site.PullFromAsync(other.Local.Site, viaJson: true);
        await other.Local.Site.PullFromAsync(one.Local.Site, viaJson: true);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_link_removed_where_nobody_knows_yet_whose_account_it_is_still_keeps_the_name_for_them(bool moved)
    {
        await using var elsewhere = await LinkedElsewhereAsync("bob");
        await using var site = await StartAsync();
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site, viaJson: true);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await LinkedAsync(site, Bob());
        _clock.Advance(TimeSpan.FromMinutes(1));
        var link = await LinkIdAsync(elsewhere, "bob");
        await (moved ? elsewhere.Links.MoveAsync(Root, link, "bob.baker", confirmed: true) : elsewhere.Links.RemoveAsync(Root, link));

        await SyncAsync(site, elsewhere);
        RenameAndReuse();

        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));
        Assert.Contains("Another account had that username before", (await ProveAsync(site, await AskedAsync(site, new Someone("8", "robert")), "bob", "robert")).Problem);
        Assert.True((await elsewhere.Links.GetLinksAsync(Root)).Single(l => l.Id == link).HoldsName);
    }

    [Fact]
    public async Task What_two_sites_with_different_directories_find_before_they_sync_both_counts()
    {
        await using var elsewhere = await LinkedElsewhereAsync("bob");
        await using var site = await StartAsync();
        await using var branch = await ProviderSite.StartAsync(Settings(), time: _clock, directory: new FakeDirectory());
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        await branch.Local.Site.PullFromAsync(elsewhere.Local.Site);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await LinkedAsync(site, Bob());
        _clock.Advance(TimeSpan.FromMinutes(1));
        await LinkedAsync(branch, Bob());

        await SyncAsync(site, branch);

        foreach (var one in (ProviderSite[])[site, branch])
        {
            one.NewBrowser();
            Assert.Equal("/groups", await one.SignInAsync(Bob()));
        }
    }

    [Fact]
    public async Task Freeing_a_username_does_not_undo_a_proof_this_site_has_not_heard_of()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var link = await LinkIdAsync(site, "bob");
        await site.Links.RemoveAsync(Root, link);
        await using var branch = await StartAsync();
        await branch.Local.Site.PullFromAsync(site.Local.Site);
        _clock.Advance(TimeSpan.FromMinutes(1));
        var bob = await LinkedAsync(site, Bob());
        _clock.Advance(TimeSpan.FromMinutes(1));
        await branch.Links.FreeAsync(Root, link);

        await SyncAsync(site, branch);
        await site.SweepAsync(Due);

        Assert.True(await site.Local.IsLiveAsync(bob));
        branch.NewBrowser();
        Assert.Equal("/groups", await branch.SignInAsync(Bob()));
        await site.Links.RemoveAsync(Root, link);
        RenameAndReuse();
        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));
    }

    [Fact]
    public async Task Whose_a_username_was_is_kept_however_often_the_link_is_removed_and_given_back()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var link = await LinkIdAsync(site, "bob");
        await site.Links.RemoveAsync(Root, link);
        await using var elsewhere = await ProviderSite.StartAsync(time: _clock);
        await elsewhere.Local.Site.PullFromAsync(site.Local.Site);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await elsewhere.Links.KeepAsync(Root, link, confirmed: true); // which says nothing of the directory
        await elsewhere.Links.RemoveAsync(Root, link);
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);

        Assert.Equal([IdInDirectory("bob")], await HoldersAsync(site.Local.Site, "bob"));
        RenameAndReuse();
        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));
    }

    /// <summary>"bob" was Bob's, then Robert's, and neither has a link any more. Returns Robert's.</summary>
    private async Task<Guid> HadByTwoAsync(ProviderSite site)
    {
        await LinkedAsync(site, Bob());
        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        RenameAndReuse();
        await AskedAsync(site, new Someone("8", "robert"));
        await site.Links.LinkAsync(Root, await RefusedIdAsync(site, "8"), "bob", confirmed: true);
        var link = (await site.Links.GetLinksAsync(Root)).Single(l => l.State != LinkState.Removed);
        Assert.True(link.WasAnothers);
        await site.Links.RemoveAsync(Root, link.Id);
        return link.Id;
    }

    [Fact]
    public async Task Freeing_a_username_frees_it_from_everybody_who_had_it()
    {
        await using var site = await StartAsync();
        var link = await HadByTwoAsync(site);
        Assert.Null(await site.Local.TrySignInAsync("bob", "robert"));

        await site.Links.FreeAsync(Root, link);

        Assert.NotNull(await site.Local.TrySignInAsync("bob", "robert"));
        Assert.DoesNotContain(await site.Links.GetLinksAsync(Root), l => l.HoldsName || l.WasAnothers);
        var said = Assert.Single(await site.AuditAsync(AuditActions.SignInLinkFree)).Detail;
        Assert.Contains("; was 7 at", said);
        Assert.Contains("; was 8 at", said);
    }

    [Fact]
    public async Task Freeing_a_username_removes_the_codes_of_whoever_had_it()
    {
        await using var site = await StartAsync();
        var before = (await site.Local.TrySignInAsync("bob", "bob"))!;
        var key = site.Local.Codes.BeginSetup(before).Key;
        string Code() => Totp.Generate(Totp.Parse(key), _clock.GetUtcNow());
        await site.Local.Codes.ConfirmSetupAsync(before, Code(), "bob", null);
        _clock.Advance(TimeSpan.FromMinutes(1));
        var id = await AskedAsync(site, Bob());
        await ProveAsync(site, id);
        Assert.NotNull((await site.FirstTimes.CodeAsync(id, Code(), Address, default)).Principal);
        var link = await LinkIdAsync(site, "bob");
        Assert.Contains("Remove that link first", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Links.FreeAsync(Root, link))).Message);
        await site.Links.RemoveAsync(Root, link);
        Assert.True(await site.Local.Codes.HasAsync("bob"));
        RenameAndReuse();

        await site.Links.FreeAsync(Root, link);

        var robert = (await site.Local.TrySignInAsync("bob", "robert"))!; // asked for no code
        Assert.Equal("root", Assert.Single(await site.Local.Codes.GetRemovalsAsync(robert)).RemovedBy); // and told, as it may be the same person after all
        Assert.Contains("removed its one-time codes", Assert.Single(await site.AuditAsync(AuditActions.SignInLinkFree)).Detail);
    }

    [Fact]
    public async Task Freeing_a_username_leaves_the_codes_of_an_account_kept_in_Harpo()
    {
        await using var site = await StartAsync(localAccounts: true);
        await LinkedAsync(site, Bob());
        var link = await LinkIdAsync(site, "bob");
        await site.Links.RemoveAsync(Root, link);
        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        await site.Local.Accounts.UseLinkAsync((await site.Local.Accounts.CreateAsync(Root, "bob", "", false, confirmNameInUse: true)).Secret, LocalSite.Password, LocalSite.Address);
        var bob = (await site.Local.TrySignInAsync("bob"))!; // the name being kept for somebody in the directory is nothing to them
        await site.SweepAsync(Due);
        Assert.True(await site.Local.IsLiveAsync(bob));
        var key = site.Local.Codes.BeginSetup(bob).Key;
        await site.Local.Codes.ConfirmSetupAsync(bob, Totp.Generate(Totp.Parse(key), _clock.GetUtcNow()), LocalSite.Password, null);
        var group = await site.Local.Groups.CreateGroupAsync(Root, "Ops", "");
        Assert.True((await site.Local.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer)).Verified);

        await site.Links.FreeAsync(Root, link);

        Assert.True(await site.Local.Codes.HasAsync("bob"));
    }

    [Fact]
    public async Task A_site_admin_who_lost_their_name_just_now_frees_none()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var link = await LinkIdAsync(site, "bob");
        await site.Links.RemoveAsync(Root, link);
        var ada = await LinkedAsync(site, new Someone("1", "x"), "ada");
        await using (var db = site.Local.Site.Db.CreateDbContext())
        {
            // As when another one has removed the link, and the session is about to be ended.
            db.SignInLinkStates.Single(s => s.Id == ada.LinkId).IsRemoved = true;
            await db.SaveChangesAsync();
        }

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Links.FreeAsync(ada, link));

        Assert.Single(await HoldersAsync(site.Local.Site, "bob"));
    }

    [Fact]
    public async Task Whoever_was_given_the_username_of_another_stays_signed_in()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        await site.Links.RemoveAsync(Root, await LinkIdAsync(site, "bob"));
        RenameAndReuse();
        await AskedAsync(site, new Someone("8", "robert"));
        await site.Links.LinkAsync(Root, await RefusedIdAsync(site, "8"), "bob", confirmed: true);
        site.NewBrowser();
        Assert.Equal("/groups", await site.SignInAsync(new Someone("8", "robert")));

        await site.SweepAsync(Due);

        Assert.Single(await site.SessionsAsync());
    }

    [Fact]
    public async Task A_session_opened_with_a_password_ends_once_another_account_has_the_name()
    {
        using var site = new LocalSite("hq", _clock, _ad, localAccounts: false);
        var bob = (await site.TrySignInAsync("bob", "bob"))!;
        var ada = (await site.TrySignInAsync("ada", "ada"))!;
        RenameAndReuse();
        _ad.Users.DevUsers.Single(u => u.Username == "bob").IsSiteAdmin = false; // which would end it, too
        var robert = (await site.TrySignInAsync("bob", "robert"))!;

        _clock.Advance(Due);
        await site.Sessions.RevalidateDueAsync();

        Assert.False(await site.IsLiveAsync(bob));
        Assert.True(await site.IsLiveAsync(robert));
        Assert.True(await site.IsLiveAsync(ada));
        Assert.Contains(site.Sessions.TakeEnded(), e => e is { Username: "bob", Reason: EndedSessions.NameReused, Count: 1 });
    }

    [Fact]
    public async Task Not_being_able_to_read_whose_account_it_is_counts_as_no_answer_for_those_who_are_linked()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        var ada = (await site.Local.TrySignInAsync("ada", "ada"))!;
        _ad.HidesIds = true;

        await site.SweepAsync(Due);
        Assert.True(await site.Local.IsLiveAsync(bob));
        await site.Local.IsLiveAsync(ada);
        _clock.Advance(TimeSpan.FromHours(3)); // busy, so that nothing else ends them
        Assert.True(await site.Local.IsLiveAsync(bob));
        Assert.True(await site.Local.IsLiveAsync(ada));
        await site.SweepAsync(TimeSpan.FromHours(1));

        Assert.False(await site.Local.IsLiveAsync(bob));
        Assert.True(await site.Local.IsLiveAsync(ada));
        Assert.Equal([("bob", EndedSessions.Unreachable)], site.Local.Sessions.TakeEnded().Select(e => (e.Username, e.Reason)));
    }

    [Fact]
    public async Task Nobody_is_added_to_a_group_as_somebody_who_had_the_name_or_has_it_elsewhere()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        using var branch = new LocalSite("branch", _clock, _ad, localAccounts: false);
        await branch.Site.PullFromAsync(site.Local.Site);
        var group = await branch.Groups.CreateGroupAsync(Root, "Ops", "");
        async Task<string> RefusedAsync() =>
            (await Assert.ThrowsAsync<VaultValidationException>(() => branch.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer))).Message;

        await branch.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer); // it is still him
        await branch.Groups.RemoveMemberAsync(Root, group.Id, "bob");
        RenameAndReuse();
        Assert.Contains("'bob' is Robert Newman now, but in Harpo the name still belongs to Bob Baker", await RefusedAsync());
        var link = await LinkIdAsync(site, "bob");
        await LinksOf(branch).RemoveAsync(Root, link);
        Assert.Contains("Robert Newman cannot use the name in Harpo yet", await RefusedAsync());
        await LinksOf(branch).FreeAsync(Root, link);
        Assert.Equal("Robert Newman", (await branch.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer)).DisplayName);
    }

    // ---- links from a site without a directory ----

    /// <summary>Somebody new at a site where the provider gives names, who gets that of somebody in the directory.</summary>
    private async Task<ProviderSite> LinkedElsewhereAsync(string username, string subject = "7")
    {
        var elsewhere = await ProviderSite.StartAsync(time: _clock);
        await elsewhere.SignInAsync(new Someone(subject, username));
        return elsewhere;
    }

    [Fact]
    public async Task A_name_got_from_the_provider_at_another_site_opens_nothing_of_the_directorys()
    {
        await using var elsewhere = await LinkedElsewhereAsync("ada");
        await using var site = await StartAsync();
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site, viaJson: true);

        Assert.Equal(LinkState.Unproven, Assert.Single(await site.Links.GetLinksAsync(Root)).State);
        var id = await AskedAsync(site, Bob("ada"));

        Assert.Equal("ada", (await site.FirstTimes.FindAsync(id))!.Known);
        Assert.Empty(await site.SessionsAsync());
        Assert.Contains("already use Harpo as 'ada'", (await ProveAsync(site, id, "bob")).Problem);
        Assert.NotNull((await ProveAsync(site, id, "ada", "wrong")).Problem);

        var ada = UserContext.FromPrincipal((await ProveAsync(site, id, "ada")).Principal!);
        Assert.True(ada.IsSiteAdmin);
        Assert.Equal(LinkState.Good, Assert.Single(await site.Links.GetLinksAsync(Root)).State);

        // Once: another site with the directory takes it from here.
        await using var third = await StartAsync();
        await third.Local.Site.PullFromAsync(site.Local.Site, viaJson: true);
        Assert.Equal("/groups", await third.SignInAsync(Bob("ada")));
        // And the site without one goes on as before.
        await elsewhere.Local.Site.PullFromAsync(site.Local.Site, viaJson: true);
        elsewhere.NewBrowser();
        Assert.Equal("/groups", await elsewhere.SignInAsync(Bob("ada")));
    }

    [Fact]
    public async Task What_a_site_without_a_directory_settles_later_keeps_the_proof()
    {
        await using var site = await StartAsync();
        var bob = await LinkedAsync(site, Bob());
        await using var elsewhere = await ProviderSite.StartAsync(time: _clock);
        await elsewhere.Local.Site.PullFromAsync(site.Local.Site);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await elsewhere.Links.KeepAsync(Root, bob.LinkId!.Value, confirmed: true);
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        await site.Local.Sessions.EndOutdatedAsync();

        Assert.True(await site.Local.IsLiveAsync(bob));

        // Taken away there and given back: nobody has asked the directory about that.
        _clock.Advance(TimeSpan.FromMinutes(1));
        await elsewhere.Links.RemoveAsync(Root, bob.LinkId.Value);
        await elsewhere.Links.KeepAsync(Root, bob.LinkId.Value, confirmed: true);
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        await site.Local.Sessions.EndOutdatedAsync();

        Assert.False(await site.Local.IsLiveAsync(bob));
        Assert.Contains(site.Local.Sessions.TakeEnded(), e => e.Reason == EndedSessions.LinkUnproven);
    }

    [Fact]
    public async Task A_removal_counts_after_a_proof_from_a_site_whose_clock_is_ahead()
    {
        await using var site = await StartAsync();
        _clock.Advance(TimeSpan.FromMinutes(5));
        var bob = await LinkedAsync(site, Bob());
        var behind = new ManualTime(); // still where the other was
        await using var elsewhere = await ProviderSite.StartAsync(time: behind);
        await elsewhere.Local.Site.PullFromAsync(site.Local.Site);

        await elsewhere.Links.RemoveAsync(Root, bob.LinkId!.Value);
        await elsewhere.Links.KeepAsync(Root, bob.LinkId.Value, confirmed: true);
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);

        Assert.Equal(LinkState.Unproven, Assert.Single(await site.Links.GetLinksAsync(Root)).State);
    }

    [Fact]
    public async Task A_link_a_site_without_a_directory_made_is_confirmed_by_a_site_admin_too()
    {
        await using var elsewhere = await LinkedElsewhereAsync("bob");
        await using var site = await StartAsync();
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        var id = await LinkIdAsync(site, "bob");

        Assert.Contains("'bob' is Bob of the directory", await ConfirmingAdmin.QuestionAsync(() => site.Links.KeepAsync(Root, id)));
        await site.Links.KeepAsync(Root, id, confirmed: true);

        Assert.Equal("/groups", await site.SignInAsync(Bob()));
    }

    // ---- groups ----

    [Fact]
    public async Task The_directory_says_who_can_be_added_to_a_group()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var group = await site.Local.Groups.CreateGroupAsync(Root, "Ops", "");

        Assert.Equal(["Bob of the directory"], (await site.Local.Groups.SearchAccountsAsync(Root, group.Id, "bob")).Accounts.Select(a => a.DisplayName));
        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        _ad.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "ann", Password = "ann" });
        await site.Local.Groups.AddMemberAsync(Root, group.Id, "ann", "", GroupRole.Viewer);
        await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.Groups.AddMemberAsync(Root, group.Id, "nobody", "", GroupRole.Viewer));
        _ad.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "bob", Password = "bob", Disabled = true });
        Assert.Contains("disabled", (await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.Groups.AddMemberAsync(Root, group.Id, "bob", "", GroupRole.Viewer))).Message);
    }

    [Fact]
    public async Task Nobody_is_added_to_a_group_whom_the_directory_does_not_know_or_who_has_not_said_who_they_are()
    {
        await using var elsewhere = await LinkedElsewhereAsync("ada");
        await using var site = await StartAsync();
        await site.Local.Site.PullFromAsync(elsewhere.Local.Site);
        await LinkedAsync(site, new Someone("8", "x"));
        var group = await site.Local.Groups.CreateGroupAsync(Root, "Ops", "");
        async Task<string> RefusedAsync(string name) =>
            (await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.Groups.AddMemberAsync(Root, group.Id, name, "", GroupRole.Viewer))).Message;

        Assert.Contains("has not confirmed who they are", await RefusedAsync("ada"));
        _ad.Down = true; // then those who have a link can still be found, but not that one
        Assert.Equal(["bob"], (await site.Local.Groups.SearchAccountsAsync(Root, group.Id, "b")).Accounts.Select(a => a.Username));
        Assert.Empty((await site.Local.Groups.SearchAccountsAsync(Root, group.Id, "ada")).Accounts);
        _ad.Down = false;
        _ad.Users.DevUsers.RemoveAll(u => u.Username == "bob");
        Assert.Empty((await site.Local.Groups.SearchAccountsAsync(Root, group.Id, "bob")).Accounts);
        Assert.Contains("no account named 'bob'", await RefusedAsync("bob"));

        await ProveAsync(site, await AskedAsync(site, Bob("ada")), "ada");
        await site.Local.Groups.AddMemberAsync(Root, group.Id, "ada", "", GroupRole.Viewer);
    }

    [Fact]
    public async Task A_linked_person_is_added_under_the_name_the_directory_gives_and_checked_only_if_it_answers()
    {
        await using var site = await StartAsync();
        await LinkedAsync(site, Bob());
        var groups = site.Local.Groups;
        var (ops, web, net) = (await groups.CreateGroupAsync(Root, "Ops", ""), await groups.CreateGroupAsync(Root, "Web", ""), await groups.CreateGroupAsync(Root, "Net", ""));

        Assert.Equal(new MemberAdded("bob", "Bob Baker", true), await groups.AddMemberAsync(Root, ops.Id, "böb", "", GroupRole.Viewer));
        _ad.Down = true;
        Assert.Equal(new MemberAdded("bob", "Bob Baker", false), await groups.AddMemberAsync(Root, web.Id, "bob", "", GroupRole.Viewer));
        _ad.Down = false;
        _ad.Answer = DirectoryLookup.Ambiguous;
        Assert.Contains("More than one account", (await Assert.ThrowsAsync<VaultValidationException>(() => groups.AddMemberAsync(Root, net.Id, "bob", "", GroupRole.Viewer))).Message);
        _ad.Answer = null;
        RenameAndReuse();
        foreach (var typed in (string[])["bob", "böb"])
        {
            Assert.Contains("the name still belongs to Bob Baker", (await Assert.ThrowsAsync<VaultValidationException>(() => groups.AddMemberAsync(Root, net.Id, typed, "", GroupRole.Viewer))).Message);
        }
    }
}
