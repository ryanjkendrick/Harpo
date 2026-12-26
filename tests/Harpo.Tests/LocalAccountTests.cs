using System.Net;
using System.Security.Claims;
using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>A directory with "bob" in it, able to do all that LDAP does, and to be down.</summary>
public sealed class FakeDirectory : IAuthenticator, IAccountStatus, IDirectory
{
    private readonly DevAuthenticator _inner;

    public DevAuthOptions Users { get; } = new()
    {
        DevUsers = { new DevAuthOptions.DevUser { Username = "bob", Password = "bob", DisplayName = "Bob of the directory" } },
    };

    public FakeDirectory() => _inner = new DevAuthenticator(Options.Create(Users));

    public bool Down { get; set; }
    public List<string> Asked { get; } = [];

    private bool Ask(string username)
    {
        Asked.Add(username);
        foreach (var user in Users.DevUsers.Where(u => HidesIds || u.Id.Length == 0))
        {
            user.Id = HidesIds ? "" : Guid.NewGuid().ToString("N"); // stays with it, whatever it is called later
        }
        return !Down;
    }

    public Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
        Ask(username) ? _inner.AuthenticateAsync(username.Split('\\')[^1].Split('@')[0], password, ct)
            : throw new AuthenticationUnavailableException("The directory is down.");

    public Task<RevalidationResult> RevalidateAsync(string username, CancellationToken ct) =>
        Ask(username) ? _inner.RevalidateAsync(username, ct) : Task.FromResult(RevalidationResult.Unavailable); // as LDAP says it

    /// <summary>What happens there right after somebody was looked up.</summary>
    public Action? AfterLookup { get; set; }
    /// <summary>What it says of everybody, if not what is so.</summary>
    public DirectoryLookup? Answer { get; set; }
    /// <summary>As if it did not say which account is which.</summary>
    public bool HidesIds { get; set; }

    public async Task<DirectoryLookup> LookupAccountAsync(string username, CancellationToken ct)
    {
        // Active Directory takes one letter for another when it compares.
        var found = Ask(username) ? await _inner.LookupAccountAsync(username.Replace('ö', 'o'), ct) : DirectoryLookup.Unavailable;
        AfterLookup?.Invoke();
        return Answer ?? found;
    }

    public Task<DirectorySearchResult> SearchAccountsAsync(string term, int limit, CancellationToken ct) =>
        Down ? Task.FromResult(DirectorySearchResult.Unavailable) : _inner.SearchAccountsAsync(term, limit, ct);
}

/// <summary>A site wired as Program.cs does: accounts kept in Harpo, a directory, or both.</summary>
public sealed class LocalSite : IDisposable
{
    public const string Password = "correct horse battery";
    public const string Address = "192.0.2.7";

    public TestSite Site { get; }
    public SignInMethods Methods { get; }
    public LocalPasswords Passwords { get; }
    public ReplicationStatusTracker Tracker { get; } = new();
    public ReplicationOptions Replication { get; } = new() { Key = "test-key" };
    public LoginThrottle Throttle { get; }
    public SessionService Sessions { get; }
    public AccountService Accounts { get; }
    public GroupService Groups { get; }
    public SignInService SignIn { get; }
    public SecondFactorService Codes { get; }
    public SignInAudit SignInAudit { get; }
    public IAccountStatus Status { get; }
    public IDirectory Lookups { get; }
    public OldPasswords OldPasswords { get; }
    public string RecoverAdmin { get; set; } = "";

    private readonly string? _path;
    private readonly IProviderSessions? _asks;

    /// <param name="onDisk">
    /// For tests that do two things at once. The in-memory site has one connection
    /// for everybody, which SQLite refuses to share now and then ("database is
    /// locked"); with a file each caller has its own, as on a real site.
    /// </param>
    public LocalSite(string siteId = "hq", ManualTime? time = null, FakeDirectory? directory = null, bool localAccounts = true,
        bool onDisk = false, SecondFactorPolicy secondFactor = SecondFactorPolicy.Optional, bool lockout = true,
        bool provider = false, IProviderSessions? asks = null, bool proofOnly = false, params Microsoft.EntityFrameworkCore.Diagnostics.IInterceptor[] interceptors)
    {
        _path = onDisk ? Path.Combine(Path.GetTempPath(), $"harpo-local-{Guid.NewGuid():N}.db") : null;
        Site = new TestSite(siteId, time, databasePath: _path, interceptors: interceptors);
        _asks = asks;
        Methods = new SignInMethods(Directory: directory is not null, LocalAccounts: localAccounts, Provider: provider, ProofOnly: proofOnly);
        Passwords = new LocalPasswords(Site.Crypto, Options.Create(new LocalPasswordOptions()));
        var local = new LocalAuthenticator(Site.Db, Passwords);
        var combined = directory is null ? null : new DirectoryAndLocalAuthenticator<FakeDirectory>(local, directory);
        IAuthenticator authenticator = directory is null ? localAccounts ? local : new NoPasswords() : localAccounts ? combined! : directory;
        Throttle = new LoginThrottle(Options.Create(new LoginThrottleOptions { Enabled = lockout, MaxFailuresPerAccount = 3, MaxFailuresPerIp = 6 }),
            Site.Time, NullLogger<LoginThrottle>.Instance);
        Sessions = SessionsWith((IAccountStatus)authenticator, Methods);
        var audit = new AuditService(Site.Db, Options.Create(new AuditOptions()), Site.Time, NullLogger<AuditService>.Instance, Sessions);
        SignInAudit = new SignInAudit(Site.Db, audit, Options.Create(new AuditOptions()), Options.Create(new LdapOptions()),
            Site.Time, NullLogger<SignInAudit>.Instance);
        Groups = new GroupService(Site.Db, Site.Time, audit, Sessions, (IDirectory)authenticator, Methods);
        Accounts = new AccountService(Site.Db, Methods, Passwords, Sessions, audit, SignInAudit, Throttle, (IDirectory)authenticator, Tracker,
            Options.Create(Replication), Site.Time, NullLogger<AccountService>.Instance);
        Codes = new SecondFactorService(Site.Db, Site.Crypto, secondFactor, Sessions, audit, SignInAudit, Throttle, authenticator, Site.Time,
            NullLogger<SecondFactorService>.Instance);
        (Status, Lookups, OldPasswords) = ((IAccountStatus)authenticator, (IDirectory)authenticator, new OldPasswords(authenticator));
        SignIn = new SignInService(proofOnly ? localAccounts ? local : new NoPasswords() : authenticator, Throttle, Sessions, SignInAudit, Codes, Site.Time, NullLogger<SignInService>.Instance);
    }

    /// <summary>The sessions of this site as seen after a restart with other settings.</summary>
    public SessionService SessionsWith(IAccountStatus accounts, SignInMethods methods) => new(
        Site.Db, accounts, methods, Options.Create(Site.SessionOptions), Site.Time, NullLogger<SessionService>.Instance, _asks);

    /// <summary>As after a restart: codes and "already done" are kept in memory only.</summary>
    public SetupService NewSetup(ILogger<SetupService>? logger = null) => new(
        Accounts, Methods, Options.Create(Replication), Tracker, Throttle,
        Options.Create(new RecoveryOptions { RecoverAdmin = RecoverAdmin }), logger ?? NullLogger<SetupService>.Instance);

    /// <summary>Sets the site up with "ada" as its first site admin, signed in.</summary>
    public async Task<UserContext> SetUpAsync(string username = "ada")
    {
        var setup = NewSetup();
        var result = await setup.CompleteAsync(setup.SetupCode, username, "Ada Lovelace", Password, false, Address);
        return UserContext.FromPrincipal(await SignIn.SignInAsync(result));
    }

    public async Task<UserContext?> TrySignInAsync(string username, string password = Password)
    {
        var outcome = await SignIn.WithPasswordAsync(username, password, IPAddress.Parse(Address), default);
        return outcome.Principal is { } principal ? UserContext.FromPrincipal(principal) : null;
    }

    /// <summary>Adds someone who has chosen a password.</summary>
    public async Task<Guid> AddAsync(UserContext admin, string username, bool siteAdmin = false, string password = Password)
    {
        var link = await Accounts.CreateAsync(admin, username, "", siteAdmin);
        await Accounts.UseLinkAsync(link.Secret, password, Address);
        return (await Accounts.GetAccountsAsync(admin)).Single(a => a.Username == username).Id;
    }

    public Task<bool> IsLiveAsync(UserContext user) => Sessions.IsLiveAsync(user.SessionId);

    public async Task<List<(string Action, string Target, string Detail)>> AuditAsync()
    {
        await using var db = Site.Db.CreateDbContext();
        return (await db.AuditEvents.OrderBy(e => e.OriginSeq).ToListAsync())
            .Where(e => e.Action.StartsWith("account.", StringComparison.Ordinal))
            .Select(e => (e.Action, e.Target, e.Detail)).ToList();
    }

    public void Dispose()
    {
        Site.Dispose();
        if (_path is not null)
        {
            foreach (var file in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(_path) + "*"))
            {
                File.Delete(file);
            }
        }
    }
}

public class SignInMethodsTests
{
    private static SignInMethods Resolve(params (string Key, string Value)[] settings) =>
        SignInMethods.Resolve(new ConfigurationBuilder()
            .AddInMemoryCollection(settings.Select(s => KeyValuePair.Create(s.Key, (string?)s.Value))).Build());

    [Fact]
    public void Nothing_configured_means_local_accounts() =>
        Assert.Equal(new SignInMethods(Directory: false, LocalAccounts: true), Resolve(("Auth:Mode", ""), ("Auth:Ldap:Server", " ")));

    [Fact]
    public void A_configured_directory_is_used_without_local_accounts_as_before()
    {
        Assert.Equal(new SignInMethods(true, false), Resolve(("Auth:Ldap:Server", "dc1.example.com")));
        Assert.Equal(new SignInMethods(true, false), Resolve(("Auth:Mode", "Ldap"), ("Auth:LocalAccounts", "false")));
    }

    [Fact]
    public void Local_accounts_can_be_added_to_a_directory() =>
        Assert.Equal(new SignInMethods(true, true), Resolve(("Auth:Mode", "ldap"), ("Auth:LocalAccounts", "true")));

    [Fact]
    public void Local_mode_ignores_a_directory_that_is_still_configured() =>
        Assert.True(Resolve(("Auth:Mode", "Local"), ("Auth:Ldap:Server", "dc1.example.com")).OnlyLocalAccounts);

    [Fact]
    public void Development_has_no_local_accounts() =>
        Assert.Equal(new SignInMethods(false, false, true), Resolve(("Auth:Mode", "Development"), ("Auth:LocalAccounts", "true")));

    [Fact]
    public void An_unknown_mode_stops_the_start() =>
        Assert.Contains("'Lokal'", Assert.Throws<InvalidOperationException>(() => Resolve(("Auth:Mode", "Lokal"))).Message);
}

public class LocalPasswordsTests
{
    private static readonly CryptoService Crypto = new(TestSite.MasterKey);

    private static LocalPasswords With(int minimum) =>
        new(Crypto, Options.Create(new LocalPasswordOptions { MinPasswordLength = minimum }));

    private readonly LocalPasswords _passwords = With(15);

    [Fact]
    public void Only_the_same_password_matches_and_what_is_stored_is_an_encrypted_salted_hash()
    {
        var stored = _passwords.Protect("correct horse battery");

        Assert.True(_passwords.Verify(stored, "correct horse battery"));
        Assert.False(_passwords.Verify(stored, "correct horse batterz"));
        Assert.NotEqual(stored, _passwords.Protect("correct horse battery"));
        Assert.True(Crypto.TryDecrypt(stored, out var hash, out _));
        Assert.DoesNotContain("horse", hash);
        // The format's header: version 1, HMAC-SHA-512 (2), 220,000 rounds.
        var header = Convert.FromBase64String(hash);
        Assert.Equal((1, 2, 220_000), (header[0],
            System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1)),
            System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(5))));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not something this key encrypted")]
    public void Nothing_usable_stored_matches_no_password(string? stored)
    {
        Assert.False(_passwords.Verify(stored, ""));
        Assert.False(_passwords.Verify(stored, "correct horse battery"));
    }

    [Fact]
    public void The_same_characters_match_however_a_device_encodes_them() =>
        Assert.True(_passwords.Verify(_passwords.Protect("crème brûlée at noon"), "cre\u0300me bru\u0302le\u0301e at noon"));

    [Theory]
    [InlineData("correct horse battery")]
    [InlineData("nothing but lower case")]
    [InlineData("Tr7$kQ9!mZ2@wX5")]
    [InlineData("dragon under a winter moon")]
    [InlineData("jsmith likes long walks")]
    [InlineData("我每天早上都喜欢在公园里散步喝茶")]
    [InlineData("אניאוהבללכתבפארקבבוקר")]
    public void Good_passwords_need_no_symbols(string password) => Assert.Null(_passwords.Problem(password, "jsmith"));

    [Theory]
    [InlineData("only14letters!")] // one short
    [InlineData("aaaaaaaaaaaaaaaaaaaa")]
    [InlineData("passwordpassword")]
    [InlineData("Password2026!!!!")]
    [InlineData("123456789012345678")]
    [InlineData("qwertyuiopasdfgh")]
    [InlineData("abcabcabcabcabcabc")]
    [InlineData("jsmithjsmith2026")]
    [InlineData("harpo-harpo-harpo")]
    [InlineData("1qaz2wsx3edc4rfv")]
    [InlineData("1q2w3e4r5t6y7u8i")]
    [InlineData("qazwsxedcrfvtgb")]
    [InlineData("zaq1xsw2cde3vfr4")]
    [InlineData("abcdefghijklmnop")]
    [InlineData("123456789abcdef")]
    [InlineData("passwordpassword1")]
    [InlineData("letmeinletmein1")]
    [InlineData("mypassword12345")]
    [InlineData("Summer2026Summer2026!")]
    public void Short_or_predictable_ones_are_refused(string password) => Assert.NotNull(_passwords.Problem(password, "jsmith"));

    [Fact]
    public void Absurdly_long_ones_are_refused_unhashed()
    {
        var endless = string.Concat(Enumerable.Range(0, 400));
        Assert.NotNull(_passwords.Problem(endless, "jsmith"));
        Assert.False(_passwords.Verify(_passwords.Protect(endless), endless));
    }

    [Theory]
    [InlineData("asdfqwer")]
    [InlineData("summer26")]
    [InlineData("jsmith99")]
    [InlineData("87654321")]
    public void Predictable_short_ones_are_refused_where_eight_characters_do(string password) =>
        Assert.NotNull(With(8).Problem(password, "jsmith"));

    [Fact]
    public void Eight_random_characters_do_where_that_is_the_minimum() => Assert.Null(With(8).Problem("Tr7$kQ9!", "jsmith"));

    [Theory]
    [InlineData(8, 8)]
    [InlineData(12, 12)]
    [InlineData(4, 8)]
    [InlineData(0, 8)]
    public void The_minimum_can_be_lowered_but_not_below_eight(int configured, int effective) =>
        Assert.Equal(effective, With(configured).MinLength);
}

/// <summary>The first start of an empty site, and getting back in from the server.</summary>
public class SetupTests : IDisposable
{
    private readonly LocalSite _site = new();

    public void Dispose() => _site.Dispose();

    private static Task<AuthResult> CompleteAsync(
        SetupService setup, string? code = null, string username = "ada", string password = LocalSite.Password, bool confirm = false) =>
        setup.CompleteAsync(code ?? setup.SetupCode, username, "", password, confirm, LocalSite.Address);

    [Fact]
    public async Task The_code_creates_a_site_admin_who_is_signed_in_and_closes_setup_for_good()
    {
        var setup = _site.NewSetup();
        Assert.Equal(SetupState.Ready, await setup.GetStateAsync());

        // However it is typed: lower case, spaces for hyphens.
        var result = await CompleteAsync(setup, setup.SetupCode.ToLowerInvariant().Replace('-', ' '), " Ada ");
        var ada = UserContext.FromPrincipal(await _site.SignIn.SignInAsync(result));

        Assert.Equal(("ada", true), (ada.Username, ada.IsSiteAdmin));
        Assert.Equal(0, await _site.Sessions.EndOutdatedAsync());
        Assert.True(await _site.IsLiveAsync(ada));
        Assert.NotNull(await _site.TrySignInAsync("ada"));
        Assert.Equal([(AuditActions.AccountCreate, "ada", "as the first site admin, with the setup code")], await _site.AuditAsync());

        var restarted = _site.NewSetup();
        Assert.Equal(SetupState.Done, await setup.GetStateAsync());
        Assert.Equal(SetupState.Done, await restarted.GetStateAsync());
        await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(restarted, username: "eve"));
    }

    [Fact]
    public async Task Without_the_code_nothing_happens_and_guessing_gets_blocked()
    {
        var setup = _site.NewSetup();
        foreach (var guess in new[] { "", "AAAAA-AAAAA-AAAAA-AAAAA", _site.NewSetup().SetupCode, "é", setup.SetupCode[..^1], setup.SetupCode + "A" })
        {
            var ex = await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(setup, guess));
            Assert.Equal("code", ex.Field);
        }

        // Six failures from one address: now even the right code has to wait.
        var blocked = await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(setup));
        Assert.StartsWith("Too many failed", blocked.Message);
        Assert.Equal(SetupState.Ready, await setup.GetStateAsync());

        _site.Site.Time.Advance(TimeSpan.FromMinutes(6));
        Assert.True((await CompleteAsync(setup)).IsSiteAdmin);
    }

    [Fact]
    public async Task A_weak_password_or_a_bad_name_leaves_setup_open()
    {
        var setup = _site.NewSetup();
        Assert.Equal("password", (await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(setup, password: "short"))).Field);
        Assert.Equal("username", (await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(setup, username: "ada@home"))).Field);
        Assert.Equal(SetupState.Ready, await setup.GetStateAsync());
    }

    [Fact]
    public async Task Only_one_of_two_people_with_the_code_at_the_same_moment_gets_in()
    {
        using var site = new LocalSite(onDisk: true);
        var setup = site.NewSetup();
        var outcomes = await Task.WhenAll(new[] { "ada", "eve" }.Select(async name =>
        {
            try
            {
                return (await CompleteAsync(setup, username: name)).Username;
            }
            catch (VaultValidationException)
            {
                return null;
            }
        }));

        Assert.Single(outcomes, o => o is not null);
        await using var db = site.Site.Db.CreateDbContext();
        Assert.Equal(1, await db.Accounts.CountAsync());
    }

    [Fact]
    public async Task A_first_admin_is_refused_if_another_was_created_after_the_code_was_checked()
    {
        await _site.Accounts.CreateFirstAdminAsync("ada", "", LocalSite.Password, false, default);
        var ex = await Assert.ThrowsAsync<VaultValidationException>(
            () => _site.Accounts.CreateFirstAdminAsync("eve", "", LocalSite.Password, false, default));
        Assert.Contains("set up already", ex.Message);
    }

    [Fact]
    public async Task Taking_a_name_that_is_in_use_has_to_be_confirmed()
    {
        await _site.Site.Groups.CreateGroupAsync(TestSite.User("ada"), "Old group", "");
        var setup = _site.NewSetup();

        Assert.Contains("1 group membership", (await Assert.ThrowsAsync<NameInUseException>(() => CompleteAsync(setup))).Message);
        await CompleteAsync(setup, confirm: true);

        Assert.EndsWith("taking over 1 group membership", (await _site.AuditAsync()).Single().Detail);
    }

    [Fact]
    public async Task A_site_with_peers_waits_until_one_that_knows_accounts_has_answered()
    {
        _site.Replication.Peers.Add(new ReplicationOptions.Peer { Name = "old", Url = "http://old" });
        _site.Replication.Peers.Add(new ReplicationOptions.Peer { Name = "new", Url = "http://new" });
        var setup = _site.NewSetup();
        var old = _site.Tracker.GetOrAdd("old", "http://old");
        var recent = _site.Tracker.GetOrAdd("new", "http://new");
        Assert.Equal(SetupState.WaitingForPeer, await setup.GetStateAsync());
        await Assert.ThrowsAsync<VaultValidationException>(() => CompleteAsync(setup));

        old.LastSuccessUtc = DateTime.UtcNow; // a version that cannot say whether there are accounts
        Assert.Equal(SetupState.WaitingForPeer, await setup.GetStateAsync());

        recent.LastSuccessUtc = DateTime.UtcNow;
        recent.KnowsAccounts = true;
        Assert.Equal(SetupState.Ready, await setup.GetStateAsync());
    }

    [Fact]
    public async Task A_second_site_that_receives_accounts_is_not_set_up_again()
    {
        await _site.SetUpAsync();
        using var branch = new LocalSite("branch");
        var setup = branch.NewSetup();
        Assert.Equal(SetupState.Ready, await setup.GetStateAsync());

        await branch.Site.PullFromAsync(_site.Site, viaJson: true);

        Assert.Equal(SetupState.Done, await setup.GetStateAsync());
        Assert.NotNull(await branch.TrySignInAsync("ada"));
    }

    [Fact]
    public async Task Recovery_gives_a_disabled_demoted_account_everything_back_once()
    {
        var ada = await _site.SetUpAsync();
        await _site.AddAsync(ada, "bob", siteAdmin: true);
        var bob = (await _site.TrySignInAsync("bob"))!;
        var adaId = (await _site.Accounts.GetAccountsAsync(bob)).Single(a => a.Username == "ada").Id;
        await _site.Accounts.SetSiteAdminAsync(bob, adaId, false);
        await _site.Accounts.SetDisabledAsync(bob, adaId, true);
        Assert.Null(await _site.TrySignInAsync("ada"));

        _site.RecoverAdmin = "Ada";
        var setup = _site.NewSetup();
        Assert.True(setup.CanRecover);
        await Assert.ThrowsAsync<VaultValidationException>(() => setup.RecoverAsync(setup.SetupCode, "another good password", LocalSite.Address));
        await setup.RecoverAsync(setup.RecoveryCode, "another good password", LocalSite.Address);

        Assert.Null(await _site.TrySignInAsync("ada"));
        Assert.True((await _site.TrySignInAsync("ada", "another good password"))!.IsSiteAdmin);
        Assert.Contains(await _site.AuditAsync(), e => e.Action == AuditActions.AccountRecover);
        Assert.False(setup.CanRecover);
        await Assert.ThrowsAsync<VaultValidationException>(() => setup.RecoverAsync(setup.RecoveryCode, "a third good password", LocalSite.Address));
    }

    [Fact]
    public async Task With_every_account_removed_setup_opens_again()
    {
        var admin = TestSite.User("root", siteAdmin: true);
        var typo = await _site.AddAsync(admin, "typo");
        Assert.Equal(SetupState.Done, await _site.NewSetup().GetStateAsync());
        await _site.Accounts.SetDisabledAsync(admin, typo, true);
        await _site.Accounts.RemoveAsync(admin, typo);
        Assert.False(await _site.NewSetup().LacksAdminAsync());
        Assert.Equal(SetupState.Ready, await _site.NewSetup().GetStateAsync());
        Assert.NotNull(await _site.SetUpAsync());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)] // nothing about the account differs the second time
    public async Task Recovery_cancels_what_the_recovered_admin_had_made_for_others(int times)
    {
        var ada = await _site.SetUpAsync();
        _site.RecoverAdmin = "ada";
        for (var i = 0; i < times; i++)
        {
            var link = await _site.Accounts.CreateAsync((await _site.TrySignInAsync("ada", i == 0 ? LocalSite.Password : "another good password 0"))!,
                $"eve{i}", "", siteAdmin: true);
            var setup = _site.NewSetup();
            await setup.RecoverAsync(setup.RecoveryCode, $"another good password {i}", null);
            await Assert.ThrowsAsync<VaultValidationException>(() => _site.Accounts.UseLinkAsync(link.Secret, "a third good password", null));
        }
    }

    [Fact]
    public async Task Recovery_makes_links_for_the_account_worthless()
    {
        var ada = await _site.SetUpAsync();
        await _site.AddAsync(ada, "mallory", siteAdmin: true);
        var mallory = (await _site.TrySignInAsync("mallory"))!;
        var adaId = (await _site.Accounts.GetAccountsAsync(mallory)).Single(a => a.Username == "ada").Id;
        var link = await _site.Accounts.CreateLinkAsync(mallory, adaId);
        _site.RecoverAdmin = "ada";
        var setup = _site.NewSetup();
        await setup.RecoverAsync(setup.RecoveryCode, "another good password", null);
        await Assert.ThrowsAsync<VaultValidationException>(() => _site.Accounts.UseLinkAsync(link.Secret, "a third good password", null));
    }

    [Fact]
    public async Task Failed_sign_ins_with_no_name_do_not_close_setup_for_others()
    {
        for (var i = 0; i < 5; i++)
        {
            await _site.SignIn.WithPasswordAsync("@x", "wrong", IPAddress.Parse("198.51.100.1"), default);
        }
        Assert.NotNull(await _site.SetUpAsync());
    }

    [Fact]
    public async Task A_site_left_without_an_admin_is_noticed()
    {
        Assert.False(await _site.NewSetup().LacksAdminAsync()); // empty: that is setup's business
        var admin = TestSite.User("root", siteAdmin: true);
        await _site.AddAsync(admin, "bob");
        Assert.True(await _site.NewSetup().LacksAdminAsync());
        await _site.AddAsync(admin, "ada", siteAdmin: true);
        Assert.False(await _site.NewSetup().LacksAdminAsync());
    }

    [Fact]
    public async Task Recovery_is_off_unless_asked_for_and_needs_an_existing_account()
    {
        await _site.SetUpAsync();
        var off = _site.NewSetup();
        Assert.False(off.CanRecover);
        await Assert.ThrowsAsync<VaultValidationException>(() => off.RecoverAsync(off.RecoveryCode, "another good password", null));

        _site.RecoverAdmin = "nobody";
        var unknown = _site.NewSetup();
        var ex = await Assert.ThrowsAsync<VaultValidationException>(() => unknown.RecoverAsync(unknown.RecoveryCode, "another good password", null));
        Assert.Contains("no local account named 'nobody'", ex.Message);
    }

    [Fact]
    public async Task The_code_is_logged_once_setup_can_go_ahead_and_not_after()
    {
        var log = new List<string>();
        var setup = _site.NewSetup();
        using (var logger = new SetupCodeLogger(setup, TimeProvider.System, new ListLogger(log)))
        {
            await logger.StartAsync(default);
            await logger.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(10));
        }
        Assert.Contains(setup.SetupCode, Assert.Single(log));

        await CompleteAsync(setup);
        log.Clear();
        using (var logger = new SetupCodeLogger(_site.NewSetup(), TimeProvider.System, new ListLogger(log)))
        {
            await logger.StartAsync(default);
            await logger.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(10));
        }
        Assert.Empty(log);
    }

    private sealed class ListLogger(List<string> lines) : ILogger<SetupCodeLogger>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> formatter) =>
            lines.Add(formatter(state, ex));
    }
}

/// <summary>Accounts, links and passwords on one site.</summary>
public class LocalAccountTests : IDisposable
{
    private const string Other = "a different passphrase";

    private readonly LocalSite _site = new();

    public void Dispose() => _site.Dispose();

    private async Task<AccountSummary> GetAsync(UserContext admin, string username) =>
        (await _site.Accounts.GetAccountsAsync(admin)).Single(a => a.Username == username);

    private static async Task<string> RefusedAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<VaultValidationException>(action)).Message;

    [Fact]
    public async Task A_new_account_signs_in_only_after_choosing_a_password_with_its_link()
    {
        var ada = await _site.SetUpAsync();
        var link = await _site.Accounts.CreateAsync(ada, " Bob ", "Bob Loblaw", siteAdmin: false);

        Assert.Equal("bob", link.Username);
        Assert.Equal($"choose-password#bob:{link.Secret}", link.Path);
        Assert.Equal(_site.Site.Time.GetUtcNow().UtcDateTime.AddDays(3), link.ExpiresAtUtc);
        Assert.False((await GetAsync(ada, "bob")).HasPassword);
        Assert.Null(await _site.TrySignInAsync("bob", ""));

        Assert.Equal("bob", await _site.Accounts.UseLinkAsync(link.Secret, LocalSite.Password, LocalSite.Address));

        var bob = await _site.TrySignInAsync("BOB");
        Assert.Equal(("bob", "Bob Loblaw", false), (bob!.Username, bob.DisplayName, bob.IsSiteAdmin));
        Assert.Equal(
            [(AuditActions.AccountCreate, "bob", ""), (AuditActions.AccountLink, "bob", "to choose a first password"),
             (AuditActions.AccountPassword, "bob", "with a link made by ada")],
            (await _site.AuditAsync())[1..]);
    }

    [Fact]
    public async Task The_links_secret_is_not_stored()
    {
        var ada = await _site.SetUpAsync();
        var link = await _site.Accounts.CreateAsync(ada, "bob", "", false);
        await using var db = _site.Site.Db.CreateDbContext();
        var row = await db.AccountLinks.SingleAsync();
        Assert.DoesNotContain(link.Secret, row.Id);
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(row.Id, Other, null));
    }

    [Fact]
    public async Task A_link_works_once_and_a_refused_password_does_not_use_it_up()
    {
        var ada = await _site.SetUpAsync();
        var link = await _site.Accounts.CreateAsync(ada, "bob", "", false);
        Assert.StartsWith("Use at least 15", await RefusedAsync(() => _site.Accounts.UseLinkAsync(link.Secret, "short", null)));
        await _site.Accounts.UseLinkAsync(link.Secret, LocalSite.Password, null);
        Assert.Contains("used already", await RefusedAsync(() => _site.Accounts.UseLinkAsync(link.Secret, Other, null)));
        Assert.Null(await _site.TrySignInAsync("bob", Other));
    }

    [Fact]
    public async Task Of_two_people_using_one_link_at_the_same_moment_one_gets_it()
    {
        using var site = new LocalSite(onDisk: true);
        var ada = await site.SetUpAsync();
        var link = await site.Accounts.CreateAsync(ada, "bob", "", false);
        var outcomes = await Task.WhenAll(new[] { LocalSite.Password, Other }.Select(async password =>
        {
            try
            {
                await site.Accounts.UseLinkAsync(link.Secret, password, null);
                return password;
            }
            catch (VaultValidationException)
            {
                return null;
            }
        }));
        var winner = Assert.Single(outcomes, o => o is not null);
        Assert.NotNull(await site.TrySignInAsync("bob", winner!));
    }

    [Fact]
    public async Task Links_end_with_time_with_a_newer_one_and_with_disabling()
    {
        var ada = await _site.SetUpAsync();
        var first = await _site.Accounts.CreateAsync(ada, "bob", "", false);
        var id = (await GetAsync(ada, "bob")).Id;

        var second = await _site.Accounts.CreateLinkAsync(ada, id);
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(first.Secret, Other, null));

        await _site.Accounts.SetDisabledAsync(ada, id, true);
        await _site.Accounts.SetDisabledAsync(ada, id, false);
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(second.Secret, Other, null));

        var third = await _site.Accounts.CreateLinkAsync(ada, id);
        _site.Site.Time.Advance(TimeSpan.FromDays(3));
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(third.Secret, Other, null));
        Assert.False((await _site.Accounts.GetAccountsAsync(TestSite.User("ada", true))).Single(a => a.Username == "bob").HasPassword);
    }

    [Fact]
    public async Task Guessing_links_gets_an_address_blocked()
    {
        await _site.SetUpAsync();
        for (var i = 0; i < 6; i++)
        {
            Assert.Contains("expired", await RefusedAsync(() => _site.Accounts.UseLinkAsync("guess" + i, Other, LocalSite.Address)));
        }
        Assert.StartsWith("Too many", await RefusedAsync(() => _site.Accounts.UseLinkAsync("guess", Other, LocalSite.Address)));
        Assert.Contains("expired", await RefusedAsync(() => _site.Accounts.UseLinkAsync("guess", Other, "192.0.2.8")));
    }

    [Fact]
    public async Task A_reset_changes_nothing_until_used_then_signs_out_and_the_person_is_told()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var bob = (await _site.TrySignInAsync("bob"))!;
        Assert.Empty((await _site.Accounts.GetMineAsync(bob))!.Notices);

        var link = await _site.Accounts.CreateLinkAsync(ada, id);
        Assert.Equal(_site.Site.Time.GetUtcNow().UtcDateTime.AddDays(1), link.ExpiresAtUtc);
        Assert.True(await _site.IsLiveAsync(bob));
        Assert.NotNull(await _site.TrySignInAsync("bob"));
        // Told even before it is used, and even if it never is.
        var notice = Assert.Single((await _site.Accounts.GetMineAsync(bob))!.Unread);
        Assert.Equal(("ada", false), (notice.LinkMadeBy, notice.Seen));

        await _site.Accounts.UseLinkAsync(link.Secret, Other, null);
        Assert.False(await _site.IsLiveAsync(bob));
        Assert.Null(await _site.TrySignInAsync("bob"));
        bob = (await _site.TrySignInAsync("bob", Other))!;
        var mine = (await _site.Accounts.GetMineAsync(bob))!;
        Assert.Equal("a link made by ada", mine.PasswordSetBy);
        Assert.Single(mine.Unread);

        // Another link is made after the page was drawn: only the one shown is marked as read.
        await _site.Accounts.CreateLinkAsync(ada, id);
        await _site.Accounts.DismissNoticesAsync(bob, [notice.Id]);
        mine = (await _site.Accounts.GetMineAsync(bob))!;
        Assert.Equal(2, mine.Notices.Count);
        Assert.NotEqual(notice.Id, Assert.Single(mine.Unread).Id);
    }

    [Fact]
    public async Task Changing_your_password_needs_the_current_one_and_ends_only_your_other_sessions()
    {
        var ada = await _site.SetUpAsync();
        await _site.AddAsync(ada, "bob");
        var here = (await _site.TrySignInAsync("bob"))!;
        var elsewhere = (await _site.TrySignInAsync("bob"))!;

        Assert.Equal("That is not your current password.",
            await RefusedAsync(() => _site.Accounts.ChangePasswordAsync(here, "wrong", Other, LocalSite.Address)));
        Assert.StartsWith("Use at least 15",
            await RefusedAsync(() => _site.Accounts.ChangePasswordAsync(here, LocalSite.Password, "short", LocalSite.Address)));
        await RefusedAsync(() => _site.Accounts.ChangePasswordAsync(here, LocalSite.Password, LocalSite.Password, LocalSite.Address));
        Assert.True(await _site.IsLiveAsync(elsewhere));

        await _site.Accounts.ChangePasswordAsync(here, LocalSite.Password, Other, LocalSite.Address);

        Assert.False(await _site.IsLiveAsync(elsewhere));
        Assert.Equal(0, await _site.Sessions.EndOutdatedAsync());
        Assert.True(await _site.IsLiveAsync(here));
        Assert.True(await _site.IsLiveAsync(ada));
        Assert.Null(await _site.TrySignInAsync("bob"));
        Assert.NotNull(await _site.TrySignInAsync("bob", Other));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(
            () => _site.Accounts.ChangePasswordAsync(elsewhere, Other, LocalSite.Password, null));
    }

    [Fact]
    public async Task Guessing_the_current_password_from_an_open_page_is_limited_like_signing_in()
    {
        var ada = await _site.SetUpAsync();
        for (var i = 0; i < 3; i++)
        {
            await RefusedAsync(() => _site.Accounts.ChangePasswordAsync(ada, "wrong", Other, null));
        }
        Assert.StartsWith("Too many", await RefusedAsync(() => _site.Accounts.ChangePasswordAsync(ada, LocalSite.Password, Other, null)));
    }

    [Fact]
    public async Task Disabling_signs_out_at_once_and_enabling_brings_the_password_back()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var bob = (await _site.TrySignInAsync("bob"))!;

        await _site.Accounts.SetDisabledAsync(ada, id, true);
        Assert.False(await _site.IsLiveAsync(bob));
        Assert.Null(await _site.TrySignInAsync("bob"));
        Assert.True((await GetAsync(ada, "bob")).IsDisabled);
        Assert.Contains("Enable it first", await RefusedAsync(() => _site.Accounts.CreateLinkAsync(ada, id)));

        await _site.Accounts.SetDisabledAsync(ada, id, false);
        Assert.NotNull(await _site.TrySignInAsync("bob"));
        Assert.Equal([AuditActions.AccountDisable, AuditActions.AccountEnable], (await _site.AuditAsync())[^2..].Select(e => e.Action));
    }

    [Fact]
    public async Task Admin_rights_apply_from_the_next_sign_in_which_is_forced()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var before = (await _site.TrySignInAsync("bob"))!;

        await _site.Accounts.SetSiteAdminAsync(ada, id, true);
        Assert.False(await _site.IsLiveAsync(before));
        var admin = (await _site.TrySignInAsync("bob"))!;
        Assert.True(admin.IsSiteAdmin);

        await _site.Accounts.SetSiteAdminAsync(ada, id, false);
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _site.Accounts.GetAccountsAsync(admin));
    }

    [Fact]
    public async Task The_last_site_admin_who_can_sign_in_stays_one()
    {
        var ada = await _site.SetUpAsync();
        var adaId = (await GetAsync(ada, "ada")).Id;
        await _site.Accounts.CreateAsync(ada, "bob", "", siteAdmin: true); // has not chosen a password: does not count
        await _site.AddAsync(ada, "carol");
        var carolId = (await GetAsync(ada, "carol")).Id;

        // Another admin, demoted by ada after this change of theirs was let through.
        var other = new UserContext("dave", "dave", IsSiteAdmin: true);
        Assert.Contains("only site admin", await RefusedAsync(() => _site.Accounts.SetDisabledAsync(other, adaId, true)));
        Assert.Contains("only site admin", await RefusedAsync(() => _site.Accounts.SetSiteAdminAsync(other, adaId, false)));

        await _site.Accounts.SetSiteAdminAsync(ada, carolId, true);
        await _site.Accounts.SetSiteAdminAsync((await _site.TrySignInAsync("carol"))!, adaId, false);
        Assert.False((await _site.TrySignInAsync("ada"))!.IsSiteAdmin);
    }

    [Fact]
    public async Task Site_admins_cannot_reset_demote_or_disable_themselves()
    {
        var ada = await _site.SetUpAsync();
        await _site.AddAsync(ada, "bob", siteAdmin: true); // so it is not about the last admin
        var before = await GetAsync(ada, "ada");

        Assert.Contains("your account page", await RefusedAsync(() => _site.Accounts.CreateLinkAsync(ada, before.Id)));
        Assert.Contains("your own account", await RefusedAsync(() => _site.Accounts.SetDisabledAsync(ada, before.Id, true)));
        Assert.Contains("remove yourself", await RefusedAsync(() => _site.Accounts.SetSiteAdminAsync(ada, before.Id, false)));

        Assert.True(await _site.IsLiveAsync(ada));
        Assert.Equal(before, await GetAsync(ada, "ada"));
        Assert.Empty((await _site.Accounts.GetMineAsync(ada))!.Notices);
    }

    [Fact]
    public async Task Only_live_site_admins_manage_accounts()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var bob = (await _site.TrySignInAsync("bob"))!;
        Func<UserContext, Task>[] all =
        [
            u => _site.Accounts.GetAccountsAsync(u), u => _site.Accounts.CreateAsync(u, "eve", "", true),
            u => _site.Accounts.CreateLinkAsync(u, id), u => _site.Accounts.SetDisabledAsync(u, id, true),
            u => _site.Accounts.SetSiteAdminAsync(u, id, true), u => _site.Accounts.RemoveAsync(u, id), u => _site.Accounts.GetElsewhereAsync(u),
        ];
        foreach (var action in all)
        {
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => action(bob));
        }
        await _site.Sessions.EndAllForUserAsync("ada");
        foreach (var action in all)
        {
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => action(ada));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("ann@example.com")]
    [InlineData("CORP\\ann")]
    [InlineData("ann smith")]
    [InlineData("-ann")]
    [InlineData("ann\n")]
    [InlineData("änn")]
    [InlineData("a:b")]
    public async Task Unusable_names_are_refused(string username)
    {
        var ada = await _site.SetUpAsync();
        if (username == "ann\n")
        {
            await _site.Accounts.CreateAsync(ada, username, "", false); // white space around a name is dropped
            Assert.Equal("ann", (await GetAsync(ada, "ann")).Username);
            return;
        }
        var ex = await Assert.ThrowsAsync<VaultValidationException>(() => _site.Accounts.CreateAsync(ada, username, "", false));
        Assert.Equal("username", ex.Field);
    }

    [Fact]
    public async Task A_name_is_given_out_once_even_after_disabling()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        await _site.Accounts.SetDisabledAsync(ada, id, true);
        Assert.Contains("already an account", await RefusedAsync(() => _site.Accounts.CreateAsync(ada, "BOB", "", false)));
    }

    [Fact]
    public async Task An_account_is_removed_only_when_disabled_and_after_seeing_what_belongs_to_its_name()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var bob = (await _site.TrySignInAsync("bob"))!;
        var group = await _site.Groups.CreateGroupAsync(bob, "Bob's", "");
        Assert.Contains("Disable the account first", await RefusedAsync(() => _site.Accounts.RemoveAsync(ada, id)));
        await _site.Accounts.SetDisabledAsync(ada, id, true);
        async Task<string> AskedAsync() =>
            (await Assert.ThrowsAsync<NameInUseException>(() => _site.Accounts.RemoveAsync(ada, id))).Message;
        Assert.Contains("still has 1 group membership", await AskedAsync());

        // In the bin it can still be restored, with bob in it.
        await _site.Groups.DeleteGroupAsync(ada, group.Id);
        Assert.Contains("still has 1 group membership", await AskedAsync());
        await _site.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
        Assert.EndsWith("1 group membership stayed with the username", (await _site.AuditAsync())[^1].Detail);
        await Assert.ThrowsAsync<NameInUseException>(() => _site.Accounts.CreateAsync(ada, "bob", "", false));

        var typo = await _site.AddAsync(ada, "bobb");
        await _site.Accounts.SetDisabledAsync(ada, typo, true);
        await _site.Accounts.RemoveAsync(ada, typo);
        Assert.Equal((AuditActions.AccountRemove, "bobb"), ((await _site.AuditAsync())[^1].Action, (await _site.AuditAsync())[^1].Target));
        Assert.Null(await _site.TrySignInAsync("bobb"));
        await _site.Accounts.CreateAsync(ada, "bobb", "Someone new", false);
        Assert.Null(await _site.TrySignInAsync("bobb"));
    }

    [Fact]
    public async Task Changing_the_password_makes_an_unused_reset_link_worthless()
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var bob = (await _site.TrySignInAsync("bob"))!;
        var link = await _site.Accounts.CreateLinkAsync(ada, id);
        Assert.NotNull((await GetAsync(ada, "bob")).LinkExpiresAtUtc);

        await _site.Accounts.ChangePasswordAsync(bob, LocalSite.Password, Other, null);

        Assert.Null((await GetAsync(ada, "bob")).LinkExpiresAtUtc);
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(link.Secret, "yet another passphrase", null));
        Assert.NotNull(await _site.TrySignInAsync("bob", Other));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Links_an_admin_made_for_others_end_with_their_being_one(bool disable)
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "mallory", siteAdmin: true);
        var mallory = (await _site.TrySignInAsync("mallory"))!;
        var link = await _site.Accounts.CreateAsync(mallory, "eve", "", siteAdmin: true);
        await (disable ? _site.Accounts.SetDisabledAsync(ada, id, true) : _site.Accounts.SetSiteAdminAsync(ada, id, false));
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(link.Secret, Other, null));
        await (disable ? _site.Accounts.SetDisabledAsync(ada, id, false) : _site.Accounts.SetSiteAdminAsync(ada, id, true));
        await RefusedAsync(() => _site.Accounts.UseLinkAsync(link.Secret, Other, null));
    }

    [Fact]
    public async Task Names_that_are_no_account_block_neither_links_nor_each_other()
    {
        var ada = await _site.SetUpAsync();
        var link = await _site.Accounts.CreateAsync(ada, "bob", "", false);
        foreach (var name in new[] { "@x", "", "CORP\\", "@y", " " })
        {
            await _site.SignIn.WithPasswordAsync(name, "wrong", IPAddress.Parse("198.51.100.1"), default);
        }
        await _site.Accounts.UseLinkAsync(link.Secret, Other, LocalSite.Address);
        // The address that sent them is still limited.
        await _site.SignIn.WithPasswordAsync("@z", "wrong", IPAddress.Parse("198.51.100.1"), default);
        Assert.StartsWith("Too many", await RefusedAsync(() => _site.Accounts.UseLinkAsync("x", Other, "198.51.100.1")));
    }

    [Theory]
    [InlineData("disable")]
    [InlineData("reset")]
    [InlineData("promote")]
    public async Task A_change_during_a_sign_in_leaves_no_session(string change)
    {
        var ada = await _site.SetUpAsync();
        var id = await _site.AddAsync(ada, "bob");
        var stamp = (await new LocalAuthenticator(_site.Site.Db, _site.Passwords).FindAsync("bob", default))!.Stamp;
        var vouchedFor = new AuthResult("bob", "bob", false, stamp); // the password has just been found right
        await (change switch
        {
            "disable" => _site.Accounts.SetDisabledAsync(ada, id, true),
            "promote" => _site.Accounts.SetSiteAdminAsync(ada, id, true),
            _ => _site.Accounts.UseLinkAsync((await _site.Accounts.CreateLinkAsync(ada, id)).Secret, Other, null),
        });
        await Assert.ThrowsAsync<SessionRefusedException>(() => _site.Sessions.CreateAsync(vouchedFor));
    }

    [Theory]
    [InlineData("at the sign-in page")]
    [InlineData("on the account page")]
    public async Task Guesses_sent_all_at_once_are_held_to_the_limit(string where)
    {
        using var site = new LocalSite(onDisk: true);
        var ada = await site.SetUpAsync();
        var answers = await Task.WhenAll(Enumerable.Range(0, 24).Select(i => Task.Run(async () =>
        {
            if (where == "at the sign-in page")
            {
                return (await site.SignIn.WithPasswordAsync("ada", $"guess {i}", IPAddress.Parse($"198.51.100.{i}"), default)).Error!;
            }
            return (await Assert.ThrowsAsync<VaultValidationException>(
                () => site.Accounts.ChangePasswordAsync(ada, $"guess {i}", Other, $"198.51.100.{i}"))).Message;
        })));
        Assert.Equal(3, answers.Count(a => !a.StartsWith("Too many", StringComparison.Ordinal))); // the limit here
    }

    [Fact]
    public async Task Many_right_passwords_at_once_all_get_in()
    {
        using var site = new LocalSite(onDisk: true);
        await site.SetUpAsync();
        var signedIn = await Task.WhenAll(Enumerable.Range(0, 24).Select(_ => Task.Run(() => site.TrySignInAsync("ada"))));
        Assert.DoesNotContain(signedIn, user => user is null);
    }

    [Fact]
    public async Task A_sweep_that_overlaps_a_password_change_spares_the_session_that_made_it()
    {
        var hook = new CommandHook();
        using var site = new LocalSite(onDisk: true, interceptors: hook);
        var ada = await site.SetUpAsync();
        // Between the sweep's reading the sessions and its reading the accounts.
        hook.Before(sql => sql.Contains("FROM \"Accounts\""),
            () => site.Accounts.ChangePasswordAsync(ada, LocalSite.Password, Other, null));
        await site.Sessions.EndOutdatedAsync();
        Assert.True(await site.IsLiveAsync(ada));
        Assert.NotNull(await site.TrySignInAsync("ada", Other)); // the change did happen
    }

    [Fact]
    public async Task A_name_with_a_vault_and_groups_is_given_out_only_after_seeing_that()
    {
        var ada = await _site.SetUpAsync();
        var old = TestSite.User("bob"); // from when the site used a directory
        await _site.Site.Groups.CreateGroupAsync(old, "Network", "");
        await _site.Site.Groups.EnsurePersonalVaultAsync(old);

        var ex = await Assert.ThrowsAsync<NameInUseException>(() => _site.Accounts.CreateAsync(ada, "bob", "", false));
        Assert.Contains("1 group membership and a personal vault with 0 passwords", ex.Message);
        Assert.Single(await _site.Accounts.GetAccountsAsync(ada));

        await _site.Accounts.CreateAsync(ada, "bob", "", false, confirmNameInUse: true);
        Assert.Contains(await _site.AuditAsync(), e => e.Detail.StartsWith("taking over 1 group membership", StringComparison.Ordinal));
    }

    [Fact]
    public async Task None_can_be_added_while_a_site_runs_an_older_version()
    {
        var ada = await _site.SetUpAsync();
        _site.Tracker.NoteSite("branch", knowsAccounts: false);
        Assert.Equal([new BlockingSite("branch", IsOlder: true)], await _site.Accounts.GetBlockingSitesAsync());
        Assert.StartsWith("Upgrade branch first.", await RefusedAsync(() => _site.Accounts.CreateAsync(ada, "bob", "", false)));

        _site.Tracker.NoteSite("branch", knowsAccounts: true);
        await _site.Accounts.CreateAsync(ada, "bob", "", false);
    }

    [Fact]
    public async Task A_peer_that_is_down_counts_as_it_was_last_seen()
    {
        var ada = await _site.SetUpAsync();
        _site.Replication.Peers.Add(new ReplicationOptions.Peer { Name = "branch", Url = "http://branch" });
        Assert.Contains("never heard from the peer 'branch'", await RefusedAsync(() => _site.Accounts.CreateAsync(ada, "bob", "", false)));

        await _site.Site.Engine.RememberPeerAsync("branch", knowsAccounts: false);
        Assert.Equal([new BlockingSite("branch", IsOlder: true)], await _site.Accounts.GetBlockingSitesAsync());

        await _site.Site.Engine.RememberPeerAsync("branch", knowsAccounts: true);
        Assert.Empty(await _site.Accounts.GetBlockingSitesAsync());
        await _site.Accounts.CreateAsync(ada, "bob", "", false);
    }

    [Fact]
    public async Task Group_admins_find_local_accounts_and_only_those()
    {
        var ada = await _site.SetUpAsync();
        await _site.Accounts.CreateAsync(ada, "bob", "Bob Loblaw", false);
        var group = await _site.Groups.CreateGroupAsync(ada, "Network", "");

        Assert.Equal("bob", Assert.Single((await _site.Groups.SearchAccountsAsync(ada, group.Id, "lobl")).Accounts).Username);
        await _site.Groups.AddMemberAsync(ada, group.Id, "bob", "", GroupRole.Member);
        Assert.Equal("There is no account named 'nobody'.",
            await RefusedAsync(() => _site.Groups.AddMemberAsync(ada, group.Id, "nobody", "", GroupRole.Member)));

        await using var db = _site.Site.Db.CreateDbContext();
        Assert.Equal("Bob Loblaw", (await db.GroupMembers.SingleAsync(m => m.Username == "bob")).DisplayName);
    }

    [Fact]
    public async Task Failed_sign_ins_name_an_account_that_has_never_signed_in()
    {
        var ada = await _site.SetUpAsync();
        await _site.Accounts.CreateAsync(ada, "bob", "", false);
        await _site.TrySignInAsync("bob", "wrong");
        await _site.TrySignInAsync("nobody", "wrong");
        await using var db = _site.Site.Db.CreateDbContext();
        var failures = await db.AuditEvents.Where(e => e.Action == AuditActions.LoginFailure).OrderBy(e => e.OriginSeq).ToListAsync();
        Assert.Contains(failures, e => e.Target == "bob" || e.Username == "bob");
        Assert.DoesNotContain(failures, e => e.Target == "nobody" || e.Username == "nobody");
    }

    [Fact]
    public async Task Switched_off_nothing_works()
    {
        using var site = new TestSite("ad");
        var tracker = new ReplicationStatusTracker();
        var passwords = new LocalPasswords(site.Crypto, Options.Create(new LocalPasswordOptions()));
        var accounts = new AccountService(site.Db, new SignInMethods(true, false), passwords, site.Sessions, site.Audit,
            new SignInAudit(site.Db, site.Audit, Options.Create(new AuditOptions()), Options.Create(new LdapOptions()), site.Time, NullLogger<SignInAudit>.Instance),
            new LoginThrottle(Options.Create(new LoginThrottleOptions()), site.Time, NullLogger<LoginThrottle>.Instance),
            site.Directory, tracker, Options.Create(new ReplicationOptions()), site.Time, NullLogger<AccountService>.Instance);
        var admin = TestSite.User("root", siteAdmin: true);
        Assert.Contains("switched off", await RefusedAsync(() => accounts.CreateAsync(admin, "bob", "", false)));
        Assert.Contains("switched off", await RefusedAsync(() => accounts.UseLinkAsync("x", Other, null)));
        Assert.Null(await accounts.GetMineAsync(admin));
    }
}

/// <summary>Local accounts shared by two sites.</summary>
public class LocalAccountSitesTests : IDisposable
{
    private const string Other = "a different passphrase";

    private readonly ManualTime _clock = new();
    private readonly LocalSite _hq;
    private readonly LocalSite _branch;

    public LocalAccountSitesTests()
    {
        _hq = new LocalSite("hq", _clock);
        _branch = new LocalSite("branch", _clock);
    }

    public void Dispose()
    {
        _hq.Dispose();
        _branch.Dispose();
    }

    private async Task SyncAsync()
    {
        _clock.Advance(TimeSpan.FromSeconds(1));
        await _branch.Site.PullFromAsync(_hq.Site, viaJson: true);
        await _hq.Site.PullFromAsync(_branch.Site, viaJson: true);
    }

    private async Task<string?> EndedAsync(LocalSite site, UserContext user)
    {
        await site.Sessions.EndOutdatedAsync();
        return await site.IsLiveAsync(user) ? null : "ended";
    }

    [Theory]
    [InlineData("disable")]
    [InlineData("password")]
    [InlineData("reset")]
    [InlineData("promote")]
    public async Task What_changes_on_one_site_ends_sessions_on_the_other_and_only_that_persons(string change)
    {
        var ada = await _hq.SetUpAsync();
        var id = await _hq.AddAsync(ada, "bob");
        await SyncAsync();
        var adaThere = (await _branch.TrySignInAsync("ada"))!;
        var bobThere = (await _branch.TrySignInAsync("bob"))!;
        var bobHere = (await _hq.TrySignInAsync("bob"))!;
        Assert.Null(await EndedAsync(_branch, bobThere));

        await (change switch
        {
            "disable" => _hq.Accounts.SetDisabledAsync(ada, id, true),
            "promote" => _hq.Accounts.SetSiteAdminAsync(ada, id, true),
            "password" => _hq.Accounts.ChangePasswordAsync(bobHere, LocalSite.Password, Other, null),
            _ => _hq.Accounts.UseLinkAsync((await _hq.Accounts.CreateLinkAsync(ada, id)).Secret, Other, null),
        });
        await SyncAsync();

        Assert.NotNull(await EndedAsync(_branch, bobThere));
        Assert.Null(await EndedAsync(_branch, adaThere));
        var again = change is "password" or "reset" ? Other : LocalSite.Password;
        Assert.Equal(change != "disable", await _branch.TrySignInAsync("bob", again) is not null);
    }

    [Fact]
    public async Task A_link_works_only_on_the_site_that_made_it()
    {
        var ada = await _hq.SetUpAsync();
        var link = await _hq.Accounts.CreateAsync(ada, "bob", "", false);
        await SyncAsync();
        await Assert.ThrowsAsync<VaultValidationException>(() => _branch.Accounts.UseLinkAsync(link.Secret, Other, null));
        await _hq.Accounts.UseLinkAsync(link.Secret, Other, null);
        await SyncAsync();
        Assert.NotNull(await _branch.TrySignInAsync("bob", Other));
    }

    [Fact]
    public async Task An_unused_invitation_from_one_site_is_void_once_the_other_sites_was_used()
    {
        var ada = await _hq.SetUpAsync();
        var used = await _hq.Accounts.CreateAsync(ada, "bob", "", false);
        await SyncAsync();
        var there = (await _branch.TrySignInAsync("ada"))!;
        var id = (await _branch.Accounts.GetAccountsAsync(there)).Single(a => a.Username == "bob").Id;
        var unused = await _branch.Accounts.CreateLinkAsync(there, id);
        await _hq.Accounts.UseLinkAsync(used.Secret, LocalSite.Password, null);
        await SyncAsync();
        await Assert.ThrowsAsync<VaultValidationException>(() => _branch.Accounts.UseLinkAsync(unused.Secret, Other, null));
    }

    [Fact]
    public async Task A_link_is_void_once_another_site_has_disabled_the_admin_who_made_it()
    {
        var ada = await _hq.SetUpAsync();
        var id = await _hq.AddAsync(ada, "mallory", siteAdmin: true);
        await SyncAsync();
        var link = await _branch.Accounts.CreateAsync((await _branch.TrySignInAsync("mallory"))!, "eve", "", siteAdmin: true);
        await _hq.Accounts.SetDisabledAsync(ada, id, true);
        await SyncAsync();
        await Assert.ThrowsAsync<VaultValidationException>(() => _branch.Accounts.UseLinkAsync(link.Secret, Other, null));
    }

    [Theory]
    [InlineData("disable, enable")]
    [InlineData("disable, remove")]
    [InlineData("demote, promote")]
    public async Task A_void_link_stays_void_when_what_voided_it_is_undone(string changes)
    {
        var ada = await _hq.SetUpAsync();
        var id = await _hq.AddAsync(ada, "mallory", siteAdmin: true);
        await SyncAsync();
        var link = await _branch.Accounts.CreateAsync((await _branch.TrySignInAsync("mallory"))!, "eve", "", siteAdmin: true);
        foreach (var change in changes.Split(", "))
        {
            await (change switch
            {
                "disable" => _hq.Accounts.SetDisabledAsync(ada, id, true),
                "enable" => _hq.Accounts.SetDisabledAsync(ada, id, false),
                "demote" => _hq.Accounts.SetSiteAdminAsync(ada, id, false),
                "promote" => _hq.Accounts.SetSiteAdminAsync(ada, id, true),
                _ => _hq.Accounts.RemoveAsync(ada, id, confirmBelongings: true),
            });
        }
        await SyncAsync(); // branch hears of all of it at once
        await Assert.ThrowsAsync<VaultValidationException>(() => _branch.Accounts.UseLinkAsync(link.Secret, Other, null));
    }

    [Fact]
    public async Task A_reset_link_does_not_outlive_its_accounts_being_disabled_elsewhere_for_a_while()
    {
        var ada = await _hq.SetUpAsync();
        var id = await _hq.AddAsync(ada, "bob");
        await SyncAsync();
        var link = await _branch.Accounts.CreateLinkAsync((await _branch.TrySignInAsync("ada"))!, id);
        await _hq.Accounts.SetDisabledAsync(ada, id, true);
        await _hq.Accounts.SetDisabledAsync(ada, id, false);
        await SyncAsync();
        await Assert.ThrowsAsync<VaultValidationException>(() => _branch.Accounts.UseLinkAsync(link.Secret, Other, null));
    }

    [Fact]
    public async Task Disabling_wins_over_an_earlier_change_from_a_site_whose_clock_is_ahead()
    {
        var ahead = new ManualTime();
        ahead.Advance(TimeSpan.FromMinutes(2));
        using var fast = new LocalSite("fast", ahead);
        using var slow = new LocalSite("slow", _clock);
        var ada = await fast.SetUpAsync();
        var id = await fast.AddAsync(ada, "bob");
        await fast.Accounts.SetDisabledAsync(ada, id, true);
        await fast.Accounts.SetDisabledAsync(ada, id, false);
        await slow.Site.PullFromAsync(fast.Site);
        ahead.Advance(TimeSpan.FromMinutes(1));
        _clock.Advance(TimeSpan.FromMinutes(1));

        await slow.Accounts.SetDisabledAsync((await slow.TrySignInAsync("ada"))!, id, true);
        await fast.Site.PullFromAsync(slow.Site);
        await slow.Site.PullFromAsync(fast.Site);

        Assert.Null(await fast.TrySignInAsync("bob"));
        Assert.Null(await slow.TrySignInAsync("bob"));
    }

    [Fact]
    public async Task A_link_stops_working_once_the_other_sites_disabling_arrives()
    {
        var ada = await _hq.SetUpAsync();
        var link = await _hq.Accounts.CreateAsync(ada, "bob", "", false);
        await SyncAsync();
        var there = (await _branch.TrySignInAsync("ada"))!;
        var id = (await _branch.Accounts.GetAccountsAsync(there)).Single(a => a.Username == "bob").Id;
        await _branch.Accounts.SetDisabledAsync(there, id, true);
        await SyncAsync();
        await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Accounts.UseLinkAsync(link.Secret, Other, null));
    }

    [Fact]
    public async Task Two_accounts_of_one_name_block_each_other_until_one_is_removed()
    {
        var ada = await _hq.SetUpAsync();
        await SyncAsync();
        var there = (await _branch.TrySignInAsync("ada"))!;
        await _hq.AddAsync(ada, "bob");
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.AddAsync(there, "bob", password: Other);
        var bobHere = (await _hq.TrySignInAsync("bob"))!;
        await SyncAsync();

        Assert.NotNull(await EndedAsync(_hq, bobHere));
        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Null(await site.TrySignInAsync("bob"));
            Assert.Null(await site.TrySignInAsync("bob", Other));
        }
        var clashing = (await _hq.Accounts.GetAccountsAsync(ada)).Where(a => a.Username == "bob").ToList();
        Assert.Equal([true, true], clashing.Select(a => a.Clashes));
        await Assert.ThrowsAsync<VaultValidationException>(() => _hq.Accounts.CreateLinkAsync(ada, clashing[0].Id));

        await _hq.Accounts.RemoveAsync(ada, clashing[0].Id); // the older one, made here
        await SyncAsync();
        _clock.Advance(TimeSpan.FromMinutes(20)); // the refusals above count towards the sign-in limit
        foreach (var site in new[] { _hq, _branch })
        {
            Assert.Null(await site.TrySignInAsync("bob"));
            Assert.NotNull(await site.TrySignInAsync("bob", Other));
        }
    }

    [Fact]
    public async Task Recovery_settles_a_clash_between_the_only_admins()
    {
        await _hq.SetUpAsync();
        _clock.Advance(TimeSpan.FromMinutes(1));
        await _branch.SetUpAsync(); // both set up before they ever synced
        await SyncAsync();
        Assert.Null(await _hq.TrySignInAsync("ada"));

        _hq.RecoverAdmin = "ada";
        var setup = _hq.NewSetup();
        await setup.RecoverAsync(setup.RecoveryCode, Other, null);
        await SyncAsync();

        Assert.True((await _hq.TrySignInAsync("ada", Other))!.IsSiteAdmin);
        Assert.True((await _branch.TrySignInAsync("ada", Other))!.IsSiteAdmin);
    }

    [Fact]
    public async Task The_notice_of_a_reset_link_reaches_the_other_site_and_is_dismissed_for_both()
    {
        var ada = await _hq.SetUpAsync();
        var id = await _hq.AddAsync(ada, "bob");
        await _hq.Accounts.CreateLinkAsync(ada, id);
        await SyncAsync();
        var bob = (await _branch.TrySignInAsync("bob"))!;
        var shown = Assert.Single((await _branch.Accounts.GetMineAsync(bob))!.Unread);
        await _hq.Accounts.CreateLinkAsync(ada, id); // branch has not heard of this one
        _clock.Advance(TimeSpan.FromSeconds(1));
        await _branch.Accounts.DismissNoticesAsync(bob, [shown.Id]);
        await SyncAsync();
        foreach (var site in new[] { _hq, _branch })
        {
            var mine = (await site.Accounts.GetMineAsync((await site.TrySignInAsync("bob"))!))!;
            Assert.NotEqual(shown.Id, Assert.Single(mine.Unread).Id);
            Assert.Equal(2, mine.Notices.Count);
        }
    }

    [Fact]
    public async Task Changing_the_master_key_signs_nobody_out()
    {
        var ada = await _hq.SetUpAsync();
        var rotated = new CryptoService("a new master key", [TestSite.MasterKey]);
        await KeyRotation.EnsureMasterKeyStateAsync(_hq.Site.Db, rotated, _hq.Site.Audit, NullLogger<CryptoService>.Instance);
        await using (var db = _hq.Site.Db.CreateDbContext())
        {
            var stored = (await db.AccountPasswords.SingleAsync()).EncryptedHash;
            Assert.True(rotated.TryDecrypt(stored, out _, out var active) && active);
        }
        Assert.Equal(0, await _hq.Sessions.EndOutdatedAsync());
        Assert.True(await _hq.IsLiveAsync(ada));
    }
}

/// <summary>Local accounts next to a directory that has "bob", and sites that use only the directory.</summary>
public class LocalAccountsBesideDirectoryTests : IDisposable
{
    private readonly FakeDirectory _directory = new();
    private readonly LocalSite _site;
    private readonly UserContext _admin = TestSite.User("alice", siteAdmin: true);

    public LocalAccountsBesideDirectoryTests() => _site = new LocalSite(directory: _directory);

    public void Dispose() => _site.Dispose();

    [Fact]
    public async Task There_is_no_setup_the_directorys_admins_add_the_first_account()
    {
        Assert.Equal(SetupState.Done, await _site.NewSetup().GetStateAsync());
        await _site.AddAsync(_admin, "emergency", siteAdmin: true);
        Assert.NotNull(await _site.TrySignInAsync("emergency"));
        Assert.NotNull(await _site.TrySignInAsync("bob", "bob"));
    }

    [Fact]
    public async Task The_only_local_admin_may_go() // the directory has admins of its own
    {
        var id = await _site.AddAsync(_admin, "emergency", siteAdmin: true);
        await _site.Accounts.SetDisabledAsync(_admin, id, true);
        Assert.Null(await _site.TrySignInAsync("emergency"));
    }

    [Fact]
    public async Task A_name_the_directory_has_is_refused() =>
        Assert.Contains("is an account in the directory", (await Assert.ThrowsAsync<VaultValidationException>(
            () => _site.Accounts.CreateAsync(_admin, "bob", "", false, confirmNameInUse: true))).Message);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_name_harpo_knows_is_refused_whether_or_not_the_directory_answers(bool answers)
    {
        _directory.Down = !answers;
        await _site.Site.Groups.CreateGroupAsync(TestSite.User("dave"), "Dave's", "");
        Assert.Contains("may belong to someone from the directory", (await Assert.ThrowsAsync<VaultValidationException>(
            () => _site.Accounts.CreateAsync(_admin, "dave", "", false, confirmNameInUse: true))).Message);
    }

    [Fact]
    public async Task With_the_directory_down_local_accounts_can_be_added_sign_in_and_stay_signed_in()
    {
        _directory.Down = true;
        await _site.AddAsync(_admin, "emergency", siteAdmin: true);
        var emergency = (await _site.TrySignInAsync("emergency"))!;
        Assert.Equal("The directory is down.",
            (await _site.SignIn.WithPasswordAsync("bob", "bob", IPAddress.Loopback, default)).Error);

        for (var hour = 0; hour < 7; hour++) // past the grace a directory account gets
        {
            _site.Site.Time.Advance(TimeSpan.FromHours(1));
            Assert.True(await _site.IsLiveAsync(emergency));
            await _site.Sessions.RevalidateDueAsync();
        }
        Assert.True(await _site.IsLiveAsync(emergency));
    }

    [Theory]
    [InlineData("ann")]
    [InlineData("ANN")]
    [InlineData("CORP\\ann")]
    [InlineData("ann@corp.example.com")]
    public async Task A_name_with_a_local_account_is_never_that_of_someone_in_the_directory(string typed)
    {
        await _site.AddAsync(_admin, "ann");
        _directory.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "ann", Password = "the directory's one" });
        _directory.Asked.Clear();

        Assert.Null(await _site.TrySignInAsync(typed, "the directory's one"));
        if (typed.Equals("ann", StringComparison.OrdinalIgnoreCase))
        {
            Assert.Empty(_directory.Asked); // that password did not even leave for the directory
            Assert.NotNull(await _site.TrySignInAsync(typed));
        }
    }

    [Fact]
    public async Task Each_kind_of_account_is_re_checked_where_it_belongs()
    {
        await _site.AddAsync(_admin, "ann");
        var ann = (await _site.TrySignInAsync("ann"))!;
        var bob = (await _site.TrySignInAsync("bob", "bob"))!;
        _directory.Users.DevUsers.Clear();
        _directory.Asked.Clear();
        _site.Site.Time.Advance(TimeSpan.FromMinutes(20));
        await _site.Sessions.RevalidateDueAsync();
        Assert.Equal(["bob"], _directory.Asked);
        Assert.True(await _site.IsLiveAsync(ann));
        Assert.False(await _site.IsLiveAsync(bob));
    }

    [Fact]
    public async Task Members_are_found_in_both()
    {
        await _site.AddAsync(_admin, "bobby");
        var group = await _site.Groups.CreateGroupAsync(_admin, "Network", "");
        Assert.Equal(["bob", "bobby"],
            (await _site.Groups.SearchAccountsAsync(_admin, group.Id, "bob")).Accounts.Select(a => a.Username).Order());
        await _site.Groups.AddMemberAsync(_admin, group.Id, "bobby", "", GroupRole.Member);
        await _site.Groups.AddMemberAsync(_admin, group.Id, "bob", "", GroupRole.Member);

        _directory.Down = true;
        var found = await _site.Groups.SearchAccountsAsync(_admin, group.Id, "bob");
        Assert.True(found.Available);
        Assert.Equal("bobby", Assert.Single(found.Accounts).Username);
    }

    [Fact]
    public async Task Switching_local_accounts_off_ends_their_sessions_and_no_others()
    {
        await _site.AddAsync(_admin, "ann", siteAdmin: true);
        var ann = (await _site.TrySignInAsync("ann"))!;
        var bob = (await _site.TrySignInAsync("bob", "bob"))!;
        var after = _site.SessionsWith(_directory, new SignInMethods(Directory: true, LocalAccounts: false));
        Assert.Equal(1, await after.EndOutdatedAsync());
        Assert.Equal((false, true), (await after.IsLiveAsync(ann.SessionId), await after.IsLiveAsync(bob.SessionId)));
        Assert.Equal(EndedSessions.MethodOff, Assert.Single(after.TakeEnded()).Reason);
    }

    [Fact]
    public async Task Switching_the_directory_off_ends_its_sessions_and_no_others()
    {
        await _site.AddAsync(_admin, "ann");
        var ann = (await _site.TrySignInAsync("ann"))!;
        var bob = (await _site.TrySignInAsync("bob", "bob"))!;
        var after = _site.SessionsWith(_directory, new SignInMethods(Directory: false, LocalAccounts: true));
        Assert.Equal(1, await after.EndOutdatedAsync());
        Assert.Equal((true, false), (await after.IsLiveAsync(ann.SessionId), await after.IsLiveAsync(bob.SessionId)));
    }

    [Fact]
    public async Task Where_only_the_directory_is_used_nobody_gets_the_name_of_another_sites_account()
    {
        using var branch = new LocalSite("branch");
        var ada = await branch.SetUpAsync();
        await branch.AddAsync(ada, "bob");
        await branch.Groups.EnsurePersonalVaultAsync((await branch.TrySignInAsync("bob"))!);

        using var hq = new LocalSite("hq", directory: _directory, localAccounts: false);
        var before = (await hq.TrySignInAsync("bob", "bob"))!; // the branch's bob has not arrived yet
        await hq.Site.PullFromAsync(branch.Site);

        await hq.Sessions.EndOutdatedAsync();
        Assert.False(await hq.IsLiveAsync(before));
        var refused = await hq.SignIn.WithPasswordAsync("bob", "bob", IPAddress.Loopback, default);
        Assert.Null(refused.Principal);
        Assert.Contains("another person's", refused.Error);
        Assert.Null(await hq.TrySignInAsync("bob")); // nor does the branch's password work here
        var elsewhere = await hq.Accounts.GetElsewhereAsync(_admin);
        Assert.Equal(["ada", "bob"], elsewhere.Usernames);
        Assert.Equal(["bob"], elsewhere.RefusedHere);

        Assert.Equal(2, await hq.NewSetup().CountTakenNamesAsync());

        // It is the same person: handed over where the account is, and nothing of theirs is lost.
        var id = (await branch.Accounts.GetAccountsAsync(ada)).Single(a => a.Username == "bob").Id;
        await branch.Accounts.SetDisabledAsync(ada, id, true);
        Assert.Contains("a personal vault", (await Assert.ThrowsAsync<NameInUseException>(() => branch.Accounts.RemoveAsync(ada, id))).Message);
        await branch.Accounts.RemoveAsync(ada, id, confirmBelongings: true);
        await hq.Site.PullFromAsync(branch.Site);
        var bob = (await hq.TrySignInAsync("bob", "bob"))!;
        Assert.Contains(await hq.Groups.GetMyGroupsAsync(bob), g => g.Group.OwnerUsername.Length > 0);
    }

    [Fact]
    public async Task Refusals_at_another_site_are_not_listed_as_refused_here()
    {
        using var branch = new LocalSite("branch");
        await branch.AddAsync(await branch.SetUpAsync(), "bob");
        using var hq = new LocalSite("hq", directory: _directory, localAccounts: false);
        using var third = new LocalSite("third", directory: _directory, localAccounts: false);
        await third.Site.PullFromAsync(branch.Site);
        await hq.Site.PullFromAsync(branch.Site);
        await third.SignIn.WithPasswordAsync("bob", "bob", IPAddress.Loopback, default);
        await hq.Site.PullFromAsync(third.Site);
        Assert.Equal(["bob"], (await third.Accounts.GetElsewhereAsync(_admin)).RefusedHere);
        Assert.Empty((await hq.Accounts.GetElsewhereAsync(_admin)).RefusedHere);
    }

    [Fact]
    public async Task Moving_to_a_directory_hands_every_username_over_the_last_admins_own_included()
    {
        // As Program.cs would set the site up during the move: its accounts are older than the directory.
        await _site.AddAsync(_admin, "bobby", siteAdmin: true);
        _directory.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "bobby", Password = "bobby" });
        var bobby = (await _site.TrySignInAsync("bobby"))!;
        await _site.Groups.EnsurePersonalVaultAsync(bobby);
        Assert.Null(await _site.TrySignInAsync("bobby", "bobby"));

        var id = Assert.Single(await _site.Accounts.GetAccountsAsync(bobby)).Id;
        await Assert.ThrowsAsync<NameInUseException>(() => _site.Accounts.RemoveAsync(bobby, id));
        await _site.Accounts.RemoveAsync(bobby, id, confirmBelongings: true);

        Assert.False(await _site.IsLiveAsync(bobby));
        var same = (await _site.TrySignInAsync("bobby", "bobby"))!;
        Assert.Contains(await _site.Groups.GetMyGroupsAsync(same), g => g.Group.OwnerUsername.Length > 0);
    }

    [Fact]
    public async Task A_removed_local_account_can_be_added_again_with_what_belonged_to_it()
    {
        var id = await _site.AddAsync(_admin, "ann");
        await _site.Groups.EnsurePersonalVaultAsync((await _site.TrySignInAsync("ann"))!);
        await _site.Accounts.RemoveAsync(_admin, id, confirmBelongings: true);
        await Assert.ThrowsAsync<NameInUseException>(() => _site.Accounts.CreateAsync(_admin, "ann", "", false));

        _directory.Down = true; // cannot say whether it has an ann by now
        await Assert.ThrowsAsync<VaultValidationException>(() => _site.Accounts.CreateAsync(_admin, "ann", "", false, confirmNameInUse: true));
        _directory.Down = false;
        await _site.Accounts.CreateAsync(_admin, "ann", "", false, confirmNameInUse: true);
    }
}
