using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>Sign-ins in the audit trail: what is recorded, what never is, and how much an attacker can write.</summary>
public class SignInAuditTests : IDisposable
{
    private static readonly IReadOnlyList<LoginBlock> NoBlocks = [];

    private readonly TestSite _site = new("test");
    private readonly UserContext _admin = TestSite.User("root", siteAdmin: true);

    public void Dispose() => _site.Dispose();

    private SignInAudit Create(AuditOptions? options = null, IHttpContextAccessor? http = null, string upnSuffix = "corp.example.com")
    {
        var wrapped = Options.Create(options ?? new AuditOptions());
        var audit = new AuditService(_site.Db, wrapped, _site.Time, NullLogger<AuditService>.Instance, _site.Sessions, http);
        return new SignInAudit(_site.Db, audit, wrapped, Options.Create(new LdapOptions { UpnSuffix = upnSuffix }),
            _site.Time, NullLogger<SignInAudit>.Instance);
    }

    private LoginThrottle Throttle(bool enabled = true) => new(
        Options.Create(new LoginThrottleOptions { Enabled = enabled }), _site.Time, NullLogger<LoginThrottle>.Instance);

    private async Task<List<AuditEvent>> EventsAsync()
    {
        await using var db = _site.Db.CreateDbContext();
        return await db.AuditEvents.OrderBy(e => e.OriginSeq).ToListAsync();
    }

    [Fact]
    public async Task Signing_in_and_out_are_recorded_under_the_account_name()
    {
        var signIns = Create();
        await signIns.SucceededAsync(new AuthResult("Alice", "Alice Liddell", true));
        await signIns.SignedOutAsync("Alice");

        var events = await EventsAsync();
        Assert.Equal([AuditActions.LoginSuccess, AuditActions.Logout], events.Select(e => e.Action));
        Assert.All(events, e => Assert.Equal("alice", e.Username));
    }

    [Theory]
    [InlineData("bob")]
    [InlineData("BOB")]
    [InlineData("CORP\\bob")]
    [InlineData("corp.example.com\\bob")]
    [InlineData(" bob@CORP.example.com ")]
    public async Task A_failure_names_an_account_that_has_opened_Harpo(string typed)
    {
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));

        await Create().FailedAsync(typed, null, NoBlocks);

        var recorded = Assert.Single(await EventsAsync());
        Assert.Equal(AuditActions.LoginFailure, recorded.Action);
        Assert.Equal("bob", recorded.Username);
    }

    [Theory]
    [InlineData("OTHER\\bob")]
    [InlineData("bob@other.example")]
    [InlineData("bob@Hunter2!")]
    [InlineData("CORP\\bob@corp.example.com")]
    public async Task A_name_from_another_domain_is_not_held_against_the_account_of_that_name(string typed)
    {
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));

        await Create().FailedAsync(typed, null, [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5))]);
        await Create(upnSuffix: "").FailedAsync(typed, null, NoBlocks);

        var events = await EventsAsync();
        Assert.All(events.Where(e => e.Action == AuditActions.LoginFailure), e =>
        {
            Assert.Equal(SignInAudit.UnknownAccount, e.Username);
            Assert.EndsWith("the name matches bob", e.Detail);
        });
        // The throttle does block bob, whatever domain was typed.
        Assert.Equal("bob", Assert.Single(events, e => e.Action == AuditActions.LoginBlocked).Username);
        Assert.All(events, e => Assert.DoesNotContain("hunter2", e.Username + e.Target + e.Detail, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Made_up_names_cannot_hide_attempts_that_name_an_account_with_another_domain()
    {
        // The directory accepts CORP\bob even where the configured suffix is the mail domain.
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));
        var signIns = Create(upnSuffix: "example.com");
        for (var i = 0; i < SignInAudit.MaxUnnamedPerHour + 5; i++)
        {
            await signIns.FailedAsync($"guess{i}", null, NoBlocks);
        }
        for (var i = 0; i < SignInAudit.MaxPerAccountPerHour + 5; i++)
        {
            await signIns.FailedAsync("CORP\\bob", null, NoBlocks);
        }

        var events = await EventsAsync();
        Assert.Equal(SignInAudit.MaxPerAccountPerHour, events.Count(e => e.Detail.EndsWith("matches bob")));
        Assert.Contains("not recorded", Assert.Single(events, e => e.Username == "bob").Detail);
    }

    [Fact]
    public async Task A_failure_names_someone_who_was_only_ever_added_to_a_group_even_after_removal()
    {
        var alice = TestSite.User("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        await _site.Groups.AddMemberAsync(alice, group.Id, "bob", "", GroupRole.Member);
        await _site.Groups.RemoveMemberAsync(alice, group.Id, "bob");

        await Create().FailedAsync("bob", null, NoBlocks);

        Assert.Equal("bob", (await EventsAsync()).Single(e => e.Action == AuditActions.LoginFailure).Username);
    }

    [Theory]
    [InlineData("Sup3r-secret!")] // a password typed into the username box
    [InlineData("sup3r@secret!")]
    [InlineData("x\\Sup3r-secret!")]
    [InlineData("")]
    [InlineData("   ")]
    public async Task What_was_typed_is_never_stored_unless_it_is_a_known_account(string typed)
    {
        var throttle = Throttle();
        var signIns = Create();
        for (var i = 0; i < 5; i++) // up to and including the block
        {
            await signIns.FailedAsync(typed, "10.0.0.1", throttle.RecordFailure(typed, "10.0.0.1"));
        }

        var events = await EventsAsync();
        // Blank is no account, so there is none to block (the address has a limit of its own).
        var blocked = typed.Trim().Length > 0;
        Assert.Equal(blocked ? 6 : 5, events.Count);
        Assert.Equal(blocked ? AuditActions.LoginBlocked : AuditActions.LoginFailure, events[^1].Action);
        Assert.All(events, e =>
        {
            Assert.Equal(SignInAudit.UnknownAccount, e.Username);
            Assert.DoesNotContain("secret", e.Target + e.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sup3r", e.Target + e.Detail, StringComparison.OrdinalIgnoreCase);
        });
    }

    [Fact]
    public void The_throttle_reports_a_block_only_on_the_attempt_that_starts_it()
    {
        var throttle = Throttle();
        for (var i = 0; i < 4; i++)
        {
            Assert.Empty(throttle.RecordFailure("bob", "10.0.0.1"));
        }
        var block = Assert.Single(throttle.RecordFailure("bob", "10.0.0.1"));
        Assert.Equal(new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5)), block);
        Assert.Empty(throttle.RecordFailure("bob", null)); // two attempts racing past the gate

        // 20 failures from one address, spread over accounts.
        for (var i = 5; i < 19; i++)
        {
            Assert.Empty(throttle.RecordFailure($"user{i}", "10.0.0.1"));
        }
        Assert.Equal(LoginBlock.Address, Assert.Single(throttle.RecordFailure("user19", "10.0.0.1")).Kind);

        Assert.Empty(Throttle(enabled: false).RecordFailure("bob", "10.0.0.1"));
    }

    [Fact]
    public async Task A_blocked_address_names_no_account()
    {
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));
        await Create().FailedAsync("bob", "10.0.0.1",
            [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5)), new LoginBlock(LoginBlock.Address, TimeSpan.FromMinutes(5))]);

        var blocks = (await EventsAsync()).Where(e => e.Action == AuditActions.LoginBlocked).ToList();
        Assert.Equal([("bob", "account"), ("", "address")], blocks.Select(e => (e.Username, e.Target)));
        Assert.All(blocks, e => Assert.StartsWith("for 5 minutes", e.Detail));
    }

    [Fact]
    public async Task Failures_and_blocks_are_capped_per_hour_and_successes_are_not()
    {
        var signIns = Create();
        LoginBlock[] block = [new(LoginBlock.Address, TimeSpan.FromMinutes(5))];
        for (var i = 0; i < SignInAudit.MaxUnnamedPerHour + 50; i++)
        {
            await signIns.FailedAsync($"guess{i}", "10.0.0.1", block);
        }
        for (var i = 0; i < SignInAudit.MaxUnnamedPerHour + 5; i++)
        {
            await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        }

        var events = await EventsAsync();
        foreach (var action in new[] { AuditActions.LoginFailure, AuditActions.LoginBlocked })
        {
            var ofKind = events.Where(e => e.Action == action).ToList();
            Assert.Equal(SignInAudit.MaxUnnamedPerHour + 1, ofKind.Count);
            Assert.Contains("not recorded", ofKind[^1].Detail);
            Assert.DoesNotContain("not recorded", ofKind[^2].Detail);
        }
        Assert.Equal(SignInAudit.MaxUnnamedPerHour + 5, events.Count(e => e.Action == AuditActions.LoginSuccess));

        // A new hour, a new allowance.
        _site.Time.Advance(TimeSpan.FromHours(1));
        await signIns.FailedAsync("guess", null, NoBlocks);
        Assert.Equal(SignInAudit.MaxUnnamedPerHour + 2, (await EventsAsync()).Count(e => e.Action == AuditActions.LoginFailure));
    }

    [Fact]
    public async Task Neither_made_up_names_nor_another_account_can_use_up_an_accounts_allowance()
    {
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("alice"));
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));
        var signIns = Create();
        for (var i = 0; i < SignInAudit.MaxUnnamedPerHour + 5; i++)
        {
            await signIns.FailedAsync($"guess{i}", null, NoBlocks);
            await signIns.FailedAsync("alice", null, NoBlocks);
        }
        await signIns.FailedAsync("bob", null, NoBlocks);

        var events = await EventsAsync();
        Assert.Equal("", Assert.Single(events, e => e.Username == "bob").Detail);
        var alices = events.Where(e => e.Username == "alice").ToList();
        Assert.Equal(SignInAudit.MaxPerAccountPerHour + 1, alices.Count);
        Assert.Contains("not recorded", alices[^1].Detail);
        Assert.Equal(SignInAudit.MaxUnnamedPerHour + 1, events.Count(e => e.Username == SignInAudit.UnknownAccount));
    }

    [Fact]
    public async Task A_day_long_attack_is_bounded_and_still_shows_every_account_it_reaches()
    {
        var alice = TestSite.User("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        string[] accounts = [.. Enumerable.Range(0, 60).Select(i => $"user{i}"), "bob"];
        _site.Directory.Unavailable = true; // added as typed
        foreach (var account in accounts)
        {
            await _site.Groups.AddMemberAsync(alice, group.Id, account, "", GroupRole.Member);
        }
        var signIns = Create();
        async Task<List<AuditEvent>> Recorded() =>
            [.. (await EventsAsync()).Where(e => e.Action is AuditActions.LoginFailure or AuditActions.LoginBlocked)];

        // Sixty accounts and any number of made-up names, hour after hour.
        for (var hour = 0; hour < 8; hour++)
        {
            foreach (var account in accounts.SkipLast(1))
            {
                for (var i = 0; i <= SignInAudit.MaxPerAccountPerHour; i++)
                {
                    await signIns.FailedAsync(account, null, NoBlocks);
                }
            }
            for (var i = 0; i <= SignInAudit.MaxUnnamedPerHour; i++)
            {
                await signIns.FailedAsync("guess", null, NoBlocks);
            }
            _site.Time.Advance(TimeSpan.FromHours(1));
        }
        // Each limit was reached, and noted once.
        Assert.Equal(SignInAudit.MaxNamedPerDay + SignInAudit.MaxUnnamedPerDay + 2, (await Recorded()).Count);
        Assert.Equal(2, (await Recorded()).Count(e => e.Detail.Contains("within a day")));

        // An account the attack only now turns to is still seen, once.
        await signIns.FailedAsync("bob", null, NoBlocks);
        await signIns.FailedAsync("bob", null, NoBlocks);
        Assert.Equal("", Assert.Single(await Recorded(), e => e.Username == "bob").Detail);

        // And a successful sign-in is never left out.
        await signIns.SucceededAsync(new AuthResult("bob", "Bob", false));
        Assert.Single(await EventsAsync(), e => e.Action == AuditActions.LoginSuccess);

        // The next day starts afresh, for accounts and for made-up names.
        _site.Time.Advance(TimeSpan.FromHours(16));
        var before = (await Recorded()).Count;
        await signIns.FailedAsync("bob", null, NoBlocks);
        await signIns.FailedAsync("bob", null, NoBlocks);
        await signIns.FailedAsync("guess", null, NoBlocks);
        Assert.Equal(before + 3, (await Recorded()).Count);
    }

    [Fact]
    public async Task Made_up_names_do_not_use_up_the_day_for_known_accounts()
    {
        const int Hours = 5;
        var alice = TestSite.User("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        string[] accounts = [.. Enumerable.Range(0, SignInAudit.MaxNamedPerDay / SignInAudit.MaxPerAccountPerHour / Hours).Select(i => $"user{i}")];
        _site.Directory.Unavailable = true; // added as typed
        foreach (var account in accounts)
        {
            await _site.Groups.AddMemberAsync(alice, group.Id, account, "", GroupRole.Member);
        }
        var signIns = Create();
        for (var hour = 0; hour <= SignInAudit.MaxUnnamedPerDay / SignInAudit.MaxUnnamedPerHour; hour++)
        {
            for (var i = 0; i < SignInAudit.MaxUnnamedPerHour; i++)
            {
                await signIns.FailedAsync("guess", null, NoBlocks);
            }
            _site.Time.Advance(TimeSpan.FromHours(1));
        }
        Assert.Single(await EventsAsync(), e => e.Detail.Contains("within a day")); // the made-up names' day is used up

        // Nor does it hide whom a provider vouched for and who got no username.
        await signIns.ProviderRefusedAsync("ann", "refused");
        Assert.Single(await EventsAsync(), e => e.Action == AuditActions.SignInLinkRefuse && e.Detail == "refused");

        // Known accounts still have all of theirs.
        for (var hour = 0; hour < Hours; hour++)
        {
            foreach (var account in accounts)
            {
                for (var i = 0; i < SignInAudit.MaxPerAccountPerHour; i++)
                {
                    await signIns.FailedAsync(account, null, NoBlocks);
                }
            }
            _site.Time.Advance(TimeSpan.FromHours(1));
        }
        var events = await EventsAsync();
        Assert.Equal(SignInAudit.MaxNamedPerDay, events.Count(e => e.Username.StartsWith("user") && e.Action == AuditActions.LoginFailure));
        Assert.Single(events, e => e.Detail.Contains("within a day"));
    }

    [Fact]
    public async Task Every_sign_in_event_carries_the_client_address_which_can_be_searched()
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.66");
        var signIns = Create(http: new HttpContextAccessor { HttpContext = context });
        await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        await signIns.SignedOutAsync("alice");
        await signIns.FailedAsync("x", "203.0.113.66", [new LoginBlock(LoginBlock.Address, TimeSpan.FromMinutes(5))]);

        Assert.Equal(4, (await _site.Audit.GetEventPageAsync(_admin, search: "203.0.113.")).Total);
        Assert.Equal(0, (await _site.Audit.GetEventPageAsync(_admin, search: "203.0.114.")).Total);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task Either_switch_turns_all_of_it_off(bool enabled, bool signInsOn)
    {
        var signIns = Create(new AuditOptions { Enabled = enabled, SignIns = signInsOn });
        Assert.False(signIns.Enabled);

        await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        await signIns.SignedOutAsync("alice");
        await signIns.FailedAsync("alice", null, [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5))]);
        await signIns.SessionsEndedAsync([new EndedSessions("alice", EndedSessions.Disabled, 1, DateTime.UtcNow)]);

        Assert.Empty(await EventsAsync());
    }

    // ---- sessions Harpo ends by itself ----

    [Fact]
    public async Task A_disabled_account_and_a_changed_role_are_recorded_with_the_number_of_sessions()
    {
        await _site.SignInAsync("alice");
        await _site.SignInAsync("bob");
        await _site.SignInAsync("bob");
        _site.DevDirectory.DevUsers.RemoveAll(u => u.Username == "bob");
        _site.DevDirectory.DevUsers.Single(u => u.Username == "alice").IsSiteAdmin = false;
        _site.Time.Advance(TimeSpan.FromMinutes(15));

        await _site.Sessions.RevalidateDueAsync();
        await Create().SessionsEndedAsync(_site.Sessions.TakeEnded());

        var events = (await EventsAsync()).OrderBy(e => e.Username).ToList();
        Assert.All(events, e => Assert.Equal(AuditActions.SessionEnded, e.Action));
        Assert.Equal(
            [("alice", EndedSessions.RoleChanged, "1 session"), ("bob", EndedSessions.Disabled, "2 sessions")],
            events.Select(e => (e.Username, e.Target, e.Detail)));
        Assert.Empty(_site.Sessions.TakeEnded()); // handed over once
    }

    [Theory]
    [InlineData(true)]  // an open page notices first
    [InlineData(false)] // the sweep does
    public async Task An_unreachable_directory_is_recorded_whichever_check_ends_the_session(bool pageFirst)
    {
        var directory = new UnavailableDirectory();
        var sessions = new SessionService(_site.Db, directory, new SignInMethods(Directory: true, LocalAccounts: false),
            Options.Create(new AuthSessionOptions { RevalidateMinutes = 15, RevalidateGraceMinutes = 60 }),
            _site.Time, NullLogger<SessionService>.Instance);
        var id = await sessions.CreateAsync(new AuthResult("carol", "Carol", false));
        _site.Time.Advance(TimeSpan.FromMinutes(15));
        await sessions.RevalidateDueAsync();
        _site.Time.Advance(TimeSpan.FromMinutes(60));

        if (pageFirst)
        {
            Assert.False(await sessions.IsLiveAsync(id, touch: false));
        }
        await sessions.RevalidateDueAsync();

        Assert.Equal(new EndedSessions("carol", EndedSessions.Unreachable, 1, _site.Time.GetUtcNow().UtcDateTime),
            Assert.Single(sessions.TakeEnded()));
    }

    [Fact]
    public async Task Sessions_whose_grace_ends_while_a_slow_directory_is_being_asked_are_all_reported()
    {
        var directory = new UnavailableDirectory();
        var sessions = new SessionService(_site.Db, directory, new SignInMethods(Directory: true, LocalAccounts: false),
            Options.Create(new AuthSessionOptions { RevalidateMinutes = 15, RevalidateGraceMinutes = 60 }),
            _site.Time, NullLogger<SessionService>.Instance);
        for (var i = 0; i < 20; i++)
        {
            await sessions.CreateAsync(new AuthResult($"user{i}", "", false));
            _site.Time.Advance(TimeSpan.FromSeconds(10));
        }
        _site.Time.Advance(TimeSpan.FromMinutes(75) - TimeSpan.FromSeconds(190)); // two of them are over
        directory.OnAsked = () => _site.Time.Advance(TimeSpan.FromSeconds(10)); // each query times out

        var byRevalidation = await sessions.RevalidateDueAsync();
        var byPurge = await sessions.PurgeExpiredAsync();

        Assert.True(byRevalidation < 20 && byPurge > 0, $"{byRevalidation} + {byPurge}: the purge had nothing to do");
        var ended = sessions.TakeEnded();
        Assert.Equal(20, ended.Select(e => e.Username).Distinct().Count());
        Assert.All(ended, e => Assert.Equal((EndedSessions.Unreachable, 1), (e.Reason, e.Count)));
    }

    [Fact]
    public async Task After_Harpo_was_stopped_a_healthy_directory_is_not_blamed()
    {
        var alice = await _site.SignInAsync("alice");
        _site.Time.Advance(TimeSpan.FromHours(5));

        Assert.False(await _site.Sessions.IsLiveAsync(alice.SessionId)); // an open page, before the first sweep

        Assert.Equal(EndedSessions.NotRechecked, Assert.Single(_site.Sessions.TakeEnded()).Reason);
    }

    [Fact]
    public async Task A_directory_that_has_recovered_is_not_blamed_later()
    {
        var directory = new UnavailableDirectory();
        var sessions = new SessionService(_site.Db, directory, new SignInMethods(Directory: true, LocalAccounts: false),
            Options.Create(new AuthSessionOptions { RevalidateMinutes = 15, RevalidateGraceMinutes = 60 }),
            _site.Time, NullLogger<SessionService>.Instance);
        var id = await sessions.CreateAsync(new AuthResult("carol", "Carol", false));
        _site.Time.Advance(TimeSpan.FromMinutes(15));
        await sessions.RevalidateDueAsync();
        directory.Answer = RevalidationResult.Active(false);
        await sessions.RevalidateDueAsync();

        _site.Time.Advance(TimeSpan.FromMinutes(75)); // and then no sweep
        Assert.False(await sessions.IsLiveAsync(id));

        Assert.Equal(EndedSessions.NotRechecked, Assert.Single(sessions.TakeEnded()).Reason);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_session_that_had_already_run_out_is_not_reported_when_the_sweep_finds_it(bool unavailable)
    {
        var directory = new UnavailableDirectory { Answer = unavailable ? RevalidationResult.Unavailable : RevalidationResult.Disabled };
        var sessions = new SessionService(_site.Db, directory, new SignInMethods(Directory: true, LocalAccounts: false), Options.Create(new AuthSessionOptions()),
            _site.Time, NullLogger<SessionService>.Instance);
        await sessions.CreateAsync(new AuthResult("carol", "Carol", false));
        _site.Time.Advance(TimeSpan.FromHours(20));

        await sessions.RevalidateDueAsync();
        await sessions.PurgeExpiredAsync();

        Assert.Empty(sessions.TakeEnded());
    }

    [Fact]
    public async Task The_background_sweep_records_what_it_ended_with_the_time_it_ended()
    {
        var directory = new FakeDirectory();
        using var site = new LocalSite("disk", localAccounts: false, directory: directory, onDisk: true); // two loops, so two connections
        Assert.NotNull(await site.TrySignInAsync("bob", "bob"));
        directory.Users.DevUsers.Clear();
        site.Site.Time.Advance(TimeSpan.FromMinutes(15));
        using var service = new SessionMaintenanceService(site.Sessions, site.SignInAudit, new FastTimers(), NullLogger<SessionMaintenanceService>.Instance);

        await service.StartAsync(default);
        List<AuditEvent> events = [];
        for (var i = 0; i < 400 && events.Count == 0; i++)
        {
            await Task.Delay(50);
            await using var db = site.Site.Db.CreateDbContext();
            events = await db.AuditEvents.Where(e => e.Action == AuditActions.SessionEnded).ToListAsync();
        }
        await service.StopAsync(default);

        var recorded = Assert.Single(events);
        Assert.Equal(("bob", EndedSessions.Disabled), (recorded.Username, recorded.Target));
        Assert.Equal(site.Site.Time.GetUtcNow().UtcDateTime, recorded.OccurredAtUtc);
    }

    [Fact]
    public async Task Stopping_records_what_no_sweep_has_yet_at_the_time_it_happened()
    {
        var alice = await _site.SignInAsync("alice");
        _site.Time.Advance(TimeSpan.FromHours(5));
        Assert.False(await _site.Sessions.IsLiveAsync(alice.SessionId));
        var endedAt = _site.Time.GetUtcNow().UtcDateTime;
        _site.Time.Advance(TimeSpan.FromMinutes(20));

        // Real timers: stopped long before the first sweep.
        using var service = new SessionMaintenanceService(_site.Sessions, Create(), TimeProvider.System,
            NullLogger<SessionMaintenanceService>.Instance);
        await service.StartAsync(default);
        await service.StopAsync(default);

        Assert.Equal(endedAt, Assert.Single(await EventsAsync()).OccurredAtUtc);
    }

    [Fact]
    public async Task What_changed_here_ends_sessions_even_while_a_directory_does_not_answer()
    {
        using var site = new LocalSite("disk", localAccounts: false, directory: new FakeDirectory(), onDisk: true); // two loops, so two connections
        var asked = new TaskCompletionSource();
        var sessions = site.SessionsWith(new HangingDirectory(asked), site.Methods);
        await OpenAsync("bob", "");
        site.Site.Time.Advance(TimeSpan.FromMinutes(15)); // his is due
        using var service = new SessionMaintenanceService(sessions, site.SignInAudit, new FastTimers(), NullLogger<SessionMaintenanceService>.Instance);
        await service.StartAsync(default);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(20));

        await OpenAsync("carol", "hq:1"); // as of a local account, which this site has none of

        List<AuditEvent> events = [];
        for (var i = 0; i < 400 && events.Count == 0; i++)
        {
            await Task.Delay(50);
            await using var db = site.Site.Db.CreateDbContext();
            events = await db.AuditEvents.Where(e => e.Action == AuditActions.SessionEnded).ToListAsync();
        }
        await service.StopAsync(default);
        Assert.Equal(("carol", EndedSessions.MethodOff), Assert.Single(events) is var recorded ? (recorded.Username, recorded.Target) : default);

        async Task OpenAsync(string username, string stamp)
        {
            var now = site.Site.Time.GetUtcNow().UtcDateTime;
            await using var db = site.Site.Db.CreateDbContext();
            db.UserSessions.Add(new UserSession { Id = username, Username = username, CredentialStamp = stamp, CreatedAtUtc = now, LastSeenAtUtc = now, LastValidatedAtUtc = now });
            await db.SaveChangesAsync();
        }
    }

    private sealed class HangingDirectory(TaskCompletionSource asked) : IAccountStatus
    {
        public async Task<RevalidationResult> RevalidateAsync(string username, CancellationToken ct)
        {
            asked.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return RevalidationResult.Unknown;
        }
    }

    /// <summary>Timers that tick every few milliseconds, whatever period was asked for.</summary>
    private sealed class FastTimers : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            base.CreateTimer(callback, state, TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(20));
    }

    [Fact]
    public async Task Ordinary_expiry_and_signing_out_are_not_reported_as_ended_by_Harpo()
    {
        _site.SessionOptions.RevalidateMinutes = 0;
        var expired = await _site.SignInAsync("alice");
        var swept = await _site.SignInAsync("carol");
        var signedOut = await _site.SignInAsync("bob");
        Assert.True(await _site.Sessions.EndAsync(signedOut.SessionId));
        Assert.False(await _site.Sessions.EndAsync(signedOut.SessionId)); // the second tab's sign-out: nothing to record
        Assert.False(await _site.Sessions.EndAsync(null));

        _site.Time.Advance(TimeSpan.FromHours(8));
        Assert.False(await _site.Sessions.IsLiveAsync(expired.SessionId));
        await _site.Sessions.PurgeExpiredAsync();
        Assert.False(await _site.Sessions.IsLiveAsync(swept.SessionId));

        Assert.Empty(_site.Sessions.TakeEnded());
    }

    private sealed class UnavailableDirectory : IAccountStatus
    {
        public RevalidationResult Answer { get; set; } = RevalidationResult.Unavailable;
        public Action? OnAsked { get; set; }

        public Task<RevalidationResult> RevalidateAsync(string username, CancellationToken ct)
        {
            OnAsked?.Invoke();
            return Task.FromResult(Answer);
        }
    }

    // ---- reading the trail ----

    [Fact]
    public void A_sign_in_from_another_address_is_never_folded_away()
    {
        AuditEvent SignIn(int minute, string address, string detail = "") => new()
        {
            Id = Guid.NewGuid(), Action = AuditActions.LoginSuccess, Username = "alice", Target = "sign-in",
            OriginSiteId = "test", ClientAddress = address, Detail = detail, OccurredAtUtc = new DateTime(2026, 1, 1, 9, minute, 0, DateTimeKind.Utc),
        };
        var rows = AuditRow.Fold([SignIn(9, "10.0.0.5"), SignIn(8, "10.0.0.5"), SignIn(7, "203.0.113.66"), SignIn(6, "10.0.0.5")]);

        Assert.Equal([("10.0.0.5", 2), ("203.0.113.66", 1), ("10.0.0.5", 1)], rows.Select(r => (r.Latest.ClientAddress, r.Count)));
        Assert.Equal(8, rows[0].OldestUtc.Minute);
        Assert.Equal(2, AuditRow.Fold([SignIn(9, "10.0.0.5"), SignIn(8, "10.0.0.5", "the name matches bob")]).Count);
    }

    [Fact]
    public async Task Sign_ins_have_their_own_category_and_stay_out_of_Changes()
    {
        var signIns = Create();
        await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        await signIns.FailedAsync("nobody", null, [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5))]);
        await signIns.SignedOutAsync("alice");
        await signIns.SessionsEndedAsync([new EndedSessions("bob", EndedSessions.Disabled, 1, DateTime.UtcNow)]);
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("alice"));

        var page = await _site.Audit.GetEventPageAsync(_admin, AuditCategory.SignIns);
        Assert.Equal(AuditActions.SignIns.Order(), page.Items.Select(e => e.Action).Order());
        Assert.Empty((await _site.Audit.GetEventPageAsync(_admin, AuditCategory.Changes)).Items);
        Assert.Empty((await _site.Audit.GetEventPageAsync(_admin, AuditCategory.Background)).Items);

        Assert.All(AuditActions.SignIns, a => Assert.Equal(AuditCategory.SignIns, AuditActions.CategoryOf(a)));
        Assert.Equal([AuditActions.LoginSuccess, AuditActions.Logout], AuditActions.SignIns.Where(AuditActions.IsRoutine));
        Assert.True(AuditActions.IsRoutine(AuditActions.OfflineSync));
    }

    [Fact]
    public async Task Sign_ins_replicate_and_a_failure_elsewhere_still_names_a_replicated_account()
    {
        using var other = new TestSite("other", _site.Time);
        await other.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));
        await _site.PullFromAsync(other, viaJson: true);

        await Create().FailedAsync("bob", null, NoBlocks);
        await other.PullFromAsync(_site, viaJson: true);

        var seen = Assert.Single((await other.Audit.GetEventPageAsync(_admin, AuditCategory.SignIns)).Items);
        Assert.Equal(("bob", "test"), (seen.Username, seen.OriginSiteId));
    }
}
