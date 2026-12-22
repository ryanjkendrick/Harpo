using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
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

    private SignInAudit Create(AuditOptions? options = null)
    {
        var wrapped = Options.Create(options ?? new AuditOptions());
        var audit = new AuditService(_site.Db, wrapped, _site.Time, NullLogger<AuditService>.Instance, _site.Sessions);
        return new SignInAudit(_site.Db, audit, wrapped, _site.Time, NullLogger<SignInAudit>.Instance);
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
    [InlineData("bob@corp.example.com")]
    public async Task A_failure_names_an_account_that_has_opened_Harpo(string typed)
    {
        await _site.Groups.EnsurePersonalVaultAsync(TestSite.User("bob"));

        await Create().FailedAsync(typed, NoBlocks);

        var recorded = Assert.Single(await EventsAsync());
        Assert.Equal(AuditActions.LoginFailure, recorded.Action);
        Assert.Equal("bob", recorded.Username);
    }

    [Fact]
    public async Task A_failure_names_someone_who_was_only_ever_added_to_a_group_even_after_removal()
    {
        var alice = TestSite.User("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        await _site.Groups.AddMemberAsync(alice, group.Id, "bob", "", GroupRole.Member);
        await _site.Groups.RemoveMemberAsync(alice, group.Id, "bob");

        await Create().FailedAsync("bob", NoBlocks);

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
            await signIns.FailedAsync(typed, throttle.RecordFailure(typed, "10.0.0.1"));
        }

        var events = await EventsAsync();
        Assert.Equal(6, events.Count);
        Assert.Equal(AuditActions.LoginBlocked, events[^1].Action);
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
        await Create().FailedAsync("bob",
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
        for (var i = 0; i < SignInAudit.MaxPerHour + 50; i++)
        {
            await signIns.FailedAsync($"guess{i}", block);
        }
        for (var i = 0; i < SignInAudit.MaxPerHour + 5; i++)
        {
            await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        }

        var events = await EventsAsync();
        foreach (var action in new[] { AuditActions.LoginFailure, AuditActions.LoginBlocked })
        {
            var ofKind = events.Where(e => e.Action == action).ToList();
            Assert.Equal(SignInAudit.MaxPerHour + 1, ofKind.Count);
            Assert.Contains("not recorded", ofKind[^1].Detail);
            Assert.DoesNotContain("not recorded", ofKind[^2].Detail);
        }
        Assert.Equal(SignInAudit.MaxPerHour + 5, events.Count(e => e.Action == AuditActions.LoginSuccess));

        // A new hour, a new allowance.
        _site.Time.Advance(TimeSpan.FromHours(1));
        await signIns.FailedAsync("guess", NoBlocks);
        Assert.Equal(SignInAudit.MaxPerHour + 2, (await EventsAsync()).Count(e => e.Action == AuditActions.LoginFailure));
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
        await signIns.FailedAsync("alice", [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5))]);
        await signIns.SessionsEndedAsync([new EndedSessions("alice", EndedSessions.Disabled, 1)]);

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
        var sessions = new SessionService(_site.Db, directory,
            Options.Create(new AuthSessionOptions { RevalidateMinutes = 15, RevalidateGraceMinutes = 60 }),
            _site.Time, NullLogger<SessionService>.Instance);
        var id = await sessions.CreateAsync(new AuthResult("carol", "Carol", false));
        _site.Time.Advance(TimeSpan.FromMinutes(75));

        if (pageFirst)
        {
            Assert.False(await sessions.IsLiveAsync(id, touch: false));
        }
        await sessions.RevalidateDueAsync();

        Assert.Equal(new EndedSessions("carol", EndedSessions.Unreachable, 1), Assert.Single(sessions.TakeEnded()));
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

    private sealed class UnavailableDirectory : IAuthenticator
    {
        public Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<RevalidationResult> RevalidateAsync(string username, CancellationToken ct) =>
            Task.FromResult(RevalidationResult.Unavailable);
    }

    // ---- reading the trail ----

    [Fact]
    public async Task Sign_ins_have_their_own_category_and_stay_out_of_Changes()
    {
        var signIns = Create();
        await signIns.SucceededAsync(new AuthResult("alice", "Alice", false));
        await signIns.FailedAsync("nobody", [new LoginBlock(LoginBlock.Account, TimeSpan.FromMinutes(5))]);
        await signIns.SignedOutAsync("alice");
        await signIns.SessionsEndedAsync([new EndedSessions("bob", EndedSessions.Disabled, 1)]);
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

        await Create().FailedAsync("bob", NoBlocks);
        await other.PullFromAsync(_site, viaJson: true);

        var seen = Assert.Single((await other.Audit.GetEventPageAsync(_admin, AuditCategory.SignIns)).Items);
        Assert.Equal(("bob", "test"), (seen.Username, seen.OriginSiteId));
    }
}
