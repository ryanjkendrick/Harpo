using System.Net;
using System.Security.Claims;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>The steps of a sign-in together: limits, check, audit trail and session, in that order.</summary>
public class SignInServiceTests : IDisposable
{
    private static readonly IPAddress Address = IPAddress.Parse("192.0.2.7");

    private readonly TestSite _site = new("test");
    private readonly CountingAuthenticator _authenticator;
    private readonly SignInService _signIn;

    public SignInServiceTests()
    {
        _authenticator = new CountingAuthenticator(new DevAuthenticator(Options.Create(_site.DevDirectory)));
        var audit = new SignInAudit(_site.Db, _site.Audit, Options.Create(new AuditOptions()),
            Options.Create(new LdapOptions()), _site.Time, NullLogger<SignInAudit>.Instance);
        var throttle = new LoginThrottle(Options.Create(new LoginThrottleOptions { MaxFailuresPerAccount = 3 }),
            _site.Time, NullLogger<LoginThrottle>.Instance);
        var codes = new SecondFactorService(_site.Db, _site.Crypto, SecondFactorPolicy.Optional, _site.Sessions, _site.Audit,
            audit, throttle, _authenticator, _site.Time, NullLogger<SecondFactorService>.Instance);
        _signIn = new SignInService(_authenticator, throttle, _site.Sessions, audit, codes, _site.Time, NullLogger<SignInService>.Instance);
    }

    public void Dispose() => _site.Dispose();

    private Task<SignInOutcome> TryAsync(string username, string password, CancellationToken ct = default) =>
        _signIn.WithPasswordAsync(username, password, Address, ct);

    private async Task<List<string>> ActionsAsync()
    {
        await using var db = _site.Db.CreateDbContext();
        return await db.AuditEvents.OrderBy(e => e.OriginSeq).Select(e => e.Action).ToListAsync();
    }

    private async Task<int> SessionCountAsync()
    {
        await using var db = _site.Db.CreateDbContext();
        return await db.UserSessions.CountAsync();
    }

    [Fact]
    public async Task The_right_password_gives_a_principal_with_a_live_session_and_is_recorded()
    {
        var outcome = await TryAsync("alice", "alice");

        Assert.Null(outcome.Error);
        Assert.Equal("alice", outcome.Principal!.Identity!.Name);
        Assert.True(outcome.Principal.IsInRole(HarpoClaims.SiteAdminRole));
        Assert.True(await _site.Sessions.IsLiveAsync(outcome.Principal.FindFirstValue(HarpoClaims.SessionId)));
        Assert.Equal([AuditActions.LoginSuccess], await ActionsAsync());
    }

    [Theory]
    [InlineData("alice")]
    [InlineData("nobody")]
    public async Task A_wrong_password_and_an_unknown_name_get_the_same_answer_and_no_session(string username)
    {
        var outcome = await TryAsync(username, "wrong");

        Assert.Null(outcome.Principal);
        Assert.Equal("Invalid username or password.", outcome.Error);
        Assert.Equal(0, await SessionCountAsync());
        Assert.Equal([AuditActions.LoginFailure], await ActionsAsync());
    }

    [Fact]
    public async Task A_blocked_account_is_refused_without_checking_even_the_right_password()
    {
        for (var i = 0; i < 3; i++)
        {
            await TryAsync("alice", "wrong");
        }
        var outcome = await TryAsync("alice", "alice");

        Assert.Null(outcome.Principal);
        Assert.StartsWith("Too many failed sign-in attempts.", outcome.Error);
        Assert.Equal(3, _authenticator.Calls);
        Assert.Equal(0, await SessionCountAsync());
        Assert.Equal(1, (await ActionsAsync()).Count(a => a == AuditActions.LoginBlocked));
    }

    [Fact]
    public async Task Signing_in_clears_the_failures_before_it()
    {
        for (var round = 0; round < 2; round++)
        {
            await TryAsync("alice", "wrong");
            await TryAsync("alice", "wrong");
            Assert.NotNull((await TryAsync("alice", "alice")).Principal);
        }
    }

    [Fact]
    public async Task An_unreachable_directory_is_not_a_failed_attempt()
    {
        _authenticator.OnAsked = () => throw new AuthenticationUnavailableException("The directory is down.");
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal("The directory is down.", (await TryAsync("alice", "alice")).Error);
        }
        Assert.Empty(await ActionsAsync());

        _authenticator.OnAsked = null;
        Assert.NotNull((await TryAsync("alice", "alice")).Principal);
    }

    [Fact]
    public async Task A_connection_closed_once_the_password_was_right_still_leaves_a_record()
    {
        using var closed = new CancellationTokenSource();
        _authenticator.OnAsked = closed.Cancel;

        await TryAsync("alice", "alice", closed.Token);

        Assert.Equal([AuditActions.LoginSuccess], await ActionsAsync());
    }

    private sealed class CountingAuthenticator(IAuthenticator inner) : IAuthenticator
    {
        public int Calls { get; private set; }
        public Action? OnAsked { get; set; }

        public Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken ct)
        {
            Calls++;
            OnAsked?.Invoke();
            return inner.AuthenticateAsync(username, password, CancellationToken.None);
        }
    }
}
