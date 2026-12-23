using Harpo.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

public class LoginThrottleTests
{
    private readonly ManualTime _time = new();

    private LoginThrottle Create(bool enabled = true) => new(
        Options.Create(new LoginThrottleOptions
        {
            Enabled = enabled,
            MaxFailuresPerAccount = 5,
            MaxFailuresPerIp = 20,
            WindowMinutes = 15,
            LockoutMinutes = 5,
        }),
        _time,
        NullLogger<LoginThrottle>.Instance);

    private static void FailTimes(LoginThrottle throttle, string user, string ip, int times)
    {
        for (var i = 0; i < times; i++)
        {
            throttle.RecordFailure(user, ip);
        }
    }

    [Fact]
    public void Account_is_blocked_after_max_failures_and_others_are_not()
    {
        var throttle = Create();
        FailTimes(throttle, "alice", "10.0.0.1", 5);

        var gate = throttle.Check("alice", "10.0.0.1");
        Assert.False(gate.Allowed);
        Assert.InRange(gate.RetryAfter, TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(5));

        // The account is blocked regardless of how the name is written…
        Assert.False(throttle.Check("ALICE", "10.0.0.2").Allowed);
        Assert.False(throttle.Check("alice@corp.example.com", "10.0.0.2").Allowed);
        // …but other accounts from the same address still get through.
        Assert.True(throttle.Check("bob", "10.0.0.1").Allowed);
    }

    [Fact]
    public void Lockout_expires_and_counting_starts_fresh()
    {
        var throttle = Create();
        FailTimes(throttle, "alice", "10.0.0.1", 5);
        Assert.False(throttle.Check("alice", "10.0.0.1").Allowed);

        _time.Advance(TimeSpan.FromMinutes(6));
        Assert.True(throttle.Check("alice", "10.0.0.1").Allowed);

        // A fresh window: four more failures don't immediately re-block.
        FailTimes(throttle, "alice", "10.0.0.1", 4);
        Assert.True(throttle.Check("alice", "10.0.0.1").Allowed);
        throttle.RecordFailure("alice", "10.0.0.1");
        Assert.False(throttle.Check("alice", "10.0.0.1").Allowed);
    }

    [Fact]
    public void Successful_sign_in_resets_the_account_counter()
    {
        var throttle = Create();
        FailTimes(throttle, "alice", "10.0.0.1", 4);
        throttle.RecordSuccess("alice");
        FailTimes(throttle, "alice", "10.0.0.1", 4);
        Assert.True(throttle.Check("alice", "10.0.0.1").Allowed);
    }

    [Fact]
    public void Old_failures_age_out_of_the_window()
    {
        var throttle = Create();
        FailTimes(throttle, "alice", "10.0.0.1", 4);
        _time.Advance(TimeSpan.FromMinutes(16));
        throttle.RecordFailure("alice", "10.0.0.1");
        Assert.True(throttle.Check("alice", "10.0.0.1").Allowed);
    }

    [Fact]
    public void Address_budget_blocks_spraying_across_accounts()
    {
        var throttle = Create();
        for (var i = 0; i < 20; i++)
        {
            throttle.RecordFailure($"user{i}", "10.0.0.9");
        }

        // Any further account from that address is blocked — even a fresh one…
        Assert.False(throttle.Check("victim", "10.0.0.9").Allowed);
        // …while the same account from another address is fine.
        Assert.True(throttle.Check("victim", "10.0.0.10").Allowed);
    }

    [Fact]
    public void Success_does_not_refund_the_address_budget()
    {
        var throttle = Create();
        for (var i = 0; i < 19; i++)
        {
            throttle.RecordFailure($"user{i}", "10.0.0.9");
        }
        throttle.RecordSuccess("user3"); // sprayer found one valid credential
        throttle.RecordFailure("user99", "10.0.0.9");
        Assert.False(throttle.Check("anyone", "10.0.0.9").Allowed);
    }

    [Fact]
    public void Disabled_throttle_never_blocks()
    {
        var throttle = Create(enabled: false);
        FailTimes(throttle, "alice", "10.0.0.1", 50);
        Assert.True(throttle.Check("alice", "10.0.0.1").Allowed);
    }

    [Fact]
    public void Username_and_address_normalization()
    {
        Assert.Equal("jsmith", LoginThrottle.NormalizeUsername("  CORP\\JSmith "));
        Assert.Equal("jsmith", LoginThrottle.NormalizeUsername("jsmith@corp.example.com"));
        Assert.Equal("1.2.3.4", LoginThrottle.NormalizeAddress(System.Net.IPAddress.Parse("::ffff:1.2.3.4")));
        Assert.Null(LoginThrottle.NormalizeAddress(null));
    }

    private static async Task<LoginAttempt> SoonAsync(Task<LoginAttempt> attempt) => await attempt.WaitAsync(TimeSpan.FromSeconds(10));

    [Fact]
    public async Task No_more_attempts_run_at_once_than_there_are_failures_left()
    {
        var throttle = Create();
        FailTimes(throttle, "alice", "10.0.0.1", 3);
        var first = await SoonAsync(throttle.BeginAsync("alice", "10.0.0.1", default));
        var second = await SoonAsync(throttle.BeginAsync("ALICE@corp.example.com", "10.0.0.2", default));
        var third = throttle.BeginAsync("alice", "10.0.0.3", default);
        Assert.False(third.IsCompleted);
        (await SoonAsync(throttle.BeginAsync("bob", "10.0.0.1", default))).Dispose(); // others do not wait for alice

        // One was right, so there is room again.
        throttle.RecordSuccess("alice");
        first.Dispose();
        using var allowed = await SoonAsync(third);
        Assert.True(allowed.Gate.Allowed);

        // Room for five, of which that one and the second are still taken.
        for (var i = 0; i < 3; i++)
        {
            await SoonAsync(throttle.BeginAsync("alice", "10.0.0.4", default));
        }
        Assert.False(throttle.BeginAsync("alice", "10.0.0.4", default).IsCompleted);
        second.Dispose();
    }

    [Fact]
    public async Task Those_waiting_are_refused_once_the_ones_before_them_have_failed()
    {
        var throttle = Create();
        var running = new List<LoginAttempt>();
        for (var i = 0; i < 5; i++)
        {
            running.Add(await SoonAsync(throttle.BeginAsync("alice", "10.0.0.1", default)));
        }
        var waiting = Enumerable.Range(0, 30).Select(_ => throttle.BeginAsync("alice", "10.0.0.1", default)).ToList();
        foreach (var attempt in running)
        {
            Assert.DoesNotContain(waiting, w => w.IsCompleted);
            throttle.RecordFailure("alice", "10.0.0.1");
            attempt.Dispose();
        }
        foreach (var attempt in waiting)
        {
            Assert.False((await SoonAsync(attempt)).Gate.Allowed);
        }
        // None of them kept hold of anything: afterwards all five can run again.
        _time.Advance(TimeSpan.FromMinutes(20));
        for (var i = 0; i < 5; i++)
        {
            Assert.True((await SoonAsync(throttle.BeginAsync("alice", "10.0.0.1", default))).Gate.Allowed);
        }
    }

    [Fact]
    public async Task An_address_is_held_to_its_limit_across_accounts_and_lets_everyone_in_who_waits()
    {
        var throttle = Create();
        var running = new List<LoginAttempt>();
        for (var i = 0; i < 20; i++)
        {
            running.Add(await SoonAsync(throttle.BeginAsync($"user{i}", "10.0.0.1", default)));
        }
        var waiting = Enumerable.Range(20, 80).Select(i => throttle.BeginAsync($"user{i}", "10.0.0.1", default)).ToList();
        Assert.DoesNotContain(waiting, w => w.IsCompleted);
        (await SoonAsync(throttle.BeginAsync("elsewhere", "10.0.0.2", default))).Dispose();

        running.ForEach(a => a.Dispose());
        // Each leaves as soon as it is in: they come in in any order, and whoever is not
        // awaited yet would keep the place that the one being awaited needs.
        await Task.WhenAll(waiting.Select(async attempt =>
        {
            using var allowed = await SoonAsync(attempt);
            Assert.True(allowed.Gate.Allowed);
        }));
    }

    [Fact]
    public async Task Giving_up_while_waiting_leaves_nothing_behind()
    {
        var throttle = Create();
        var running = new List<LoginAttempt>();
        for (var i = 0; i < 20; i++)
        {
            running.Add(await SoonAsync(throttle.BeginAsync($"user{i}", "10.0.0.1", default)));
        }
        using var closed = new CancellationTokenSource();
        var waiting = Enumerable.Range(0, 5).Select(_ => throttle.BeginAsync("alice", "10.0.0.1", closed.Token)).ToList();
        closed.Cancel();
        foreach (var attempt in waiting)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => attempt);
        }
        for (var i = 0; i < 5; i++) // alice's own five were given back
        {
            await SoonAsync(throttle.BeginAsync("alice", "10.0.0.2", default));
        }
        running[0].Dispose();
        running[0].Dispose(); // once is enough: the second must not make room twice
        await SoonAsync(throttle.BeginAsync("bob", "10.0.0.1", default));
        Assert.False(throttle.BeginAsync("carol", "10.0.0.1", default).IsCompleted);
    }

    [Fact]
    public async Task Tidying_up_does_not_forget_attempts_still_running()
    {
        var throttle = Create();
        for (var i = 0; i < 5; i++)
        {
            await SoonAsync(throttle.BeginAsync("alice", null, default));
        }
        _time.Advance(TimeSpan.FromHours(1));
        throttle.Check("bob", null); // tidies
        Assert.False(throttle.BeginAsync("alice", null, default).IsCompleted);
    }

    [Fact]
    public async Task Switched_off_nothing_waits()
    {
        var throttle = Create(enabled: false);
        for (var i = 0; i < 50; i++)
        {
            Assert.True((await SoonAsync(throttle.BeginAsync("alice", "10.0.0.1", default))).Gate.Allowed);
        }
    }
}
