using System.Net;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Configuration;

namespace Harpo.Tests;

/// <summary>One-time codes: setting them up, signing in with them, recovery codes, and removing them.</summary>
public class OneTimeCodeTests : IDisposable
{
    private readonly ManualTime _clock = new();
    private readonly List<LocalSite> _sites = [];

    public void Dispose() => _sites.ForEach(s => s.Dispose());

    private LocalSite NewSite(SecondFactorPolicy policy = SecondFactorPolicy.Optional, string siteId = "hq",
        FakeDirectory? directory = null, bool onDisk = false, bool localAccounts = true, bool lockout = true,
        CommandHook? hook = null)
    {
        var site = new LocalSite(siteId, _clock, directory, localAccounts, onDisk, policy, lockout, interceptors: hook is null ? [] : [hook]);
        _sites.Add(site);
        return site;
    }

    private string CodeOf(string key, int stepsAhead = 0) =>
        Totp.Generate(Totp.Parse(key), _clock.GetUtcNow().AddSeconds(30 * stepsAhead));

    /// <summary>Turns codes on; the clock moves on, so that the next code is a new one.</summary>
    private async Task<(string Key, IReadOnlyList<string> Recovery)> TurnOnAsync(
        LocalSite site, UserContext user, string password = LocalSite.Password)
    {
        var key = site.Codes.BeginSetup(user).Key;
        var recovery = await site.Codes.ConfirmSetupAsync(user, CodeOf(key), password, LocalSite.Address);
        _clock.Advance(TimeSpan.FromSeconds(60));
        return (key, recovery);
    }

    private static Task<SignInOutcome> PasswordAsync(LocalSite site, string username, string password = LocalSite.Password,
        string address = LocalSite.Address) => site.SignIn.WithPasswordAsync(username, password, IPAddress.Parse(address), default);

    private static Task<SignInOutcome> CodeAsync(LocalSite site, string? pending, string code, string address = LocalSite.Address) =>
        site.SignIn.WithCodeAsync(pending, code, IPAddress.Parse(address), default);

    private static async Task<CodeResult> UseAsync(LocalSite site, string code, string username = "ada") =>
        (await site.Codes.UseCodeAsync(username, code)).Result;

    private static async Task<int> SessionsAsync(LocalSite site, string username)
    {
        await using var db = site.Site.Db.CreateDbContext();
        return await db.UserSessions.CountAsync(s => s.Username == username);
    }

    private static async Task<List<(string Action, string Target, string Detail)>> AuditAsync(LocalSite site)
    {
        await using var db = site.Site.Db.CreateDbContext();
        return (await db.AuditEvents.OrderBy(e => e.OriginSeq).ToListAsync()).Select(e => (e.Action, e.Target, e.Detail)).ToList();
    }

    private static Task<VaultValidationException> RefusedAsync(Func<Task> action) => Assert.ThrowsAsync<VaultValidationException>(action);

    // ---- the pieces ----

    [Fact]
    public void Base32_comes_back_as_it_went_in()
    {
        for (var length = 1; length <= 40; length++)
        {
            var data = Enumerable.Range(0, length).Select(i => (byte)(i * 37 + length)).ToArray();
            Assert.Equal(data, Totp.Base32Decode(Totp.Base32Encode(data)));
        }
        Assert.Equal("MZXW6YTBOI", Totp.Base32Encode("foobar"u8.ToArray())); // RFC 4648, without its padding
    }

    /// <summary>
    /// The encoder was checked by reading back every length from 1 to 213 with Apple's
    /// decoder; this holds on to what it drew then.
    /// </summary>
    [Theory]
    [InlineData(1, 21, "2E7ADD7DFD3288D4")]
    [InlineData(60, 33, "70C1B2272D0A80D7")]
    [InlineData(120, 45, "29CAF68F980B36A3")]
    [InlineData(213, 57, "C463831103CF2588")]
    public void A_QR_code_is_drawn_as_when_another_decoder_read_it(int length, int size, string hash)
    {
        var modules = QrCode.Encode(new string('a', length))!;

        Assert.Equal(size, modules.GetLength(0));
        var drawn = string.Concat(modules.Cast<bool>().Select(m => m ? '1' : '0'));
        Assert.Equal(hash, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(drawn)))[..16]);
    }

    [Fact]
    public void Text_too_long_for_a_QR_code_leaves_the_key_to_type()
    {
        Assert.Null(QrCode.Encode(new string('a', 214)));
        var setup = NewSite().Codes.BeginSetup("someone", new string('u', 200));
        Assert.Null(setup.Modules);
        Assert.Equal(20, Totp.Base32Decode(setup.Key).Length);
    }

    [Theory]
    [InlineData(null, SecondFactorPolicy.Optional)]
    [InlineData(" ", SecondFactorPolicy.Optional)]
    [InlineData("off", SecondFactorPolicy.Off)]
    [InlineData("Required", SecondFactorPolicy.Required)]
    public void The_setting_is_read(string? value, SecondFactorPolicy expected) => Assert.Equal(expected, SecondFactorService.Resolve(Config(value)));

    [Theory]
    [InlineData("requird")]
    [InlineData("1")]
    [InlineData("7")]
    [InlineData("-1")]
    [InlineData("Off,Required")]
    [InlineData("Optional,Required")]
    public void A_setting_Harpo_does_not_know_stops_the_start(string value) =>
        Assert.Throws<InvalidOperationException>(() => SecondFactorService.Resolve(Config(value)));

    private static IConfiguration Config(string? value) => new ConfigurationBuilder()
        .AddInMemoryCollection([new KeyValuePair<string, string?>("Auth:SecondFactor", value)]).Build();

    // ---- signing in ----

    [Fact]
    public async Task Whoever_has_codes_gets_no_session_until_one_is_given()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, _) = await TurnOnAsync(site, ada);

        var first = await PasswordAsync(site, "Ada");
        Assert.Null(first.Principal);
        Assert.Null(first.Error);
        Assert.False(site.SignIn.FindPending(first.Pending)!.MustSetUp);
        Assert.Equal(1, await SessionsAsync(site, "ada")); // the one from setup

        // Nor is a key accepted that whoever knows the password made up themselves.
        var own = site.Codes.BeginSetup(first.Pending!, "ada").Key;
        Assert.Contains("not the code", (await CodeAsync(site, first.Pending, CodeOf(own))).Error);

        var second = await CodeAsync(site, first.Pending, CodeOf(key));
        Assert.True(await site.IsLiveAsync(UserContext.FromPrincipal(second.Principal!)));
        Assert.Null(site.SignIn.FindPending(first.Pending));
        Assert.Equal(2, await SessionsAsync(site, "ada"));
        Assert.Contains((AuditActions.LoginSuccess, "sign-in", "with a one-time code"), await AuditAsync(site));
        Assert.NotNull((await CodeAsync(site, first.Pending, CodeOf(key, 1))).Error); // over: not a second session
    }

    [Fact]
    public async Task A_code_works_once_and_so_does_no_earlier_one()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        Assert.NotNull((await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, CodeOf(key))).Principal);

        var again = (await PasswordAsync(site, "ada")).Pending;
        Assert.Contains("used already", (await CodeAsync(site, again, CodeOf(key))).Error);
        Assert.Contains("used already", (await CodeAsync(site, again, CodeOf(key, -1))).Error);
        Assert.NotNull((await CodeAsync(site, again, CodeOf(key, 1))).Principal);
    }

    [Fact]
    public async Task The_code_that_turned_codes_on_does_not_sign_in_as_well()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var key = site.Codes.BeginSetup(ada).Key;
        await site.Codes.ConfirmSetupAsync(ada, CodeOf(key), LocalSite.Password, null);

        Assert.Contains("used already", (await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, CodeOf(key))).Error);
    }

    [Theory]
    [InlineData(-2, false)]
    [InlineData(-1, true)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    public async Task A_clock_may_be_a_little_off(int steps, bool accepted)
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        _clock.Advance(TimeSpan.FromMinutes(2));

        var outcome = await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, CodeOf(key, steps));

        Assert.Equal(accepted, outcome.Principal is not null);
    }

    [Fact]
    public async Task Wrong_codes_count_as_failures_that_the_right_password_does_not_clear()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        for (var i = 0; i < 3; i++) // the limit of this site
        {
            var pending = (await PasswordAsync(site, "ada")).Pending;
            Assert.Contains("not the code", (await CodeAsync(site, pending, "000000")).Error);
        }

        Assert.Contains("Too many", (await PasswordAsync(site, "ada")).Error);
        Assert.Equal(3, (await AuditAsync(site)).Count(e => e.Action == AuditActions.LoginFailure && e.Detail.StartsWith("right password, wrong one-time code")));
        _clock.Advance(TimeSpan.FromMinutes(20));
        Assert.NotNull((await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, CodeOf(key))).Principal);
    }

    [Fact]
    public async Task A_blocked_account_cannot_go_on_with_a_sign_in_begun_before()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var pending = (await PasswordAsync(site, "ada")).Pending;
        for (var i = 0; i < 3; i++)
        {
            await PasswordAsync(site, "ada", "wrong");
        }

        Assert.Contains("Too many", (await CodeAsync(site, pending, CodeOf(key))).Error);
    }

    [Fact]
    public async Task Both_steps_together_clear_the_failures_before_them()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        for (var round = 0; round < 2; round++) // four failures, where three in a row are the limit
        {
            await PasswordAsync(site, "ada", "wrong");
            var pending = (await PasswordAsync(site, "ada")).Pending;
            await CodeAsync(site, pending, "000000");
            Assert.NotNull((await CodeAsync(site, pending, CodeOf(key))).Principal);
            _clock.Advance(TimeSpan.FromSeconds(60));
        }
    }

    [Fact]
    public async Task A_sign_in_waits_five_minutes_for_its_code()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var pending = (await PasswordAsync(site, "ada")).Pending;
        _clock.Advance(TimeSpan.FromMinutes(5));

        Assert.Null(site.SignIn.FindPending(pending));
        Assert.Contains("timed out", (await CodeAsync(site, pending, CodeOf(key))).Error);
        Assert.Contains("timed out", (await CodeAsync(site, null, CodeOf(key))).Error);
        Assert.Contains("timed out", (await CodeAsync(site, "made up", CodeOf(key))).Error);
    }

    [Fact]
    public async Task Only_the_latest_five_sign_ins_of_one_person_wait()
    {
        var site = NewSite();
        await TurnOnAsync(site, await site.SetUpAsync());
        var pending = new List<string>();
        for (var i = 0; i < 6; i++)
        {
            pending.Add((await PasswordAsync(site, "ada")).Pending!);
            _clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal([false, true, true, true, true, true], pending.Select(p => site.SignIn.FindPending(p) is not null));
    }

    [Theory]
    [InlineData("password")]
    [InlineData("disabled")]
    public async Task A_code_is_no_use_once_the_password_or_account_has_changed(string change)
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var id = await site.AddAsync(ada, "bob");
        var bob = (await site.TrySignInAsync("bob"))!;
        var (key, _) = await TurnOnAsync(site, bob);
        var pending = (await PasswordAsync(site, "bob")).Pending;
        if (change == "password")
        {
            await site.Accounts.UseLinkAsync((await site.Accounts.CreateLinkAsync(ada, id)).Secret, "a completely new one", LocalSite.Address);
        }
        else
        {
            await site.Accounts.SetDisabledAsync(ada, id, true);
        }

        var outcome = await CodeAsync(site, pending, CodeOf(key));

        Assert.Null(outcome.Principal);
        Assert.NotNull(outcome.Error);
    }

    [Fact]
    public async Task Sent_all_at_once_one_code_signs_in_once()
    {
        var site = NewSite(onDisk: true);
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var pending = new List<string>();
        for (var i = 0; i < 5; i++)
        {
            pending.Add((await PasswordAsync(site, "ada")).Pending!);
        }
        var code = CodeOf(key);

        var outcomes = await Task.WhenAll(pending.Select(p => Task.Run(() => CodeAsync(site, p, code))));

        Assert.Single(outcomes, o => o.Principal is not null);
    }

    // ---- the limit on wrong codes ----

    [Theory]
    [InlineData("password")]
    [InlineData("link")]
    [InlineData("no lockout")]
    public async Task Nothing_but_a_right_code_forgets_the_wrong_ones(string how)
    {
        var site = NewSite(lockout: how != "no lockout");
        var ada = await site.SetUpAsync();
        var id = await site.AddAsync(ada, "bob");
        var bob = (await site.TrySignInAsync("bob"))!;
        var (key, recovery) = await TurnOnAsync(site, bob);
        var (now, next) = (LocalSite.Password, "a completely new one");
        for (var i = 0; i < 5; i++)
        {
            var address = $"192.0.2.{10 + i}";
            var pending = (await PasswordAsync(site, "bob", now, address)).Pending;
            Assert.Contains("not the code", (await CodeAsync(site, pending, "000000", address)).Error);
            if (how == "password")
            {
                await site.Accounts.ChangePasswordAsync(bob, now, next, address);
                (now, next) = (next, now);
            }
            else if (how == "link")
            {
                await site.Accounts.UseLinkAsync((await site.Accounts.CreateLinkAsync(ada, id)).Secret, next, address);
                (now, next) = (next, now);
            }
        }

        var last = (await PasswordAsync(site, "bob", now, "192.0.2.99")).Pending;
        Assert.Contains("Too many wrong codes. Try again in about 5 minutes", (await CodeAsync(site, last, CodeOf(key), "192.0.2.99")).Error);
        Assert.Contains((AuditActions.LoginBlocked, "one-time codes", "for 5 minutes, after too many failed sign-ins"), await AuditAsync(site));
        // Not the person themselves: the block of whoever has their password does not stop a recovery code.
        Assert.NotNull((await CodeAsync(site, last, recovery[0], "192.0.2.99")).Principal);
        Assert.Equal(CodeResult.Right, await UseAsync(site, CodeOf(key), "bob"));
    }

    [Fact]
    public async Task Whoever_goes_on_guessing_waits_longer_each_time_up_to_an_hour()
    {
        var site = NewSite();
        await TurnOnAsync(site, await site.SetUpAsync());
        var waits = new List<double>();
        for (var i = 0; i < 11; i++)
        {
            var check = await site.Codes.UseCodeAsync("ada", "000000");
            Assert.Equal(CodeResult.Wrong, check.Result);
            waits.Add(check.Wait.TotalMinutes);
            if (check.Wait > TimeSpan.Zero)
            {
                Assert.Equal(CodeResult.Blocked, await UseAsync(site, "000000"));
                _clock.Advance(check.Wait);
            }
        }

        Assert.Equal([0, 0, 0, 0, 5, 10, 20, 40, 60, 60, 60], waits);
    }

    [Fact]
    public async Task A_right_code_starts_the_count_again()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        for (var round = 0; round < 3; round++)
        {
            for (var i = 0; i < 4; i++)
            {
                Assert.Equal(new CodeCheck(CodeResult.Wrong), await site.Codes.UseCodeAsync("ada", "000000"));
            }
            Assert.Equal(CodeResult.Right, await UseAsync(site, CodeOf(key)));
            _clock.Advance(TimeSpan.FromSeconds(60));
        }
    }

    [Fact]
    public async Task Wrong_codes_sent_all_at_once_are_held_to_the_limit_too()
    {
        var site = NewSite(onDisk: true, lockout: false);
        await TurnOnAsync(site, await site.SetUpAsync());

        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => UseAsync(site, "000000"))));

        Assert.Equal(5, results.Count(r => r == CodeResult.Wrong));
        Assert.Equal(15, results.Count(r => r == CodeResult.Blocked));
    }

    [Fact]
    public async Task Wrong_passwords_do_not_crowd_a_wrong_code_out_of_the_audit_log()
    {
        var site = NewSite(lockout: false);
        await TurnOnAsync(site, await site.SetUpAsync());
        for (var i = 0; i < 12; i++)
        {
            await PasswordAsync(site, "ada", "wrong");
        }

        await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, "000000");

        Assert.Contains(await AuditAsync(site), e => e.Detail == "right password, wrong one-time code");
    }

    // ---- the same form sent twice, as by a double click ----

    [Fact]
    public async Task The_same_code_sent_again_gets_the_same_session()
    {
        var site = NewSite(onDisk: true);
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var pending = (await PasswordAsync(site, "ada")).Pending;
        var code = CodeOf(key);

        var both = await Task.WhenAll(Task.Run(() => CodeAsync(site, pending, code)), Task.Run(() => CodeAsync(site, pending, code)));

        Assert.All(both, o => Assert.NotNull(o.Principal));
        Assert.Equal(2, await SessionsAsync(site, "ada")); // one, and the one from setup
        Assert.Null(await site.SignIn.FindRecoveryCodesAsync(pending));
        _clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Null((await CodeAsync(site, pending, code)).Principal);
    }

    [Fact]
    public async Task Setting_up_twice_over_while_signing_in_shows_the_same_recovery_codes()
    {
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory(), onDisk: true);
        var pending = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var code = CodeOf(site.Codes.BeginSetup(pending, "bob").Key);

        var both = await Task.WhenAll(Task.Run(() => CodeAsync(site, pending, code)), Task.Run(() => CodeAsync(site, pending, code)));

        Assert.Equal(10, both[0].RecoveryCodes!.Count);
        Assert.Equal(both[0].RecoveryCodes, both[1].RecoveryCodes);
        _clock.Advance(TimeSpan.FromMinutes(14)); // writing them all down
        Assert.Equal(both[0].RecoveryCodes, (await site.SignIn.FindRecoveryCodesAsync(pending))!.RecoveryCodes); // the page, loaded again
        Assert.Equal(1, await SessionsAsync(site, "bob"));

        var principal = await site.SignIn.SavedAsync(pending); // "I have saved them"
        Assert.True(await site.IsLiveAsync(UserContext.FromPrincipal(principal!)));
        Assert.Null(await site.SignIn.FindRecoveryCodesAsync(pending));
        Assert.Same(principal, await site.SignIn.SavedAsync(pending)); // that clicked twice
        Assert.Null((await CodeAsync(site, pending, code)).RecoveryCodes);
        _clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Null(await site.SignIn.SavedAsync(pending));
        Assert.Null(await site.SignIn.SavedAsync("no such sign-in"));
    }

    [Fact]
    public async Task The_recovery_codes_of_a_sign_in_go_with_its_session()
    {
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory());
        var pending = (await PasswordAsync(site, "bob", "bob")).Pending!;
        await CodeAsync(site, pending, CodeOf(site.Codes.BeginSetup(pending, "bob").Key));

        await site.Sessions.EndAllForUserAsync("bob");

        Assert.Null(await site.SignIn.FindRecoveryCodesAsync(pending));
        Assert.Null(await site.SignIn.SavedAsync(pending));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Recovery_codes_are_not_lost_with_the_first_click(bool somethingFails)
    {
        var hook = new CommandHook();
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory(), onDisk: true, hook: hook);
        var pending = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var code = CodeOf(site.Codes.BeginSetup(pending, "bob").Key);
        using var closed = new CancellationTokenSource();
        hook.Before(sql => sql.Contains("DELETE") && sql.Contains("UserSessions"), () => // the codes have just been saved
        {
            closed.Cancel();
            return somethingFails ? throw new InvalidOperationException("the disk is full") : Task.CompletedTask;
        });

        var first = await Record.ExceptionAsync(() => site.SignIn.WithCodeAsync(pending, code, IPAddress.Loopback, closed.Token));
        var second = await CodeAsync(site, pending, code);

        Assert.True(closed.IsCancellationRequested);
        Assert.Equal(somethingFails, first is not null);
        Assert.Equal(10, second.RecoveryCodes!.Count);
        Assert.Equal(CodeResult.Recovery, await UseAsync(site, second.RecoveryCodes[0], "bob"));
        Assert.Equal(somethingFails, second.Principal is null);
        Assert.Equal(somethingFails, second.Error is not null);
        Assert.Equal(!somethingFails, (await AuditAsync(site)).Any(e => e.Action == AuditActions.SecondFactor));
    }

    [Fact]
    public async Task Nor_are_those_made_on_the_account_page()
    {
        var hook = new CommandHook();
        var site = NewSite(onDisk: true, hook: hook);
        var ada = await site.SetUpAsync();
        var code = CodeOf(site.Codes.BeginSetup(ada).Key);
        hook.Before(sql => sql.Contains("DELETE") && sql.Contains("UserSessions"), () => throw new InvalidOperationException("the disk is full"));

        await Assert.ThrowsAnyAsync<Exception>(() => site.Codes.ConfirmSetupAsync(ada, code, LocalSite.Password, null));

        Assert.Equal(CodeResult.Recovery, await UseAsync(site, (await site.Codes.FindFreshAsync(ada, "set-up", code))![0]));
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("pushed out")]
    public async Task Nor_with_a_sign_in_that_is_dropped_while_they_are_saved(string how)
    {
        var hook = new CommandHook();
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory(), onDisk: true, hook: hook);
        var pending = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var code = CodeOf(site.Codes.BeginSetup(pending, "bob").Key);
        hook.Before(sql => sql.Contains("INSERT INTO \"SecondFactors\""), async () =>
        {
            _clock.Advance(how == "expired" ? SignInService.PendingSetupLifetime : TimeSpan.FromSeconds(1));
            for (var i = 0; i < 5; i++)
            {
                await PasswordAsync(site, "bob", "bob");
            }
        });

        var outcome = await CodeAsync(site, pending, code);

        Assert.Equal(10, outcome.RecoveryCodes!.Count);
        Assert.Equal(outcome.RecoveryCodes, (await site.SignIn.FindRecoveryCodesAsync(pending))!.RecoveryCodes);
    }

    [Fact]
    public async Task A_code_is_not_used_up_for_nothing_by_a_closed_connection()
    {
        var hook = new CommandHook();
        var site = NewSite(onDisk: true, hook: hook);
        var ada = await site.SetUpAsync();
        var (_, recovery) = await TurnOnAsync(site, ada);
        using var closed = new CancellationTokenSource();
        hook.Before(sql => sql.Contains("INSERT INTO \"UsedRecoveryCodes\""), () => // the code is being used up
        {
            hook.Before(sql => sql.Contains("FROM \"SecondFactors\""), () =>
            {
                closed.Cancel();
                return Task.CompletedTask;
            });
            return Task.CompletedTask;
        });

        var renewed = await site.Codes.RenewRecoveryCodesAsync(ada, recovery[0], null, closed.Token);

        Assert.True(closed.IsCancellationRequested);
        Assert.Equal(CodeResult.Recovery, await UseAsync(site, renewed[0]));
    }

    // ---- several sign-ins at once ----

    [Fact]
    public async Task Whoever_knows_the_password_cannot_push_out_the_sign_in_of_somebody_elsewhere()
    {
        var site = NewSite();
        var (key, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var mine = (await PasswordAsync(site, "ada")).Pending;
        var theirs = new List<string?>();
        for (var i = 0; i < 20; i++)
        {
            _clock.Advance(TimeSpan.FromSeconds(1));
            theirs.Add((await PasswordAsync(site, "ada", address: "198.51.100.9")).Pending);
        }

        Assert.Equal(theirs[^5..], theirs.Where(id => site.SignIn.FindPending(id) is not null)); // of one address, the last few
        Assert.NotNull((await CodeAsync(site, mine, CodeOf(key))).Principal);
    }

    [Fact]
    public async Task However_many_addresses_there_are_only_so_many_sign_ins_wait()
    {
        var site = NewSite();
        await TurnOnAsync(site, await site.SetUpAsync());
        var pending = new List<string?>();
        for (var i = 0; i < 60; i++)
        {
            pending.Add((await PasswordAsync(site, "ada", address: $"198.51.100.{i}")).Pending);
        }

        Assert.Equal(50, pending.Count(id => site.SignIn.FindPending(id) is not null));
    }

    [Fact]
    public async Task A_sign_in_without_a_code_does_not_slip_through_while_codes_are_turned_on()
    {
        var hook = new CommandHook();
        var site = NewSite(onDisk: true, hook: hook);
        var ada = await site.SetUpAsync();
        var code = CodeOf(site.Codes.BeginSetup(ada).Key);
        Task<SignInOutcome>? other = null;
        hook.Before(sql => sql.Contains("INSERT INTO \"SecondFactors\""), async () =>
        {
            other = Task.Run(() => PasswordAsync(site, "ada"));
            await Task.Delay(1000); // it has found no codes, and waits to write its session
        });

        await site.Codes.ConfirmSetupAsync(ada, code, LocalSite.Password, null);

        var outcome = await other!;
        Assert.Null(outcome.Principal);
        Assert.Contains("Sign in again", outcome.Error);
        Assert.Equal(1, await SessionsAsync(site, "ada"));
        Assert.Contains((AuditActions.LoginFailure, "sign-in", EndedSessions.CodesTurnedOn), await AuditAsync(site));
    }

    [Fact]
    public async Task Where_codes_are_switched_off_those_who_have_them_get_in_without()
    {
        var site = NewSite();
        var (_, _) = await TurnOnAsync(site, await site.SetUpAsync());
        var off = NewSite(SecondFactorPolicy.Off, "branch");
        await off.Site.PullFromAsync(site.Site, viaJson: true);

        Assert.NotNull((await PasswordAsync(off, "ada")).Principal);
    }

    [Theory]
    [InlineData("set-up")]
    [InlineData("renew")]
    public async Task Recovery_codes_made_twice_over_on_the_account_page_are_the_same(string action)
    {
        var site = NewSite(onDisk: true);
        var ada = await site.SetUpAsync();
        var other = (await site.TrySignInAsync("ada"))!;
        var key = action == "renew" ? (await TurnOnAsync(site, ada)).Key : site.Codes.BeginSetup(ada).Key;
        var code = CodeOf(key);
        Task<IReadOnlyList<string>> Make() => Task.Run(() => action == "renew"
            ? site.Codes.RenewRecoveryCodesAsync(ada, code, null) : site.Codes.ConfirmSetupAsync(ada, code, LocalSite.Password, null));

        var both = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Make()));

        Assert.All(both, codes => Assert.Equal(both[0], codes));
        Assert.Equal(CodeResult.Recovery, await UseAsync(site, both[0][0]));
        Assert.Equal(both[0], await site.Codes.FindFreshAsync(ada));
        Assert.Equal(both[0], await site.Codes.FindFreshAsync(ada, action, code));
        Assert.Null(await site.Codes.FindFreshAsync(ada, action, "123456"));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.FindFreshAsync(other)); // turning them on ended that session
        _clock.Advance(SecondFactorService.ShownAgainFor);
        Assert.Null(await site.Codes.FindFreshAsync(ada));
    }

    // ---- recovery codes ----

    [Fact]
    public async Task Each_recovery_code_signs_in_once_however_it_is_typed()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (_, recovery) = await TurnOnAsync(site, ada);
        Assert.Equal(10, recovery.Distinct().Count());

        var typed = " " + recovery[3].ToLowerInvariant().Replace('-', ' ');
        Assert.NotNull((await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, typed)).Principal);
        Assert.Contains((AuditActions.LoginSuccess, "sign-in", "with a recovery code"), await AuditAsync(site));
        Assert.Equal(9, (await site.Codes.GetMineAsync(ada))!.RecoveryCodesLeft);
        Assert.NotNull((await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, recovery[3])).Error);
        Assert.NotNull((await CodeAsync(site, (await PasswordAsync(site, "ada")).Pending, recovery[4])).Principal);
    }

    [Fact]
    public async Task Sent_all_at_once_one_recovery_code_signs_in_once()
    {
        var site = NewSite(onDisk: true);
        var (_, recovery) = await TurnOnAsync(site, await site.SetUpAsync());

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => UseAsync(site, recovery[0]))));

        Assert.Single(results, r => r == CodeResult.Recovery);
    }

    [Fact]
    public async Task One_password_gives_one_session_however_many_codes_come_at_once()
    {
        var site = NewSite(onDisk: true);
        var (_, recovery) = await TurnOnAsync(site, await site.SetUpAsync());
        var pending = (await PasswordAsync(site, "ada")).Pending;

        var outcomes = await Task.WhenAll(recovery.Select(c => Task.Run(() => CodeAsync(site, pending, c))));

        Assert.Single(outcomes, o => o.Principal is not null);
        Assert.Equal(2, await SessionsAsync(site, "ada")); // with the one from setup
    }

    [Fact]
    public async Task The_key_and_recovery_codes_are_not_readable_in_the_database()
    {
        var site = NewSite();
        var (key, recovery) = await TurnOnAsync(site, await site.SetUpAsync());

        await using var db = site.Site.Db.CreateDbContext();
        var row = await db.SecondFactors.SingleAsync();
        Assert.DoesNotContain(Convert.ToBase64String(Totp.Base32Decode(key)), row.EncryptedSecret);
        var hashes = (await db.RecoveryCodeSets.SingleAsync()).Hashes;
        Assert.Equal(10, hashes.Split('\n').Length);
        Assert.All(recovery, c => Assert.DoesNotContain(c.Replace("-", ""), hashes));
    }

    [Fact]
    public async Task New_recovery_codes_replace_the_old_ones()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, old) = await TurnOnAsync(site, ada);

        await RefusedAsync(() => site.Codes.RenewRecoveryCodesAsync(ada, "000000", LocalSite.Address));
        var renewed = await site.Codes.RenewRecoveryCodesAsync(ada, CodeOf(key), LocalSite.Address);

        Assert.Equal(CodeResult.Wrong, await UseAsync(site, old[0]));
        Assert.Equal(CodeResult.Recovery, await UseAsync(site, renewed[0]));
        Assert.Contains((AuditActions.SecondFactor, "ada", "new recovery codes"), await AuditAsync(site));
    }

    // ---- setting up ----

    [Fact]
    public async Task Codes_are_on_only_once_the_app_has_shown_a_right_one()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var setup = site.Codes.BeginSetup(ada);
        Assert.Equal(setup.Key, site.Codes.BeginSetup(ada).Key); // reloading the page
        Assert.Equal(setup.Key.Replace(" ", ""), System.Web.HttpUtility.ParseQueryString(new Uri(setup.Uri).Query)["secret"]);

        await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, "000000", "", LocalSite.Address));
        Assert.NotNull((await PasswordAsync(site, "ada")).Principal);

        await site.Codes.ConfirmSetupAsync(ada, CodeOf(setup.Key), LocalSite.Password, LocalSite.Address);
        Assert.NotNull((await PasswordAsync(site, "ada")).Pending);
        Assert.NotEqual(setup.Key, site.Codes.BeginSetup(ada).Key);
        Assert.Contains((AuditActions.SecondFactor, "ada", "set up"), await AuditAsync(site));
    }

    [Fact]
    public async Task A_key_shown_is_good_for_a_quarter_of_an_hour()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var key = site.Codes.BeginSetup(ada).Key;
        _clock.Advance(SecondFactorService.SetupLifetime);

        Assert.Contains("too long", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), "", null))).Message);
        Assert.NotEqual(key, site.Codes.BeginSetup(ada).Key);
    }

    [Fact]
    public async Task Moving_to_another_app_takes_a_code_of_the_old_one_too()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (old, recovery) = await TurnOnAsync(site, ada);
        var key = site.Codes.BeginSetup(ada).Key;

        Assert.Equal("proof", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), "", null))).Field);
        Assert.Equal("proof", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), CodeOf(key), null))).Field);
        // A slip in the new code costs nothing: neither the recovery code nor the old app's code.
        Assert.Equal("code", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, "000000", recovery[0], null))).Field);
        Assert.Equal(10, (await site.Codes.GetMineAsync(ada))!.RecoveryCodesLeft);

        await site.Codes.ConfirmSetupAsync(ada, CodeOf(key), CodeOf(old), null); // both of the same 30 seconds
        _clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Equal(CodeResult.Wrong, await UseAsync(site, CodeOf(old)));
        Assert.Equal(CodeResult.Wrong, await UseAsync(site, recovery[1]));
        Assert.Equal(CodeResult.Right, await UseAsync(site, CodeOf(key)));
    }

    [Fact]
    public async Task An_open_page_cannot_be_used_to_guess_codes()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, _) = await TurnOnAsync(site, ada);
        for (var i = 0; i < 3; i++)
        {
            await RefusedAsync(() => site.Codes.TurnOffAsync(ada, "000000", LocalSite.Address));
        }

        Assert.Contains("Too many", (await RefusedAsync(() => site.Codes.TurnOffAsync(ada, CodeOf(key), LocalSite.Address))).Message);
    }

    [Fact]
    public async Task Turning_them_off_takes_a_code_and_makes_the_password_enough_again()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, _) = await TurnOnAsync(site, ada);

        await site.Codes.TurnOffAsync(ada, CodeOf(key), LocalSite.Address);

        Assert.Null(await site.Codes.GetMineAsync(ada));
        Assert.NotNull((await PasswordAsync(site, "ada")).Principal);
        Assert.Equal(CodeResult.NotSetUp, await UseAsync(site, CodeOf(key, 1)));
        await TurnOnAsync(site, ada); // and on again
        Assert.NotNull((await PasswordAsync(site, "ada")).Pending);
    }

    [Fact]
    public async Task A_session_that_has_ended_changes_nothing()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, _) = await TurnOnAsync(site, ada);
        await site.Sessions.EndAsync(ada.SessionId);

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.TurnOffAsync(ada, CodeOf(key), null));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.RenewRecoveryCodesAsync(ada, CodeOf(key), null));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), "", null));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.GetAllAsync(ada));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.RemoveAsync(ada, "bob"));
    }

    [Fact]
    public async Task Setting_up_takes_the_password_and_ends_other_sessions()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var elsewhere = (await site.TrySignInAsync("ada"))!;
        var key = site.Codes.BeginSetup(ada).Key;
        foreach (var wrong in new[] { "", "not the password", CodeOf(key) })
        {
            Assert.Equal("proof", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), wrong, "192.0.2.50"))).Field);
        }
        Assert.Contains("Too many", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), LocalSite.Password, "192.0.2.50"))).Message);
        Assert.False(await site.Codes.HasAsync("ada"));
        _clock.Advance(TimeSpan.FromMinutes(6));

        await site.Codes.ConfirmSetupAsync(ada, CodeOf(key), LocalSite.Password, "192.0.2.50");

        Assert.True(await site.IsLiveAsync(ada));
        Assert.False(await site.IsLiveAsync(elsewhere));
    }

    [Fact]
    public async Task The_directory_is_asked_for_the_password_by_the_name_that_was_typed()
    {
        var directory = new FakeDirectory();
        var site = NewSite(directory: directory);
        var bob = UserContext.FromPrincipal((await PasswordAsync(site, "CORP\\bob", "bob")).Principal!);
        directory.Asked.Clear();

        await TurnOnAsync(site, bob, "bob");
        Assert.Equal(["CORP\\bob"], directory.Asked);

    }

    [Fact]
    public async Task While_the_directory_is_down_its_people_cannot_set_up_and_are_told_why()
    {
        var directory = new FakeDirectory();
        var site = NewSite(directory: directory);
        var bob = UserContext.FromPrincipal((await PasswordAsync(site, "bob", "bob")).Principal!);
        directory.Down = true;

        Assert.Contains("down", (await RefusedAsync(() => TurnOnAsync(site, bob, "bob"))).Message);
        Assert.False(await site.Codes.HasAsync("bob"));
    }

    // ---- required, and off ----

    [Fact]
    public async Task Where_required_people_set_codes_up_before_they_get_in()
    {
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory());
        var first = await PasswordAsync(site, "bob", "bob"); // from the directory
        Assert.Null(first.Principal);
        Assert.True(site.SignIn.FindPending(first.Pending)!.MustSetUp);
        var key = site.Codes.BeginSetup(first.Pending!, "bob").Key;
        Assert.NotEqual(key, site.Codes.BeginSetup((await PasswordAsync(site, "bob", "bob")).Pending!, "bob").Key); // not shown to another browser

        Assert.Contains("not the code", (await CodeAsync(site, first.Pending, "000000")).Error);
        Assert.Equal(0, await SessionsAsync(site, "bob"));
        var done = await CodeAsync(site, first.Pending, CodeOf(key));

        Assert.NotNull(done.Principal);
        Assert.Equal(10, done.RecoveryCodes!.Count);
        Assert.False(site.SignIn.FindPending((await PasswordAsync(site, "bob", "bob")).Pending)!.MustSetUp);
        var bob = UserContext.FromPrincipal(done.Principal);
        _clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Contains("Everyone", (await RefusedAsync(() => site.Codes.TurnOffAsync(bob, CodeOf(key), null))).Message);
    }

    [Fact]
    public async Task Two_browsers_setting_up_for_one_person_do_not_overwrite_each_other()
    {
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory());
        var one = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var other = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var (keyOne, keyOther) = (site.Codes.BeginSetup(one, "bob").Key, site.Codes.BeginSetup(other, "bob").Key);

        Assert.NotNull((await CodeAsync(site, one, CodeOf(keyOne))).Principal);
        var late = await CodeAsync(site, other, CodeOf(keyOther));

        Assert.Null(late.Principal);
        Assert.Contains("set up already", late.Error);
        Assert.Equal(CodeResult.Right, await UseAsync(site, CodeOf(keyOne, 1), "bob"));
    }

    [Fact]
    public async Task Codes_are_not_set_up_with_a_password_that_was_reset_meanwhile()
    {
        var site = NewSite(SecondFactorPolicy.Required);
        var ada = await site.SetUpAsync();
        var id = await site.AddAsync(ada, "bob");
        var pending = (await PasswordAsync(site, "bob")).Pending!;
        var key = site.Codes.BeginSetup(pending, "bob").Key;
        await site.Accounts.UseLinkAsync((await site.Accounts.CreateLinkAsync(ada, id)).Secret, "a completely new one", LocalSite.Address);

        Assert.NotNull((await CodeAsync(site, pending, CodeOf(key))).Error);
        Assert.False(await site.Codes.HasAsync("bob"));
    }

    [Fact]
    public async Task Where_switched_off_nobody_is_asked()
    {
        var site = NewSite();
        await TurnOnAsync(site, await site.SetUpAsync());
        var off = NewSite(SecondFactorPolicy.Off, "branch");
        await off.Site.PullFromAsync(site.Site, viaJson: true);

        var there = await PasswordAsync(off, "ada");

        Assert.NotNull(there.Principal);
        Assert.Equal(1, await off.Codes.CountAsync());
        var ada = UserContext.FromPrincipal(there.Principal);
        await RefusedAsync(() => off.Codes.ConfirmSetupAsync(ada, "000000", "", null));
    }

    // ---- between sites, and for site admins ----

    [Fact]
    public async Task Codes_set_up_on_one_site_count_on_the_others()
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var (key, recovery) = await TurnOnAsync(hq, await hq.SetUpAsync());
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);

        Assert.NotNull((await CodeAsync(branch, (await PasswordAsync(branch, "ada")).Pending, recovery[0])).Principal);
        Assert.NotNull((await CodeAsync(branch, (await PasswordAsync(branch, "ada")).Pending, CodeOf(key))).Principal);
        await hq.Site.PullFromAsync(branch.Site, viaJson: true);
        Assert.Equal(CodeResult.Wrong, await UseAsync(hq, recovery[0])); // used up everywhere
    }

    [Theory]
    [InlineData("move")]
    [InlineData("renew")]
    [InlineData("remove")]
    public async Task A_recovery_code_used_elsewhere_does_not_undo_a_change_made_here(string change)
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var ada = await hq.SetUpAsync();
        await hq.AddAsync(ada, "bob");
        var bob = (await hq.TrySignInAsync("bob"))!;
        var (oldKey, old) = await TurnOnAsync(hq, bob);
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        var key = oldKey;
        IReadOnlyList<string> recovery = [];
        switch (change)
        {
            case "move":
                key = hq.Codes.BeginSetup(bob).Key;
                recovery = await hq.Codes.ConfirmSetupAsync(bob, CodeOf(key), CodeOf(oldKey), LocalSite.Address);
                break;
            case "renew":
                recovery = await hq.Codes.RenewRecoveryCodesAsync(bob, CodeOf(key), LocalSite.Address);
                break;
            default:
                await hq.Codes.RemoveAsync(ada, "bob");
                break;
        }
        _clock.Advance(TimeSpan.FromSeconds(60));
        // The branch has not heard of it.
        Assert.NotNull((await CodeAsync(branch, (await PasswordAsync(branch, "bob")).Pending, old[0])).Principal);

        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        await hq.Site.PullFromAsync(branch.Site, viaJson: true);

        foreach (var site in new[] { hq, branch })
        {
            Assert.Equal(change != "remove", await site.Codes.HasAsync("bob"));
            Assert.Equal(change == "remove" ? CodeResult.NotSetUp : CodeResult.Wrong, await UseAsync(site, old[1], "bob"));
            if (change != "remove")
            {
                Assert.Equal(CodeResult.Right, await UseAsync(site, CodeOf(key), "bob"));
                Assert.Equal(CodeResult.Recovery, await UseAsync(site, recovery[site == hq ? 0 : 1], "bob"));
            }
        }
    }

    [Fact]
    public async Task Different_recovery_codes_used_at_two_sites_are_both_used_up()
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var ada = await hq.SetUpAsync();
        var (_, recovery) = await TurnOnAsync(hq, ada);
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        Assert.Equal(CodeResult.Recovery, await UseAsync(hq, recovery[0]));
        Assert.Equal(CodeResult.Recovery, await UseAsync(branch, recovery[1]));

        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        await hq.Site.PullFromAsync(branch.Site, viaJson: true);

        Assert.Equal(CodeResult.Wrong, await UseAsync(hq, recovery[1]));
        Assert.Equal(CodeResult.Wrong, await UseAsync(branch, recovery[0]));
        Assert.Equal(8, (await hq.Codes.GetMineAsync(ada))!.RecoveryCodesLeft);
    }

    [Theory]
    [InlineData(SecondFactorPolicy.Required, false)]
    [InlineData(SecondFactorPolicy.Optional, true)]
    public async Task Whoever_shares_a_username_with_a_local_account_is_told_so_and_not_asked_for_a_code(
        SecondFactorPolicy policy, bool theOtherHasCodes)
    {
        var hq = NewSite();
        var ada = await hq.SetUpAsync();
        await hq.AddAsync(ada, "bob");
        if (theOtherHasCodes)
        {
            await TurnOnAsync(hq, (await hq.TrySignInAsync("bob"))!);
        }
        var branch = NewSite(policy, "branch", new FakeDirectory(), localAccounts: false);
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);

        var outcome = await PasswordAsync(branch, "bob", "bob");

        Assert.Null(outcome.Pending);
        Assert.Contains("Your username is also that of an account", outcome.Error);
        Assert.Contains((AuditActions.LoginFailure, "sign-in", EndedSessions.NameTaken), await AuditAsync(branch));
    }

    [Fact]
    public async Task Whoever_shares_a_username_with_somebody_from_single_sign_on_is_told_so()
    {
        var site = NewSite(directory: new FakeDirectory(), localAccounts: false);
        await using (var db = site.Site.Db.CreateDbContext())
        {
            db.SignInLinks.Add(new SignInLink { Id = Guid.NewGuid(), Provider = "https://sso.example", Subject = "1", Username = "bob", LinkedAtUtc = _clock.GetUtcNow().UtcDateTime });
            await db.SaveChangesAsync();
        }

        var outcome = await PasswordAsync(site, "bob", "bob");

        Assert.Contains("Your username is that of somebody who uses single sign-on, which this site does not have", outcome.Error);
        Assert.Contains((AuditActions.LoginFailure, "sign-in", EndedSessions.NameLinked), await AuditAsync(site));
    }

    [Theory]
    [InlineData("move")]
    [InlineData("remove")]
    public async Task New_recovery_codes_made_elsewhere_do_not_bring_back_the_old_app(string change)
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var ada = await hq.SetUpAsync();
        await hq.AddAsync(ada, "bob");
        var bob = (await hq.TrySignInAsync("bob"))!;
        var (oldKey, old) = await TurnOnAsync(hq, bob);
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        var there = UserContext.FromPrincipal((await CodeAsync(branch, (await PasswordAsync(branch, "bob")).Pending, old[0])).Principal!);
        var newKey = oldKey;
        IReadOnlyList<string> recovery = [];
        if (change == "move")
        {
            newKey = hq.Codes.BeginSetup(bob).Key;
            recovery = await hq.Codes.ConfirmSetupAsync(bob, CodeOf(newKey), CodeOf(oldKey), null);
        }
        else
        {
            await hq.Codes.RemoveAsync(ada, "bob");
        }
        _clock.Advance(TimeSpan.FromSeconds(60));
        var stale = await branch.Codes.RenewRecoveryCodesAsync(there, CodeOf(oldKey), null); // it has not heard of that

        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        await hq.Site.PullFromAsync(branch.Site, viaJson: true);

        _clock.Advance(TimeSpan.FromSeconds(60));
        foreach (var site in new[] { hq, branch })
        {
            Assert.Equal(change == "move", await site.Codes.HasAsync("bob"));
            Assert.NotEqual(CodeResult.Right, await UseAsync(site, CodeOf(oldKey), "bob"));
            Assert.NotEqual(CodeResult.Recovery, await UseAsync(site, stale[0], "bob"));
        }
        if (change == "move")
        {
            Assert.Equal(CodeResult.Right, await UseAsync(hq, CodeOf(newKey), "bob"));
            Assert.Equal(CodeResult.Recovery, await UseAsync(branch, recovery[0], "bob"));
        }
    }

    [Fact]
    public async Task New_recovery_codes_count_at_every_site()
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var ada = await hq.SetUpAsync();
        var (key, old) = await TurnOnAsync(hq, ada);
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        var renewed = await hq.Codes.RenewRecoveryCodesAsync(ada, CodeOf(key), null);

        await branch.Site.PullFromAsync(hq.Site, viaJson: true);

        Assert.Equal(CodeResult.Wrong, await UseAsync(branch, old[0]));
        Assert.Equal(CodeResult.Recovery, await UseAsync(branch, renewed[0]));
    }

    [Fact]
    public async Task Whose_codes_were_removed_is_told_by_whom_on_every_site()
    {
        var (hq, branch) = (NewSite(), NewSite(siteId: "branch"));
        var ada = await hq.SetUpAsync();
        await hq.AddAsync(ada, "bob");
        var bob = (await hq.TrySignInAsync("bob"))!;
        await TurnOnAsync(hq, bob);
        Assert.Empty(await hq.Codes.GetRemovalsAsync(bob));
        await branch.Site.PullFromAsync(hq.Site, viaJson: true); // it knew the codes
        await hq.Codes.RemoveAsync(ada, "bob");
        await branch.Site.PullFromAsync(hq.Site, viaJson: true);
        var there = (await branch.TrySignInAsync("bob"))!;
        var first = Assert.Single(await branch.Codes.GetRemovalsAsync(there));
        Assert.Equal(("ada", false), (first.RemovedBy, first.Seen));

        await hq.Codes.DismissRemovalsAsync(ada, [first.Id]); // not hers to read
        Assert.False(Assert.Single(await hq.Codes.GetRemovalsAsync(bob)).Seen);
        await branch.Codes.DismissRemovalsAsync(there, [first.Id]);
        await hq.Site.PullFromAsync(branch.Site, viaJson: true);
        Assert.True(Assert.Single(await hq.Codes.GetRemovalsAsync(bob)).Seen);
        Assert.Empty(await hq.Codes.GetRemovalsAsync(ada));

        _clock.Advance(TimeSpan.FromSeconds(60));
        await TurnOnAsync(hq, bob);
        await hq.Codes.RemoveAsync(ada, "bob");
        await hq.Codes.DismissRemovalsAsync(bob, [first.Id]); // an old page, which did not show the second
        Assert.Equal([false, true], (await hq.Codes.GetRemovalsAsync(bob)).Select(r => r.Seen));
    }

    [Fact]
    public async Task Whoever_removed_the_codes_cannot_hide_it_by_setting_them_up_and_turning_them_off()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        await site.AddAsync(ada, "bob");
        await TurnOnAsync(site, (await site.TrySignInAsync("bob"))!);
        await site.Codes.RemoveAsync(ada, "bob");

        var intruder = (await site.TrySignInAsync("bob"))!;
        var (key, _) = await TurnOnAsync(site, intruder);
        await site.Codes.TurnOffAsync(intruder, CodeOf(key), null);

        Assert.Equal("ada", Assert.Single(await site.Codes.GetRemovalsAsync((await site.TrySignInAsync("bob"))!)).RemovedBy); // and none for their own
    }

    [Fact]
    public async Task Wrong_codes_on_the_account_page_are_audited()
    {
        var site = NewSite(lockout: false);
        var ada = await site.SetUpAsync();
        await TurnOnAsync(site, ada);

        for (var i = 0; i < 5; i++)
        {
            await RefusedAsync(() => site.Codes.TurnOffAsync(ada, "000000", null));
        }

        var audit = await AuditAsync(site);
        Assert.Equal(5, audit.Count(e => e == (AuditActions.SecondFactor, "ada", "wrong code when changing one-time codes")));
        Assert.Contains(audit, e => e.Action == AuditActions.LoginBlocked && e.Target == LoginBlock.Codes);
    }

    [Fact]
    public async Task Wrong_passwords_on_the_account_page_are_audited_and_so_is_the_block()
    {
        var site = NewSite(); // blocks after three
        var ada = await site.SetUpAsync();
        var code = CodeOf(site.Codes.BeginSetup(ada).Key);

        await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, code, "wrong", null));
        await RefusedAsync(() => site.Accounts.ChangePasswordAsync(ada, "wrong", "another fine long one", null));
        await RefusedAsync(() => site.Accounts.ChangePasswordAsync(ada, "wrong", "another fine long one", null));

        var audit = await AuditAsync(site);
        Assert.Contains((AuditActions.SecondFactor, "ada", "wrong password when setting up one-time codes"), audit);
        Assert.Equal(2, audit.Count(e => e == (AuditActions.AccountPassword, "ada", "wrong current password given to change it")));
        Assert.Contains(audit, e => e.Action == AuditActions.LoginBlocked);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_database_with_codes_from_before_these_tables_can_be_migrated(bool interrupted)
    {
        var hook = new CommandHook();
        var path = Path.Combine(Path.GetTempPath(), $"harpo-codes-{Guid.NewGuid():N}.db");
        var options = new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite($"Data Source={path};Pooling=False").AddInterceptors(hook).Options;
        try
        {
            await using var db = new TestDbFactory(options, _clock, "hq").CreateDbContext();
            await db.GetService<IMigrator>().MigrateAsync("AddAccountNotices");
            await db.Database.ExecuteSqlRawAsync(
                "INSERT INTO SecondFactors (Id, Username, EncryptedSecret, RecoveryCodeHashes, SetAtUtc, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted) "
                + "VALUES ('6F9619FF-8B86-D011-B42D-00C04FC964FF', 'ann', 'secret', 'A1B2', '2026-12-01', 'hq', 1, '2026-12-01', 0)");

            if (interrupted) // as by a full disk, at the very last step
            {
                hook.Before(sql => sql.Contains("INSERT INTO \"__EFMigrationsHistory\""), () => throw new IOException("the disk is full"));
                await Assert.ThrowsAnyAsync<Exception>(() => db.GetService<IMigrator>().MigrateAsync());
            }
            await db.GetService<IMigrator>().MigrateAsync();

            var row = await db.SecondFactors.SingleAsync();
            Assert.Equal(("ann", "secret", Guid.Empty), (row.Username, row.EncryptedSecret, row.KeyId));
            Assert.Empty(await db.CodeRemovals.ToListAsync());
        }
        finally
        {
            foreach (var file in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + "*"))
            {
                File.Delete(file);
            }
        }
    }

    [Fact]
    public async Task A_site_admin_can_remove_the_codes_of_anybody_else()
    {
        var directory = new FakeDirectory();
        directory.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "alice", Password = "alice", IsSiteAdmin = true });
        var site = NewSite(directory: directory);
        var alice = UserContext.FromPrincipal((await PasswordAsync(site, "alice", "alice")).Principal!);
        var bob = UserContext.FromPrincipal((await PasswordAsync(site, "bob", "bob")).Principal!);
        await TurnOnAsync(site, bob, "bob");
        await TurnOnAsync(site, alice, "alice");
        Assert.Equal(["alice", "bob"], (await site.Codes.GetAllAsync(alice)).Select(s => s.Username));

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.RemoveAsync(bob, "alice"));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Codes.GetAllAsync(bob));
        await RefusedAsync(() => site.Codes.RemoveAsync(alice, "ALICE")); // takes a code: Turn off
        await site.Codes.RemoveAsync(alice, "bob");
        await site.Codes.RemoveAsync(alice, "bob"); // nothing left: not recorded again

        Assert.NotNull((await PasswordAsync(site, "bob", "bob")).Principal);
        Assert.Single(await AuditAsync(site), e => e == (AuditActions.SecondFactor, "bob", "removed by a site admin"));
        Assert.Equal(["alice"], (await site.Codes.GetAllAsync(alice)).Select(s => s.Username));
    }

    [Fact]
    public async Task A_reset_password_leaves_the_codes_in_place()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var id = await site.AddAsync(ada, "bob");
        await TurnOnAsync(site, (await site.TrySignInAsync("bob"))!);
        await site.Accounts.UseLinkAsync((await site.Accounts.CreateLinkAsync(ada, id)).Secret, "a completely new one", LocalSite.Address);

        Assert.NotNull((await PasswordAsync(site, "bob", "a completely new one")).Pending);
    }

    [Fact]
    public async Task Removing_an_account_says_that_its_codes_stay_with_the_username()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var id = await site.AddAsync(ada, "bob");
        await TurnOnAsync(site, (await site.TrySignInAsync("bob"))!);
        await site.Accounts.SetDisabledAsync(ada, id, true);

        var refusal = await Assert.ThrowsAsync<NameInUseException>(() => site.Accounts.RemoveAsync(ada, id, confirmBelongings: false));

        Assert.Contains("one-time codes", refusal.Message);
    }

    [Fact]
    public async Task Recovery_from_the_server_removes_the_codes_of_whoever_is_locked_out()
    {
        var site = NewSite();
        await TurnOnAsync(site, await site.SetUpAsync());
        site.RecoverAdmin = "ada";
        var setup = site.NewSetup();
        await setup.RecoverAsync(setup.RecoveryCode, "a completely new one", LocalSite.Address);

        Assert.NotNull((await PasswordAsync(site, "ada", "a completely new one")).Principal);
        Assert.Contains(await AuditAsync(site), e => e.Detail.Contains("one-time codes removed"));
    }

    [Theory]
    [InlineData("/groups/1?x=2", "/groups/1?x=2")]
    [InlineData(null, "/")]
    [InlineData("https://evil.example", "/")]
    [InlineData("//evil.example", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("/\t/evil.example", "/")]
    public void Signing_in_leads_only_to_pages_of_this_site(string? asked, string expected) =>
        Assert.Equal(expected, Harpo.Components.Pages.Login.SafeReturnUrl(asked));
}
