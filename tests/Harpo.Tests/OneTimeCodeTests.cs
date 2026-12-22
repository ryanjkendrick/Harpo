using System.Net;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Harpo.Tests;

/// <summary>One-time codes: setting them up, signing in with them, recovery codes, and removing them.</summary>
public class OneTimeCodeTests : IDisposable
{
    private readonly ManualTime _clock = new();
    private readonly List<LocalSite> _sites = [];

    public void Dispose() => _sites.ForEach(s => s.Dispose());

    private LocalSite NewSite(SecondFactorPolicy policy = SecondFactorPolicy.Optional, string siteId = "hq",
        FakeDirectory? directory = null, bool onDisk = false)
    {
        var site = new LocalSite(siteId, _clock, directory, onDisk: onDisk, secondFactor: policy);
        _sites.Add(site);
        return site;
    }

    private string CodeOf(string key, int stepsAhead = 0) =>
        Totp.Generate(Totp.Parse(key), _clock.GetUtcNow().AddSeconds(30 * stepsAhead));

    /// <summary>Turns codes on; the clock moves on, so that the next code is a new one.</summary>
    private async Task<(string Key, IReadOnlyList<string> Recovery)> TurnOnAsync(LocalSite site, UserContext user)
    {
        var key = site.Codes.BeginSetup(user).Key;
        var recovery = await site.Codes.ConfirmSetupAsync(user, CodeOf(key), "", LocalSite.Address);
        _clock.Advance(TimeSpan.FromSeconds(60));
        return (key, recovery);
    }

    private static Task<SignInOutcome> PasswordAsync(LocalSite site, string username, string password = LocalSite.Password) =>
        site.SignIn.WithPasswordAsync(username, password, IPAddress.Parse(LocalSite.Address), default);

    private static Task<SignInOutcome> CodeAsync(LocalSite site, string? pending, string code) =>
        site.SignIn.WithCodeAsync(pending, code, IPAddress.Parse(LocalSite.Address), default);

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

        // Nor can the step for those without codes be taken instead, to set up others.
        var own = site.Codes.BeginSetup(first.Pending!, "ada").Key;
        Assert.Contains("too long", (await site.SignIn.WithSetupAsync(first.Pending, CodeOf(own), default)).Error);

        var second = await CodeAsync(site, first.Pending, CodeOf(key));
        Assert.True(await site.IsLiveAsync(UserContext.FromPrincipal(second.Principal!)));
        Assert.Null(site.SignIn.FindPending(first.Pending));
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
        await site.Codes.ConfirmSetupAsync(ada, CodeOf(key), "", null);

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
        Assert.Contains("too long", (await CodeAsync(site, pending, CodeOf(key))).Error);
        Assert.Contains("too long", (await CodeAsync(site, null, CodeOf(key))).Error);
        Assert.Contains("too long", (await CodeAsync(site, "made up", CodeOf(key))).Error);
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

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => site.Codes.UseCodeAsync("ada", recovery[0]))));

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
        Assert.All(recovery, c => Assert.DoesNotContain(c.Replace("-", ""), row.RecoveryCodeHashes));
    }

    [Fact]
    public async Task New_recovery_codes_replace_the_old_ones()
    {
        var site = NewSite();
        var ada = await site.SetUpAsync();
        var (key, old) = await TurnOnAsync(site, ada);

        await RefusedAsync(() => site.Codes.RenewRecoveryCodesAsync(ada, "000000", LocalSite.Address));
        var renewed = await site.Codes.RenewRecoveryCodesAsync(ada, CodeOf(key), LocalSite.Address);

        Assert.Equal(CodeResult.Wrong, await site.Codes.UseCodeAsync("ada", old[0]));
        Assert.Equal(CodeResult.Recovery, await site.Codes.UseCodeAsync("ada", renewed[0]));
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

        await site.Codes.ConfirmSetupAsync(ada, CodeOf(setup.Key), "", LocalSite.Address);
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

        Assert.Equal("currentCode", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), "", null))).Field);
        Assert.Equal("currentCode", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, CodeOf(key), CodeOf(key), null))).Field);
        // A slip in the new code costs nothing: neither the recovery code nor the old app's code.
        Assert.Equal("code", (await RefusedAsync(() => site.Codes.ConfirmSetupAsync(ada, "000000", recovery[0], null))).Field);
        Assert.Equal(10, (await site.Codes.GetMineAsync(ada))!.RecoveryCodesLeft);

        await site.Codes.ConfirmSetupAsync(ada, CodeOf(key), CodeOf(old), null); // both of the same 30 seconds
        _clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Equal(CodeResult.Wrong, await site.Codes.UseCodeAsync("ada", CodeOf(old)));
        Assert.Equal(CodeResult.Wrong, await site.Codes.UseCodeAsync("ada", recovery[1]));
        Assert.Equal(CodeResult.Right, await site.Codes.UseCodeAsync("ada", CodeOf(key)));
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
        Assert.Equal(CodeResult.NotSetUp, await site.Codes.UseCodeAsync("ada", CodeOf(key, 1)));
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

        Assert.NotNull((await CodeAsync(site, first.Pending, CodeOf(key))).Error); // the other step
        Assert.Contains("not the code", (await site.SignIn.WithSetupAsync(first.Pending, "000000", default)).Error);
        Assert.Equal(0, await SessionsAsync(site, "bob"));
        var done = await site.SignIn.WithSetupAsync(first.Pending, CodeOf(key), default);

        Assert.NotNull(done.Principal);
        Assert.Equal(10, done.RecoveryCodes!.Count);
        Assert.False(site.SignIn.FindPending((await PasswordAsync(site, "bob", "bob")).Pending)!.MustSetUp);
        var bob = UserContext.FromPrincipal(done.Principal);
        _clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Contains("Everybody", (await RefusedAsync(() => site.Codes.TurnOffAsync(bob, CodeOf(key), null))).Message);
    }

    [Fact]
    public async Task Two_browsers_setting_up_for_one_person_do_not_overwrite_each_other()
    {
        var site = NewSite(SecondFactorPolicy.Required, directory: new FakeDirectory());
        var one = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var other = (await PasswordAsync(site, "bob", "bob")).Pending!;
        var (keyOne, keyOther) = (site.Codes.BeginSetup(one, "bob").Key, site.Codes.BeginSetup(other, "bob").Key);

        Assert.NotNull((await site.SignIn.WithSetupAsync(one, CodeOf(keyOne), default)).Principal);
        var late = await site.SignIn.WithSetupAsync(other, CodeOf(keyOther), default);

        Assert.Null(late.Principal);
        Assert.Contains("set up already", late.Error);
        Assert.Equal(CodeResult.Right, await site.Codes.UseCodeAsync("bob", CodeOf(keyOne, 1)));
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

        Assert.NotNull((await site.SignIn.WithSetupAsync(pending, CodeOf(key), default)).Error);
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
        Assert.Equal(CodeResult.Wrong, await hq.Codes.UseCodeAsync("ada", recovery[0])); // used up everywhere
    }

    [Fact]
    public async Task A_site_admin_can_remove_the_codes_of_anybody_else()
    {
        var directory = new FakeDirectory();
        directory.Users.DevUsers.Add(new DevAuthOptions.DevUser { Username = "alice", Password = "alice", IsSiteAdmin = true });
        var site = NewSite(directory: directory);
        var alice = UserContext.FromPrincipal((await PasswordAsync(site, "alice", "alice")).Principal!);
        var bob = UserContext.FromPrincipal((await PasswordAsync(site, "bob", "bob")).Principal!);
        await TurnOnAsync(site, bob);
        await TurnOnAsync(site, alice);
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
