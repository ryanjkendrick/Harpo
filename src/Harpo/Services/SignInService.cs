using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Harpo.Security;

namespace Harpo.Services;

/// <summary>What came of a sign-in attempt: a principal for the cookie, a message for the person, or a further step.</summary>
/// <param name="Pending">The right password, but no session until a one-time code is given: the id for <see cref="SignInService.FindPending"/>.</param>
/// <param name="RecoveryCodes">Codes were set up along the way: these are shown once.</param>
public sealed record SignInOutcome(
    ClaimsPrincipal? Principal, string? Error, string? Pending = null, IReadOnlyList<string>? RecoveryCodes = null)
{
    public static SignInOutcome Refused(string error) => new(null, error);
}

/// <summary>Someone whose password was right and who has yet to give a code, or to set codes up first.</summary>
/// <param name="Typed">The username as given with the password, whose failures a whole sign-in clears.</param>
public sealed record PendingSignIn(string Id, AuthResult Result, string Typed, bool MustSetUp, DateTimeOffset Expires);

/// <summary>
/// The steps of a sign-in and their order: the limits on failed attempts, the
/// check itself, the audit trail, and the session. Pages only show the form and
/// set the cookie, so no way in can leave a step out.
/// </summary>
public sealed class SignInService
{
    /// <summary>How long after the password a code may be given.</summary>
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Setting codes up takes longer: an app may have to be installed first.</summary>
    public static readonly TimeSpan PendingSetupLifetime = SecondFactorService.SetupLifetime;

    /// <summary>How long after a sign-in the same form, sent again, gets the same answer.</summary>
    private static readonly TimeSpan RepeatLifetime = TimeSpan.FromMinutes(1);

    private const int MaxPendingPerPerson = 5;

    private const string Expired = "That took too long. Sign in again.";

    private readonly IAuthenticator _authenticator;
    private readonly LoginThrottle _throttle;
    private readonly SessionService _sessions;
    private readonly SignInAudit _audit;
    private readonly SecondFactorService _codes;
    private readonly TimeProvider _time;
    private readonly ILogger<SignInService> _logger;

    // In memory: a restart only means starting the sign-in again. Under its own lock.
    private readonly Dictionary<string, Step> _pending = new(StringComparer.Ordinal);

    /// <summary>
    /// A pending sign-in, and for a while after it succeeded how it went: a browser
    /// shows only the answer to the second click of a double click, which must be the
    /// same as to the first.
    /// </summary>
    private sealed class Step(PendingSignIn info)
    {
        public PendingSignIn Info { get; } = info;
        public DateTimeOffset Expires { get; set; } = info.Expires;
        public SemaphoreSlim Turn { get; } = new(1);
        public (string Code, SignInOutcome Outcome)? Done { get; set; }
    }

    public SignInService(
        IAuthenticator authenticator, LoginThrottle throttle, SessionService sessions,
        SignInAudit audit, SecondFactorService codes, TimeProvider time, ILogger<SignInService> logger)
    {
        _authenticator = authenticator;
        _throttle = throttle;
        _sessions = sessions;
        _audit = audit;
        _codes = codes;
        _time = time;
        _logger = logger;
    }

    /// <param name="requestAborted">Stops waiting for the directory, but nothing after it: see below.</param>
    public async Task<SignInOutcome> WithPasswordAsync(
        string username, string password, IPAddress? remoteAddress, CancellationToken requestAborted)
    {
        // Brute-force gate: while an account or address is blocked, nothing
        // reaches the authenticator (and therefore nothing reaches the DC).
        var address = LoginThrottle.NormalizeAddress(remoteAddress);
        using var attempt = await _throttle.BeginAsync(username, address, requestAborted);
        if (!attempt.Gate.Allowed)
        {
            return SignInOutcome.Refused(TooManyAttempts(attempt.Gate));
        }

        AuthResult? result;
        try
        {
            result = await _authenticator.AuthenticateAsync(username, password, requestAborted);
        }
        catch (AuthenticationUnavailableException ex)
        {
            return SignInOutcome.Refused(ex.Message);
        }
        if (result is null)
        {
            var blocks = _throttle.RecordFailure(username, address);
            await _audit.FailedAsync(username, address, blocks);
            return SignInOutcome.Refused("Invalid username or password.");
        }
        return await WithResultAsync(result, username);
    }

    /// <summary>
    /// Goes on with someone who has proved who they are, by password or with the setup
    /// code: to the one-time code if they need one, or straight to a session.
    /// </summary>
    public async Task<SignInOutcome> WithResultAsync(AuthResult result, string username)
    {
        if (_codes.Policy != SecondFactorPolicy.Off)
        {
            // Before anything is asked of them: it may be somebody else's code, or codes set up in vain.
            if (await _sessions.WhyRefusedAsync(result, CancellationToken.None) is { } reason)
            {
                return await RefuseAsync(result, reason);
            }
            var has = await _codes.HasAsync(result.Username, CancellationToken.None);
            if (has || _codes.Policy == SecondFactorPolicy.Required)
            {
                // The failures before this one still count: only a whole sign-in clears them,
                // or a known password would give any number of tries at the code.
                return new SignInOutcome(null, null, AddPending(result, username, mustSetUp: !has).Id);
            }
        }
        return await FinishAsync(result, username, "");
    }

    /// <summary>The sign-in behind the id in the browser's cookie; null once it is over or took too long.</summary>
    public PendingSignIn? FindPending(string? id) => Find(id) is { Done: null } step ? step.Info : null;

    /// <summary>How a sign-in ended that made recovery codes, for a few minutes: the page that shows them may be loaded again.</summary>
    public SignInOutcome? FindRecoveryCodes(string? id) =>
        Find(id)?.Done?.Outcome is { RecoveryCodes: not null } outcome ? outcome : null;

    /// <summary>The recovery codes have been saved.</summary>
    public void Forget(string? id)
    {
        lock (_pending)
        {
            _pending.Remove(id ?? "");
        }
    }

    private Step? Find(string? id)
    {
        lock (_pending)
        {
            return id is not null && _pending.TryGetValue(id, out var step) && step.Expires > _time.GetUtcNow() ? step : null;
        }
    }

    /// <summary>
    /// The second step: a code from the app or a recovery code or, where codes are
    /// required and this person has none, the first code from the app just set up.
    /// </summary>
    public async Task<SignInOutcome> WithCodeAsync(string? pendingId, string code, IPAddress? remoteAddress, CancellationToken requestAborted)
    {
        if (Find(pendingId) is not { } step)
        {
            return SignInOutcome.Refused(Expired);
        }
        await step.Turn.WaitAsync(requestAborted);
        try
        {
            if (step.Done is { } done)
            {
                return done.Code == code ? done.Outcome : SignInOutcome.Refused(Expired);
            }
            var pending = step.Info;
            if (await _sessions.WhyRefusedAsync(pending.Result, requestAborted) is { } reason)
            {
                // The password was reset or the account disabled since. Setting codes up now
                // would lock out the person that was done for.
                Forget(pending.Id);
                return await RefuseAsync(pending.Result, reason);
            }
            var outcome = pending.MustSetUp
                ? await SetUpAsync(pending, code, requestAborted)
                : await CheckCodeAsync(pending, code, remoteAddress, requestAborted);
            if (outcome.Principal is not null || outcome.RecoveryCodes is not null)
            {
                step.Done = (code, outcome);
                step.Expires = _time.GetUtcNow() + (outcome.RecoveryCodes is null ? RepeatLifetime : SecondFactorService.ShownAgainFor);
            }
            return outcome;
        }
        finally
        {
            step.Turn.Release();
        }
    }

    private async Task<SignInOutcome> CheckCodeAsync(
        PendingSignIn pending, string code, IPAddress? remoteAddress, CancellationToken requestAborted)
    {
        var username = pending.Result.Username;
        var address = LoginThrottle.NormalizeAddress(remoteAddress);
        using var attempt = await _throttle.BeginAsync(username, address, requestAborted);
        if (!attempt.Gate.Allowed)
        {
            return SignInOutcome.Refused(TooManyAttempts(attempt.Gate));
        }
        var check = await _codes.UseCodeAsync(username, code, CancellationToken.None);
        if (check.Result == CodeResult.Wrong)
        {
            var blocks = _throttle.RecordFailure(username, address);
            await _audit.WrongCodeAsync(username, address,
                check.Wait > TimeSpan.Zero ? [.. blocks, new LoginBlock(LoginBlock.Codes, check.Wait)] : blocks);
        }
        if (check.Result == CodeResult.NotSetUp)
        {
            Forget(pending.Id);
        }
        return check.Problem is { } problem ? SignInOutcome.Refused(problem)
            : await FinishAsync(pending.Result, pending.Typed, check.Result == CodeResult.Recovery ? "with a recovery code" : "with a one-time code");
    }

    private async Task<SignInOutcome> SetUpAsync(PendingSignIn pending, string code, CancellationToken requestAborted)
    {
        IReadOnlyList<string> recovery;
        try
        {
            recovery = await _codes.ConfirmFirstAsync(pending.Id, pending.Result.Username, code, requestAborted);
        }
        catch (VaultValidationException ex)
        {
            return SignInOutcome.Refused(ex.Message);
        }
        // Even if the sign-in is refused at the last moment: the codes are on now.
        return await FinishAsync(pending.Result, pending.Typed, "with a one-time code") with { RecoveryCodes = recovery };
    }

    private PendingSignIn AddPending(AuthResult result, string typed, bool mustSetUp)
    {
        var now = _time.GetUtcNow();
        var pending = new PendingSignIn(
            Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), result, typed, mustSetUp,
            now + (mustSetUp ? PendingSetupLifetime : PendingLifetime));
        lock (_pending)
        {
            var over = _pending.Values.Where(p => p.Expires <= now)
                .Concat(_pending.Values.Where(p => p.Done is null && p.Info.Result.Username == result.Username)
                    .OrderByDescending(p => p.Expires).Skip(MaxPendingPerPerson - 1))
                .Select(p => p.Info.Id).ToList();
            over.ForEach(id => _pending.Remove(id));
            _pending.Add(pending.Id, new Step(pending));
        }
        return pending;
    }

    private async Task<SignInOutcome> FinishAsync(AuthResult result, string typed, string detail)
    {
        try
        {
            var principal = await SignInAsync(result, detail, typed);
            _throttle.RecordSuccess(typed);
            _throttle.RecordSuccess(result.Username); // codes count against this one
            return new SignInOutcome(principal, null);
        }
        catch (SessionRefusedException ex)
        {
            return await RefuseAsync(result, ex.Reason);
        }
    }

    /// <summary>The password was right, but there can be no session; see <see cref="SessionRefusedException"/>.</summary>
    private async Task<SignInOutcome> RefuseAsync(AuthResult result, string reason)
    {
        // The password was right, so this does not count towards the limits.
        await _audit.RefusedAsync(result.Username, reason);
        return SignInOutcome.Refused(reason == EndedSessions.NameTaken
            ? "Your username is also that of an account kept in Harpo, which may be another person's. Ask a site administrator to sort it out."
            : "Your account was changed just now. Sign in again.");
    }

    /// <summary>For someone whose identity has just been established: opens the session and gives the principal for the cookie.</summary>
    public async Task<ClaimsPrincipal> SignInAsync(AuthResult result, string detail = "", string typed = "")
    {
        // From here on a closed connection changes nothing: a correct password
        // must not be confirmed (its failure count is cleared) and go unrecorded.
        var sessionId = await _sessions.CreateAsync(result, CancellationToken.None);
        await _audit.SucceededAsync(result, detail);
        _logger.LogInformation("{User} signed in", result.Username);
        return HarpoClaims.CreatePrincipal(result, sessionId, typed.Trim());
    }

    public static string TooManyAttempts(LoginGate gate) =>
        $"Too many failed sign-in attempts. Try again in about {FormatWait(gate.RetryAfter)}.";

    internal static string FormatWait(TimeSpan retryAfter) =>
        retryAfter.TotalMinutes >= 1.5
            ? $"{Math.Ceiling(retryAfter.TotalMinutes):0} minutes"
            : "a minute";
}
