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

    // By address too, or whoever knows the password could push out the sign-in of the
    // person themselves by starting a few of their own. The second only bounds the memory.
    private const int MaxPendingPerAddress = 5;
    private const int MaxPendingPerPerson = 50;

    private const string Expired = "Your sign-in timed out. Sign in again.";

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
    private sealed class Step(PendingSignIn info, string? address)
    {
        public string? Address { get; } = address;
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
        string username, string password, IPAddress? remoteAddress, CancellationToken requestAborted) =>
        await CheckPasswordAsync(username, password, remoteAddress, requestAborted) is var (result, problem) && result is null
            ? SignInOutcome.Refused(problem!)
            : await WithResultAsync(result, username, remoteAddress);

    /// <summary>Whose password it is, or why that cannot be said. All limits on guessing apply, and failures are recorded.</summary>
    /// <param name="authenticator">What to check it with, if not what the sign-in page does.</param>
    internal async Task<(AuthResult? Result, string? Problem)> CheckPasswordAsync(
        string username, string password, IPAddress? remoteAddress, CancellationToken requestAborted, IAuthenticator? authenticator = null)
    {
        // Brute-force gate: while an account or address is blocked, nothing
        // reaches the authenticator (and therefore nothing reaches the DC).
        var address = LoginThrottle.NormalizeAddress(remoteAddress);
        using var attempt = await _throttle.BeginAsync(username, address, requestAborted);
        if (!attempt.Gate.Allowed)
        {
            return (null, TooManyAttempts(attempt.Gate));
        }

        AuthResult? result;
        try
        {
            result = await (authenticator ?? _authenticator).AuthenticateAsync(username, password, requestAborted);
        }
        catch (AuthenticationUnavailableException ex)
        {
            return (null, ex.Message);
        }
        if (result is null)
        {
            var blocks = _throttle.RecordFailure(username, address);
            await _audit.FailedAsync(username, address, blocks);
            return (null, "Invalid username or password.");
        }
        return (result, null);
    }

    /// <summary>For somebody who has proved who they are: earlier failures no longer count.</summary>
    internal void Forgive(string typed, string username)
    {
        _throttle.RecordSuccess(typed);
        _throttle.RecordSuccess(username);
    }

    /// <summary>
    /// Goes on with someone who has proved who they are, by password or with the setup
    /// code: to the one-time code if they need one, or straight to a session.
    /// </summary>
    public async Task<SignInOutcome> WithResultAsync(AuthResult result, string username, IPAddress? remoteAddress)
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
                return new SignInOutcome(null, null, AddPending(result, username, !has, LoginThrottle.NormalizeAddress(remoteAddress)).Id);
            }
        }
        return await FinishAsync(result, username, "", withoutCode: _codes.Policy != SecondFactorPolicy.Off);
    }

    /// <summary>The sign-in behind the id in the browser's cookie; null once it is over or took too long.</summary>
    public PendingSignIn? FindPending(string? id) => Find(id) is { Done: null } step ? step.Info : null;

    /// <summary>
    /// How a sign-in went that made recovery codes, until the person has saved them: the
    /// page that shows them may be loaded again. Null too once its session has ended.
    /// </summary>
    public async Task<SignInOutcome?> FindRecoveryCodesAsync(string? id) =>
        Find(id)?.Done?.Outcome is { RecoveryCodes: not null } outcome && await IsStandingAsync(outcome) ? outcome : null;

    /// <summary>
    /// The person has saved the recovery codes, which are not shown again. Only now does
    /// the browser get its session, or signing out would leave the codes on view behind
    /// it. Asked twice, as by a double click, the answer is the same for a while.
    /// </summary>
    public async Task<ClaimsPrincipal?> SavedAsync(string? id)
    {
        if (Find(id) is not { Done: { } done } step)
        {
            return null;
        }
        if (done.Outcome.RecoveryCodes is not null)
        {
            step.Done = (done.Code, done.Outcome with { RecoveryCodes = null });
            step.Expires = _time.GetUtcNow() + RepeatLifetime;
        }
        return await IsStandingAsync(done.Outcome) ? done.Outcome.Principal : null;
    }

    /// <summary>False if the session has ended since, as when an admin disabled the account.</summary>
    private async Task<bool> IsStandingAsync(SignInOutcome outcome) =>
        outcome.Principal is not { } principal
        || await _sessions.IsLiveAsync(principal.FindFirstValue(HarpoClaims.SessionId), touch: false);

    private void Forget(string id)
    {
        lock (_pending)
        {
            _pending.Remove(id);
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
                ? await SetUpAsync(step, code)
                : await CheckCodeAsync(pending, code, remoteAddress, requestAborted);
            if (outcome.Principal is not null || outcome.RecoveryCodes is not null)
            {
                Finish(step, code, outcome);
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
        var (result, problem) = await UseCodeAsync(pending.Result.Username, code, remoteAddress, requestAborted);
        if (result == CodeResult.NotSetUp)
        {
            Forget(pending.Id);
        }
        return problem is not null ? SignInOutcome.Refused(problem)
            : await FinishAsync(pending.Result, pending.Typed, result == CodeResult.Recovery ? "with a recovery code" : "with a one-time code");
    }

    /// <summary>Uses up a code of somebody whose password was right. Null if it was right too, or else what is wrong.</summary>
    internal async Task<string?> CheckCodeAsync(string username, string code, IPAddress? remoteAddress, CancellationToken requestAborted) =>
        (await UseCodeAsync(username, code, remoteAddress, requestAborted)).Problem;

    private async Task<(CodeResult? Result, string? Problem)> UseCodeAsync(
        string username, string code, IPAddress? remoteAddress, CancellationToken requestAborted)
    {
        var address = LoginThrottle.NormalizeAddress(remoteAddress);
        using var attempt = await _throttle.BeginAsync(username, address, requestAborted);
        if (!attempt.Gate.Allowed)
        {
            return (null, TooManyAttempts(attempt.Gate));
        }
        var check = await _codes.UseCodeAsync(username, code, CancellationToken.None);
        if (check.Result == CodeResult.Wrong)
        {
            await _audit.WrongCodeAsync(username, address, check.And(_throttle.RecordFailure(username, address)));
        }
        return (check.Result, check.Problem);
    }

    private void Finish(Step step, string code, SignInOutcome outcome)
    {
        step.Done = (code, outcome);
        step.Expires = _time.GetUtcNow() + (outcome.RecoveryCodes is null ? RepeatLifetime : PendingSetupLifetime);
        lock (_pending)
        {
            _pending[step.Info.Id] = step; // it may have expired, or been pushed out, while the code was checked
        }
    }

    // Not stopped by a closed connection: a browser closes it for the second click of a
    // double click, and the recovery codes made for the first must be there for that one.
    private async Task<SignInOutcome> SetUpAsync(Step step, string code)
    {
        var pending = step.Info;
        IReadOnlyList<string> recovery;
        try
        {
            recovery = await _codes.ConfirmFirstAsync(pending.Id, pending.Result.Username, code);
        }
        catch (VaultValidationException ex)
        {
            return SignInOutcome.Refused(ex.Message);
        }
        // The codes are on now, so these are shown even if something after this goes wrong.
        Finish(step, code, new SignInOutcome(null, "Signing in did not work this time. Save these recovery codes, then sign in again.", RecoveryCodes: recovery));
        await _codes.FirstConfirmedAsync(pending.Result.Username);
        return await FinishAsync(pending.Result, pending.Typed, "with a one-time code") with { RecoveryCodes = recovery };
    }

    private PendingSignIn AddPending(AuthResult result, string typed, bool mustSetUp, string? address)
    {
        var now = _time.GetUtcNow();
        var pending = new PendingSignIn(
            Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), result, typed, mustSetUp,
            now + (mustSetUp ? PendingSetupLifetime : PendingLifetime));
        lock (_pending)
        {
            var theirs = _pending.Values.Where(p => p.Done is null && p.Info.Result.Username == result.Username)
                .OrderByDescending(p => p.Expires).ToList();
            var over = _pending.Values.Where(p => p.Expires <= now)
                .Concat(theirs.Where(p => p.Address == address).Skip(MaxPendingPerAddress - 1))
                .Concat(theirs.Skip(MaxPendingPerPerson - 1))
                .Select(p => p.Info.Id).ToList();
            over.ForEach(id => _pending.Remove(id));
            _pending.Add(pending.Id, new Step(pending, address));
        }
        return pending;
    }

    private async Task<SignInOutcome> FinishAsync(AuthResult result, string typed, string detail, bool withoutCode = false)
    {
        try
        {
            var principal = await SignInAsync(result, detail, typed, withoutCode);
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
        return SignInOutcome.Refused(reason switch
        {
            EndedSessions.NameTaken =>
                "Your username is also that of an account kept in Harpo, which may be another person's. Ask a site administrator to resolve this.",
            EndedSessions.NameReused =>
                "Another account had your username before, and what is stored under it may be another person's. Ask a site administrator to resolve this.",
            EndedSessions.NameLinked when !_sessions.HasProvider =>
                "Your username is that of somebody who uses single sign-on, which this site does not have. Ask a site administrator to resolve this.",
            EndedSessions.NameLinked =>
                "Your username is also that of somebody who uses single sign-on. If that is you, sign in that way. If not, ask a site administrator to resolve this.",
            _ => "Your account was changed just now. Sign in again.",
        });
    }

    /// <summary>For someone whose identity has just been established: opens the session and gives the principal for the cookie.</summary>
    public async Task<ClaimsPrincipal> SignInAsync(AuthResult result, string detail = "", string typed = "", bool withoutCode = false)
    {
        // From here on a closed connection changes nothing: a correct password
        // must not be confirmed (its failure count is cleared) and go unrecorded.
        var sessionId = await _sessions.CreateAsync(result, withoutCode, CancellationToken.None);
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
