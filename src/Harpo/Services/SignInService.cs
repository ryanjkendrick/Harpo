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
    private readonly Dictionary<string, PendingSignIn> _pending = new(StringComparer.Ordinal);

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
    public PendingSignIn? FindPending(string? id)
    {
        lock (_pending)
        {
            return id is not null && _pending.TryGetValue(id, out var pending) && pending.Expires > _time.GetUtcNow() ? pending : null;
        }
    }

    /// <summary>The second step: a code from the app, or a recovery code.</summary>
    public async Task<SignInOutcome> WithCodeAsync(string? pendingId, string code, IPAddress? remoteAddress, CancellationToken requestAborted)
    {
        if (FindPending(pendingId) is not { MustSetUp: false } pending)
        {
            return SignInOutcome.Refused(Expired);
        }
        var username = pending.Result.Username;
        var address = LoginThrottle.NormalizeAddress(remoteAddress);
        using var attempt = await _throttle.BeginAsync(username, address, requestAborted);
        if (!attempt.Gate.Allowed)
        {
            return SignInOutcome.Refused(TooManyAttempts(attempt.Gate));
        }
        var used = await _codes.UseCodeAsync(username, code, CancellationToken.None);
        if (used == CodeResult.Wrong)
        {
            var blocks = _throttle.RecordFailure(username, address);
            await _audit.WrongCodeAsync(username, address, blocks);
        }
        if (used == CodeResult.NotSetUp)
        {
            Forget(pending);
        }
        if (SecondFactorService.Explain(used) is { } problem)
        {
            return SignInOutcome.Refused(problem);
        }
        return !Forget(pending)
            ? SignInOutcome.Refused(Expired) // finished in another tab meanwhile
            : await FinishAsync(pending.Result, pending.Typed, used == CodeResult.Recovery ? "with a recovery code" : "with a one-time code");
    }

    /// <summary>The second step where codes are required and this person has none: the first code from the app just set up.</summary>
    public async Task<SignInOutcome> WithSetupAsync(string? pendingId, string code, CancellationToken requestAborted)
    {
        if (FindPending(pendingId) is not { MustSetUp: true } pending)
        {
            return SignInOutcome.Refused(Expired);
        }
        if (await _sessions.WouldRefuseAsync(pending.Result, requestAborted))
        {
            // The password was reset or the account disabled since. Setting codes up now
            // would lock out the person that was done for.
            Forget(pending);
            return SignInOutcome.Refused("Your account was changed just now. Sign in again.");
        }
        IReadOnlyList<string> recovery;
        try
        {
            recovery = await _codes.ConfirmFirstAsync(pending.Id, pending.Result.Username, code, requestAborted);
        }
        catch (VaultValidationException ex)
        {
            return SignInOutcome.Refused(ex.Message);
        }
        Forget(pending);
        var outcome = await FinishAsync(pending.Result, pending.Typed, "with a one-time code");
        // Even if the sign-in is refused at the last moment: the codes are on now.
        return outcome with { RecoveryCodes = recovery };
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
                .Concat(_pending.Values.Where(p => p.Result.Username == result.Username).OrderByDescending(p => p.Expires).Skip(MaxPendingPerPerson - 1))
                .Select(p => p.Id).ToList();
            over.ForEach(id => _pending.Remove(id));
            _pending.Add(pending.Id, pending);
        }
        return pending;
    }

    private bool Forget(PendingSignIn pending)
    {
        lock (_pending)
        {
            return _pending.Remove(pending.Id);
        }
    }

    private async Task<SignInOutcome> FinishAsync(AuthResult result, string typed, string detail)
    {
        try
        {
            var principal = await SignInAsync(result, detail);
            _throttle.RecordSuccess(typed);
            _throttle.RecordSuccess(result.Username); // codes count against this one
            return new SignInOutcome(principal, null);
        }
        catch (SessionRefusedException ex)
        {
            // The password was right, so this does not count towards the limits.
            await _audit.RefusedAsync(result.Username, ex.Reason);
            return SignInOutcome.Refused(ex.Reason == EndedSessions.NameTaken
                ? "Your username is also that of an account kept in Harpo, which may be another person's. Ask a site administrator to sort it out."
                : "Your account was changed just now. Try again.");
        }
    }

    /// <summary>For someone whose identity has just been established: opens the session and gives the principal for the cookie.</summary>
    public async Task<ClaimsPrincipal> SignInAsync(AuthResult result, string detail = "")
    {
        // From here on a closed connection changes nothing: a correct password
        // must not be confirmed (its failure count is cleared) and go unrecorded.
        var sessionId = await _sessions.CreateAsync(result, CancellationToken.None);
        await _audit.SucceededAsync(result, detail);
        _logger.LogInformation("{User} signed in", result.Username);
        return HarpoClaims.CreatePrincipal(result, sessionId);
    }

    public static string TooManyAttempts(LoginGate gate) =>
        $"Too many failed sign-in attempts. Try again in about {FormatRetry(gate.RetryAfter)}.";

    private static string FormatRetry(TimeSpan retryAfter) =>
        retryAfter.TotalMinutes >= 1.5
            ? $"{Math.Ceiling(retryAfter.TotalMinutes):0} minutes"
            : "a minute";
}
