using System.Net;
using System.Security.Claims;
using Harpo.Security;

namespace Harpo.Services;

/// <summary>What came of a sign-in attempt: a principal for the cookie, or a message for the person.</summary>
public sealed record SignInOutcome(ClaimsPrincipal? Principal, string? Error)
{
    public static SignInOutcome Refused(string error) => new(null, error);
}

/// <summary>
/// The steps of a sign-in and their order: the limits on failed attempts, the
/// check itself, the audit trail, and the session. Pages only show the form and
/// set the cookie, so no way in can leave a step out.
/// </summary>
public sealed class SignInService
{
    private readonly IAuthenticator _authenticator;
    private readonly LoginThrottle _throttle;
    private readonly SessionService _sessions;
    private readonly SignInAudit _audit;
    private readonly ILogger<SignInService> _logger;

    public SignInService(
        IAuthenticator authenticator, LoginThrottle throttle, SessionService sessions,
        SignInAudit audit, ILogger<SignInService> logger)
    {
        _authenticator = authenticator;
        _throttle = throttle;
        _sessions = sessions;
        _audit = audit;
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
        try
        {
            var principal = await SignInAsync(result);
            _throttle.RecordSuccess(username);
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
    public async Task<ClaimsPrincipal> SignInAsync(AuthResult result)
    {
        // From here on a closed connection changes nothing: a correct password
        // must not be confirmed (its failure count is cleared) and go unrecorded.
        var sessionId = await _sessions.CreateAsync(result, CancellationToken.None);
        await _audit.SucceededAsync(result);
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
