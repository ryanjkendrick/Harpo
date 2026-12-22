using System.Collections.Concurrent;
using System.Security.Cryptography;
using Harpo.Data;
using Harpo.Security;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

/// <summary>Session lifetime and directory revalidation (bound from the <c>Auth</c> section).</summary>
public class AuthSessionOptions
{
    /// <summary>How long a session lasts (idle time when sliding, total time otherwise). Also the cookie's lifetime.</summary>
    public double SessionHours { get; set; } = 8;

    /// <summary>Whether activity extends the session (and the cookie). False: it ends <see cref="SessionHours"/> after sign-in.</summary>
    public bool SlidingExpiration { get; set; } = true;

    /// <summary>How often each session's account is re-checked against the directory. 0 turns revalidation off.</summary>
    public int RevalidateMinutes { get; set; } = 15;

    /// <summary>
    /// How long past a missed revalidation a session survives while the
    /// directory cannot be reached. After that it ends: the directory has not
    /// vouched for the account for RevalidateMinutes + this long.
    /// </summary>
    public int RevalidateGraceMinutes { get; set; } = 240;
}

/// <summary>Sessions of one account that Harpo ended by itself; <see cref="Reason"/> is one of the constants.</summary>
public sealed record EndedSessions(string Username, string Reason, int Count, DateTime AtUtc)
{
    public const string Disabled = "disabled in the directory";
    /// <summary>A local account was disabled, or shares its name with another one.</summary>
    public const string AccountDisabled = "account disabled";
    public const string PasswordChanged = "password changed";
    public const string RoleChanged = "admin role changed";
    /// <summary>The site no longer signs people in the way this session was opened.</summary>
    public const string MethodOff = "sign-in method switched off";
    /// <summary>Someone from the directory whose username is also a local account: two people, one vault.</summary>
    public const string NameTaken = "username belongs to a local account";
    public const string CodesTurnedOn = "one-time codes were turned on meanwhile";
    public const string Unreachable = "directory unreachable";
    /// <summary>The grace period ran out, but nothing shows the directory was at fault: Harpo itself may have been stopped.</summary>
    public const string NotRechecked = "not re-checked in time";
}

/// <summary>A sign-in that was right a moment ago, or right for another person; <see cref="Reason"/> as in <see cref="EndedSessions"/>.</summary>
public sealed class SessionRefusedException(string reason) : Exception($"No session was opened: {reason}.")
{
    public string Reason { get; } = reason;
}

/// <summary>
/// Server-side sessions: what makes signing out, a disabled account and a
/// changed admin role take effect on cookies and pages that already exist.
///
/// A sign-in creates a <see cref="UserSession"/> row and puts its id in the
/// cookie. Three places consult the row:
///  - every HTTP request: the cookie handler's ValidatePrincipal event rejects a
///    cookie whose row is gone (one primary-key lookup per request);
///  - every service call that reveals or changes something
///    (<see cref="RequireLiveAsync"/>): an interactive page holds its signed-in
///    user for as long as it stays open, so its connection never passes through
///    the cookie handler again; this is what stops such a page;
///  - every open page, every 30 s (<see cref="Harpo.Security.SessionAuthenticationStateProvider"/>):
///    a page whose session ended navigates to the sign-in page, so secrets
///    already on screen do not stay there.
///
/// The row goes when the user signs out, when it expires, and when the
/// periodic revalidation (<see cref="RevalidateDueAsync"/>, run every
/// <see cref="SweepInterval"/> by <see cref="SessionMaintenanceService"/>) learns
/// that the account was disabled or its site-admin role changed. The bounds,
/// with the defaults:
///  - sign-out: immediate, for every tab and every request;
///  - disabled account / changed admin role: within RevalidateMinutes (15) +
///    one sweep (30 s) + the directory's response time — when the directory can
///    be asked without the user's password (always in Development mode; with
///    Auth:Ldap:ServiceUser in LDAP mode). Without a service account the
///    directory cannot be asked, and the session runs until it expires;
///  - directory unreachable: the session survives RevalidateGraceMinutes (240)
///    past its missed check, then ends.
/// </summary>
public sealed class SessionService
{
    public const string SessionEndedMessage = "Your session has ended — sign in again.";

    /// <summary>How often <see cref="SessionMaintenanceService"/> revalidates and purges.</summary>
    public static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(30);

    /// <summary>Last-seen is written at most this often per session, so activity costs no write per request.</summary>
    internal static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly IAccountStatus _accounts;
    private readonly SignInMethods _methods;
    private readonly AuthSessionOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<SessionService> _logger;

    // For the audit trail. Queued rather than written here: AuditService needs
    // this class to check its readers' sessions, so it cannot be needed back.
    private readonly ConcurrentQueue<EndedSessions> _ended = new();

    /// <summary>Whether the directory failed to answer when last asked (false until it is first asked).</summary>
    private volatile bool _directoryFailing;

    private string GraceEndedReason => _directoryFailing ? EndedSessions.Unreachable : EndedSessions.NotRechecked;

    public SessionService(
        IDbContextFactory<HarpoDbContext> dbFactory, IAccountStatus accounts, SignInMethods methods,
        IOptions<AuthSessionOptions> options, TimeProvider time, ILogger<SessionService> logger)
    {
        _dbFactory = dbFactory;
        _accounts = accounts;
        _methods = methods;
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    public TimeSpan Lifetime => TimeSpan.FromHours(Math.Max(_options.SessionHours, 1.0 / 60));
    public bool SlidingExpiration => _options.SlidingExpiration;
    private bool RevalidationEnabled => _options.RevalidateMinutes > 0;
    private TimeSpan RevalidateInterval => TimeSpan.FromMinutes(Math.Max(_options.RevalidateMinutes, 0));
    private TimeSpan Grace => TimeSpan.FromMinutes(Math.Max(_options.RevalidateGraceMinutes, 0));

    /// <summary>
    /// Records a sign-in that was just vouched for; returns the id for the cookie.
    /// Throws <see cref="SessionRefusedException"/> if the account changed while the
    /// password was being checked: what ends its sessions has already run.
    /// </summary>
    /// <param name="withoutCode">
    /// No one-time code was asked for, as the person had none. Refused if they do now:
    /// turning codes on ends the sessions opened without one, and this one would be missed.
    /// </param>
    public async Task<string> CreateAsync(AuthResult result, bool withoutCode = false, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        var session = new UserSession
        {
            Id = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),
            Username = result.Username.ToLowerInvariant(),
            IsSiteAdmin = result.IsSiteAdmin,
            CredentialStamp = result.CredentialStamp,
            CreatedAtUtc = now,
            LastSeenAtUtc = now,
            LastValidatedAtUtc = now,
        };
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        if (OutdatedReason(session, (await LocalAuthenticator.LoadAsync(db, [session.Username], ct)).FirstOrDefault()) is { } reason)
        {
            throw new SessionRefusedException(reason);
        }
        if (withoutCode && await SecondFactorService.FindAsync(db, session.Username, ct) is not null)
        {
            throw new SessionRefusedException(EndedSessions.CodesTurnedOn);
        }
        db.UserSessions.Add(session);
        await db.SaveChangesAsync(ct);
        return session.Id;
    }

    /// <summary>Why <see cref="CreateAsync"/> would refuse this at the moment; null if it would not.</summary>
    public async Task<string?> WhyRefusedAsync(AuthResult result, CancellationToken ct = default)
    {
        var session = new UserSession
        {
            Username = result.Username.ToLowerInvariant(), IsSiteAdmin = result.IsSiteAdmin, CredentialStamp = result.CredentialStamp,
        };
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return OutdatedReason(session, (await LocalAuthenticator.LoadAsync(db, [session.Username], ct)).FirstOrDefault());
    }

    /// <summary>
    /// Why a session does not match what this site stores and is set to; null if it
    /// does. Every local account's session has a stamp and no other session has.
    /// </summary>
    private string? OutdatedReason(UserSession session, LocalAccount? account)
    {
        if (session.CredentialStamp.Length == 0)
        {
            return _methods.OnlyLocalAccounts ? EndedSessions.MethodOff
                : account is not null ? EndedSessions.NameTaken
                : null;
        }
        return !_methods.LocalAccounts ? EndedSessions.MethodOff
            : account is not { CanSignIn: true } ? EndedSessions.AccountDisabled
            : session.CredentialStamp != account.Stamp ? EndedSessions.PasswordChanged
            : session.IsSiteAdmin != account.Account.IsSiteAdmin ? EndedSessions.RoleChanged
            : null;
    }

    /// <summary>Sign-out: the session ends for every tab and request that shares it. False if it had already ended.</summary>
    public async Task<bool> EndAsync(string? sessionId, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(sessionId))
        {
            return false;
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.UserSessions.Where(s => s.Id == sessionId).ExecuteDeleteAsync(ct) > 0;
    }

    /// <summary>
    /// The sessions ended since the last call for a reason worth recording (not
    /// sign-out or ordinary expiry). <see cref="SessionMaintenanceService"/>
    /// hands them to the audit trail after every sweep.
    /// </summary>
    public IReadOnlyList<EndedSessions> TakeEnded()
    {
        var taken = new List<EndedSessions>();
        while (_ended.TryDequeue(out var ended))
        {
            taken.Add(ended);
        }
        return taken;
    }

    private void NoteEnded(string username, string reason, int count)
    {
        if (count > 0)
        {
            _ended.Enqueue(new EndedSessions(username, reason, count, _time.GetUtcNow().UtcDateTime));
        }
    }

    /// <summary>Ends every session of an account, on this site.</summary>
    public async Task<int> EndAllForUserAsync(string username, CancellationToken ct = default)
    {
        var normalized = username.Trim().ToLowerInvariant();
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.UserSessions.Where(s => s.Username == normalized).ExecuteDeleteAsync(ct);
    }

    /// <summary>Ends every session of someone, on this site, but the one they are using.</summary>
    public async Task EndOthersAsync(UserContext user, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        await db.UserSessions.Where(s => s.Username == user.Username && s.Id != user.SessionId).ExecuteDeleteAsync(ct);
    }

    /// <summary>
    /// Whether the session still exists and has not expired. <paramref name="touch"/>
    /// counts this as activity (extends a sliding session); pass false for checks
    /// the user did not cause, such as a page's periodic revalidation, so an idle
    /// open tab does not keep its session alive forever.
    /// </summary>
    public async Task<bool> IsLiveAsync(string? sessionId, bool touch = true, CancellationToken ct = default) =>
        await FindLiveAsync(sessionId, touch, ct) is not null;

    /// <summary>
    /// Called by the services before they reveal or change anything on behalf of
    /// <paramref name="user"/>. Throws <see cref="VaultAccessDeniedException"/>
    /// (which every page already shows as an error) once the session has ended.
    /// </summary>
    public async Task RequireLiveAsync(UserContext user, CancellationToken ct = default)
    {
        if (user.SessionId is null)
        {
            return; // built in-process, never signed in — see UserContext.SessionId
        }
        var session = await FindLiveAsync(user.SessionId, touch: true, ct);
        // The claims were issued together with the row, so these match; checked
        // anyway so a mismatch can only ever deny.
        if (session is null || session.Username != user.Username || session.IsSiteAdmin != user.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException(SessionEndedMessage);
        }
    }

    private async Task<UserSession?> FindLiveAsync(string? sessionId, bool touch, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(sessionId))
        {
            return null;
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var session = await db.UserSessions.AsNoTracking().SingleOrDefaultAsync(s => s.Id == sessionId, ct);
        if (session is null)
        {
            return null;
        }
        var now = _time.GetUtcNow().UtcDateTime;
        if (IsExpired(session, now))
        {
            var deleted = await db.UserSessions.Where(s => s.Id == sessionId).ExecuteDeleteAsync(ct);
            if (!IsPastLifetime(session, now))
            {
                NoteEnded(session.Username, GraceEndedReason, deleted);
            }
            _logger.LogInformation("Session of {User} expired", session.Username);
            return null;
        }
        if (touch && _options.SlidingExpiration && now - session.LastSeenAtUtc >= TouchInterval)
        {
            // ExecuteUpdate, not SaveChanges: no replication stamping (the table
            // is site-local) and no in-process write gate, which a caller may
            // already be waiting behind.
            await db.UserSessions.Where(s => s.Id == sessionId)
                .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastSeenAtUtc, now), ct);
        }
        return session;
    }

    private bool IsPastLifetime(UserSession session, DateTime now) =>
        now >= (_options.SlidingExpiration ? session.LastSeenAtUtc : session.CreatedAtUtc) + Lifetime;

    private bool IsExpired(UserSession session, DateTime now)
    {
        if (IsPastLifetime(session, now))
        {
            return true;
        }
        // Not vouched for by the directory for longer than the policy allows:
        // it has been unreachable past the grace period (or the sweep stopped).
        return RevalidationEnabled && now >= session.LastValidatedAtUtc + RevalidateInterval + Grace;
    }

    /// <summary>
    /// Ends the sessions that no longer match what this site stores or how it is set
    /// up: local accounts that were disabled, lost or gained admin rights, or got
    /// another password (on another site, normally: a change made here ends them at
    /// once), and sign-in methods switched off since. Asks no directory. Returns
    /// the number ended.
    /// </summary>
    public async Task<int> EndOutdatedAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var sessions = await db.UserSessions.AsNoTracking().ToListAsync(ct);
        if (sessions.Count == 0)
        {
            return 0;
        }
        var names = sessions.Select(s => s.Username).Distinct().ToList();
        var accounts = (await LocalAuthenticator.LoadAsync(db, names, ct)).ToLookup(a => a.Account.Username);
        var ended = 0;
        foreach (var group in sessions
            .Select(s => (Session: s, Reason: OutdatedReason(s, accounts[s.Username].FirstOrDefault())))
            .Where(s => s.Reason is not null)
            .GroupBy(s => (s.Session.Username, s.Session.CredentialStamp, s.Reason)))
        {
            var (username, stamp, reason) = group.Key;
            var ids = group.Select(s => s.Session.Id).ToList();
            // Not one that moved on to a new password after it was read above.
            var count = await db.UserSessions.Where(s => ids.Contains(s.Id) && s.CredentialStamp == stamp).ExecuteDeleteAsync(ct);
            ended += count;
            NoteEnded(username, reason!, count);
            _logger.LogInformation("Ended {Count} session(s) of {User}: {Reason}", count, username, reason);
        }
        return ended;
    }

    /// <summary>
    /// Re-checks every session whose last directory check is RevalidateMinutes
    /// old — one directory query per account, not per session. Disabled (or
    /// deleted) accounts lose all their sessions; sessions whose site-admin flag
    /// no longer matches the directory end too, so the user signs in again with
    /// the right role (simpler and safer than rewriting a live principal).
    /// Returns the number of sessions ended.
    /// </summary>
    public async Task<int> RevalidateDueAsync(CancellationToken ct = default)
    {
        if (!RevalidationEnabled)
        {
            return 0;
        }
        var now = _time.GetUtcNow().UtcDateTime;
        var dueBefore = now - RevalidateInterval;
        List<UserSession> due;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            // First, so that a session that simply ran out is not asked about, nor
            // reported below as ended for some other reason.
            await PastLifetime(db, now).ExecuteDeleteAsync(ct);
            due = await db.UserSessions.AsNoTracking().Where(s => s.LastValidatedAtUtc <= dueBefore).ToListAsync(ct);
        }

        var ended = 0;
        foreach (var account in due.GroupBy(s => s.Username))
        {
            RevalidationResult result;
            try
            {
                result = await _accounts.RevalidateAsync(account.Key, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Revalidating {User} failed", account.Key);
                result = RevalidationResult.Unavailable;
            }

            if (result.Status != DirectoryAccountStatus.Unknown)
            {
                _directoryFailing = result.Status == DirectoryAccountStatus.Unavailable;
            }

            await using var db = await _dbFactory.CreateDbContextAsync(ct);
            var ids = account.Select(s => s.Id).ToList();
            switch (result.Status)
            {
                case DirectoryAccountStatus.Disabled:
                    var count = await db.UserSessions.Where(s => s.Username == account.Key).ExecuteDeleteAsync(ct);
                    ended += count;
                    NoteEnded(account.Key, EndedSessions.Disabled, count);
                    _logger.LogWarning(
                        "{User} is disabled or gone in the directory: ended {Count} session(s)", account.Key, count);
                    break;

                case DirectoryAccountStatus.Active:
                    var roleChanged = account.Where(s => s.IsSiteAdmin != result.IsSiteAdmin).Select(s => s.Id).ToList();
                    if (roleChanged.Count > 0)
                    {
                        var endedByRole = await db.UserSessions.Where(s => roleChanged.Contains(s.Id)).ExecuteDeleteAsync(ct);
                        ended += endedByRole;
                        NoteEnded(account.Key, EndedSessions.RoleChanged, endedByRole);
                        _logger.LogWarning(
                            "{User} is {Change} site admin in the directory: ended {Count} session(s) to apply it",
                            account.Key, result.IsSiteAdmin ? "now a" : "no longer a", roleChanged.Count);
                    }
                    var stillValid = ids.Except(roleChanged).ToList();
                    await db.UserSessions.Where(s => stillValid.Contains(s.Id))
                        .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastValidatedAtUtc, now), ct);
                    break;

                case DirectoryAccountStatus.Unknown:
                    // Nothing to learn without a service account; check again next interval.
                    await db.UserSessions.Where(s => ids.Contains(s.Id))
                        .ExecuteUpdateAsync(set => set.SetProperty(s => s.LastValidatedAtUtc, now), ct);
                    break;

                case DirectoryAccountStatus.Unavailable:
                    // Left due, so every sweep retries. Past the grace period the
                    // session ends (IsExpired says the same to every check meanwhile).
                    var graceEnd = now - RevalidateInterval - Grace;
                    var expired = await db.UserSessions
                        .Where(s => ids.Contains(s.Id) && s.LastValidatedAtUtc <= graceEnd)
                        .ExecuteDeleteAsync(ct);
                    if (expired > 0)
                    {
                        NoteEnded(account.Key, EndedSessions.Unreachable, expired);
                        _logger.LogWarning(
                            "Directory unreachable for longer than the grace period: ended {Count} session(s) of {User}",
                            expired, account.Key);
                    }
                    ended += expired;
                    break;
            }
        }
        return ended;
    }

    private IQueryable<UserSession> PastLifetime(HarpoDbContext db, DateTime now)
    {
        var cutoff = now - Lifetime;
        return _options.SlidingExpiration
            ? db.UserSessions.Where(s => s.LastSeenAtUtc <= cutoff)
            : db.UserSessions.Where(s => s.CreatedAtUtc <= cutoff);
    }

    /// <summary>Deletes expired sessions (their cookies are refused anyway; this keeps the table small).</summary>
    public async Task<int> PurgeExpiredAsync(CancellationToken ct = default)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var purged = await PastLifetime(db, now).ExecuteDeleteAsync(ct);
        if (RevalidationEnabled)
        {
            var validatedCutoff = now - RevalidateInterval - Grace;
            // Usually none: the revalidation just before ends these. But it asks about
            // one account at a time, and with the directory timing out more sessions
            // pass the end of the grace period before it is done.
            var overdue = await db.UserSessions.AsNoTracking()
                .Where(s => s.LastValidatedAtUtc <= validatedCutoff)
                .Select(s => new { s.Id, s.Username })
                .ToListAsync(ct);
            foreach (var account in overdue.GroupBy(s => s.Username))
            {
                var ids = account.Select(s => s.Id).ToList();
                var deleted = await db.UserSessions.Where(s => ids.Contains(s.Id)).ExecuteDeleteAsync(ct);
                NoteEnded(account.Key, GraceEndedReason, deleted);
                purged += deleted;
            }
        }
        return purged;
    }
}

/// <summary>Runs session revalidation and the expiry purge every <see cref="SessionService.SweepInterval"/>.</summary>
public sealed class SessionMaintenanceService : BackgroundService
{
    private readonly SessionService _sessions;
    private readonly SignInAudit _signIns;
    private readonly TimeProvider _time;
    private readonly ILogger<SessionMaintenanceService> _logger;

    public SessionMaintenanceService(
        SessionService sessions, SignInAudit signIns, TimeProvider time, ILogger<SessionMaintenanceService> logger)
    {
        _sessions = sessions;
        _signIns = signIns;
        _time = time;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var timer = new PeriodicTimer(SessionService.SweepInterval, _time);
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await _sessions.EndOutdatedAsync(stoppingToken);
                    await _sessions.RevalidateDueAsync(stoppingToken);
                    await _sessions.PurgeExpiredAsync(stoppingToken);
                    await _signIns.SessionsEndedAsync(_sessions.TakeEnded());
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "Session maintenance sweep failed");
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            // Whatever a sweep cut short by the shutdown, or an open page, ended since.
            await _signIns.SessionsEndedAsync(_sessions.TakeEnded());
        }
    }
}
