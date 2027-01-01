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
    /// <summary>Who may enter, or who is a site admin, is decided by other settings than when they signed in.</summary>
    public const string SettingsChanged = "single sign-on settings changed";
    /// <summary>Someone from the directory whose username is also a local account: two people, one vault.</summary>
    public const string NameTaken = "username belongs to a local account";
    public const string CodesTurnedOn = "one-time codes were turned on meanwhile";
    /// <summary>The same with someone from an OpenID Connect provider at another site, and a password here.</summary>
    public const string NameLinked = "username belongs to someone who uses single sign-on";
    /// <summary>Someone with a directory password whose username is or was another account's there.</summary>
    public const string NameReused = "username is or was another account's in the directory";
    /// <summary>A site admin took the username away from someone from a provider.</summary>
    public const string LinkRemoved = "single sign-on link removed";
    /// <summary>Someone from a provider whose username may be somebody else's: a site admin has to settle it.</summary>
    public const string LinkBlocked = "username may belong to somebody else";
    /// <summary>Someone from a provider, at a site with a directory: it is no longer known who they are in it.</summary>
    public const string LinkUnproven = "username not confirmed in the directory";
    /// <summary>The provider refused to renew the sign-in, or no longer lets the person use Harpo.</summary>
    public const string ProviderRefused = "refused by single sign-on";
    public const string ProviderUnreachable = "single sign-on unreachable";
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
///
/// Someone from an OpenID Connect provider is asked about with the refresh token of
/// their session, so each session by itself. One without a token ends SessionHours
/// after signing in, busy or not. Beside a directory, that is asked about them as about
/// everybody else, and not the provider. Their sessions also end with their link.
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
    private readonly IProviderSessions? _provider;

    // Refresh tokens of sessions that have ended, for SessionMaintenanceService: nobody signing out waits for the provider.
    private readonly ConcurrentQueue<(Guid? LinkId, ProviderPerson? Person, string Token, DateTimeOffset Ended)> _toRevoke = new();

    /// <summary>How long a session that has ended waits for others to have signed in, before the provider is told anyway.</summary>
    internal static readonly TimeSpan RevokeAtLatest = TimeSpan.FromMinutes(5);

    // For the audit trail. Queued rather than written here: AuditService needs
    // this class to check its readers' sessions, so it cannot be needed back.
    private readonly ConcurrentQueue<EndedSessions> _ended = new();

    /// <summary>Whether the directory failed to answer when last asked (false until it is first asked).</summary>
    private volatile bool _directoryFailing;
    private volatile bool _providerFailing;

    /// <summary>After no answer about this many people in a row, the provider is taken to be down until the next sweep.</summary>
    internal const int ProviderIsDownAfter = 3;

    // Sessions the provider gave no answer about when last asked, and in which order. Only the one sweep uses these.
    private readonly Dictionary<string, long> _unanswered = [];
    private long _unansweredSoFar;

    /// <summary>Whether the provider is asked if they may stay, and not a directory or this site's own accounts.</summary>
    private bool AsksProvider(UserSession session) => session.LinkId is not null && !_methods.Directory;

    private string GraceEndedReason(UserSession session) => AsksProvider(session)
        ? _providerFailing ? EndedSessions.ProviderUnreachable : EndedSessions.NotRechecked
        : _directoryFailing ? EndedSessions.Unreachable : EndedSessions.NotRechecked;

    public SessionService(
        IDbContextFactory<HarpoDbContext> dbFactory, IAccountStatus accounts, SignInMethods methods,
        IOptions<AuthSessionOptions> options, TimeProvider time, ILogger<SessionService> logger, IProviderSessions? provider = null)
    {
        _dbFactory = dbFactory;
        _accounts = accounts;
        _methods = methods;
        _options = options.Value;
        _time = time;
        _logger = logger;
        _provider = provider;
        ProviderSignIns = new ProviderSignInsUnderWay(time);
    }

    /// <summary>For <see cref="RevokeEndedAsync"/>, which must not get in their way.</summary>
    public ProviderSignInsUnderWay ProviderSignIns { get; }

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
            LinkId = result.LinkId,
            DirectoryId = result.DirectoryId,
            EncryptedRefreshToken = result.EncryptedRefreshToken,
            CreatedAtUtc = now,
            LastSeenAtUtc = now,
            LastValidatedAtUtc = now,
        };
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        if ((await OutdatedReasonsAsync(db, [session], ct))[0] is { } reason)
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
            LinkId = result.LinkId, DirectoryId = result.DirectoryId,
        };
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await OutdatedReasonsAsync(db, [session], ct))[0];
    }

    private bool IsByDirectoryPassword(UserSession session) => _methods.Directory && session is { LinkId: null, CredentialStamp: "" };

    /// <summary>Whether people can sign in through a provider at this site.</summary>
    public bool HasProvider => _methods.Provider;

    /// <summary>For each of the sessions, why it does not match what this site stores and is set to; null if it does.</summary>
    private async Task<List<string?>> OutdatedReasonsAsync(HarpoDbContext db, List<UserSession> sessions, CancellationToken ct)
    {
        var names = sessions.Select(s => s.Username).Distinct().ToList();
        var accounts = (await LocalAuthenticator.LoadAsync(db, names, ct)).ToLookup(a => a.Account.Username);
        var linked = (await db.LiveSignInLinks.Where(l => names.Contains(l.Username)).Select(l => l.Username).ToListAsync(ct)).ToHashSet();
        var holders = await SignInLinkService.HoldersAsync(db, sessions.Where(IsByDirectoryPassword).Select(s => s.Username).Distinct().ToList(), ct);
        var links = _methods.Provider ? await SignInLinkService.StatesAsync(db, sessions.Select(s => s.LinkId).OfType<Guid>(), _methods.Directory, ct) : [];
        return sessions.Select(s => s.LinkId is { } link
            ? !_methods.Provider ? EndedSessions.MethodOff
                : LinkReason(links[link]) ?? (s.CredentialStamp != (_provider?.SettingsStamp ?? "") ? EndedSessions.SettingsChanged : null)
            : OutdatedReason(s, accounts[s.Username].FirstOrDefault(), linked.Contains(s.Username))
                // Known here, so that it also ends where the directory cannot be asked without a password.
                ?? (IsByDirectoryPassword(s) && holders[s.Username].Any(h => !h.Accounts.Contains(s.DirectoryId)) ? EndedSessions.NameReused : null)).ToList();
    }

    private static string? LinkReason(LinkState link) => link switch
    {
        LinkState.Good => null,
        LinkState.Removed => EndedSessions.LinkRemoved,
        LinkState.Unproven => EndedSessions.LinkUnproven,
        _ => EndedSessions.LinkBlocked,
    };

    /// <summary>
    /// For someone who signed in with a password. Every local account's session has a stamp,
    /// and none of the directory's has. <paramref name="linked"/>: someone from a provider has the
    /// username. They may be two people, and would share a vault.
    /// </summary>
    private string? OutdatedReason(UserSession session, LocalAccount? account, bool linked)
    {
        if (session.CredentialStamp.Length == 0)
        {
            return !_methods.DirectoryPasswords && !_methods.Development ? EndedSessions.MethodOff
                : account is not null ? EndedSessions.NameTaken
                : linked ? EndedSessions.NameLinked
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
        return await DeleteAsync(db.UserSessions.Where(s => s.Id == sessionId), ct) > 0;
    }

    /// <summary>Every session ends through here, so that what could renew it at the provider ends too.</summary>
    private async Task<int> DeleteAsync(IQueryable<UserSession> sessions, CancellationToken ct)
    {
        var tokens = _provider is null ? []
            : await sessions.Where(s => s.EncryptedRefreshToken != "").Select(s => new { s.LinkId, s.EncryptedRefreshToken }).ToListAsync(ct);
        var deleted = await sessions.ExecuteDeleteAsync(ct);
        tokens.ForEach(t => Discard(t.EncryptedRefreshToken, t.LinkId));
        return deleted;
    }

    /// <summary>For a refresh token that belongs to no session, or no longer.</summary>
    /// <param name="linkId">Whose it was, or else <paramref name="person"/> for somebody who got no link.</param>
    public void Discard(string encryptedRefreshToken, Guid? linkId = null, ProviderPerson? person = null)
    {
        if (encryptedRefreshToken.Length > 0)
        {
            _toRevoke.Enqueue((linkId, person, encryptedRefreshToken, _time.GetUtcNow()));
        }
    }

    /// <summary>
    /// Tells the provider about the sessions that have ended. Once each: nobody has the tokens any
    /// more, and they are of little use without Harpo's secret. Not while the person has another
    /// session here: Keycloak ends whatever Harpo has from the same browser, so somebody who
    /// signs out and in again would be signed out at the next check. The same goes for somebody who
    /// was refused, or given another username, and is in now. Nor while anybody is just signing in, who
    /// may be the same person: it would fail half-way. On a site where that never stops, it goes ahead
    /// after <see cref="RevokeAtLatest"/>: hardly anybody comes back at that very moment.
    /// </summary>
    public async Task RevokeEndedAsync(CancellationToken ct = default)
    {
        while (!ct.IsCancellationRequested && _provider is not null && _toRevoke.TryPeek(out var ended)
            && (!ProviderSignIns.Any || _time.GetUtcNow() - ended.Ended >= RevokeAtLatest))
        {
            _toRevoke.TryDequeue(out _); // the same one, as nobody else takes any
            await using (var db = await _dbFactory.CreateDbContextAsync(ct))
            {
                var link = ended.LinkId is { } id ? await db.SignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == id, ct) : null;
                var (provider, subject) = (link?.Provider ?? ended.Person?.Provider, link?.Subject ?? ended.Person?.Subject);
                if (await db.UserSessions.AnyAsync(s => s.EncryptedRefreshToken != ""
                        && db.SignInLinks.Any(l => l.Id == s.LinkId && l.Provider == provider && l.Subject == subject), ct))
                {
                    continue;
                }
            }
            if (!await _provider.RevokeAsync(ended.Token))
            {
                break;
            }
        }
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
        return await DeleteAsync(db.UserSessions.Where(s => s.Username == normalized), ct);
    }

    /// <summary>Ends every session of someone, on this site, but the one they are using, and disconnects their extension from that.</summary>
    public async Task EndOthersAsync(UserContext user, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        await DeleteAsync(db.UserSessions.Where(s => s.Username == user.Username && s.Id != user.SessionId), ct);
        await DisconnectExtensionAsync(db, user, ct);
    }

    /// <summary>Somebody's extension is no longer connected to the session they are using, which goes on.</summary>
    internal async Task DisconnectExtensionAsync(HarpoDbContext db, UserContext user, CancellationToken ct = default)
    {
        ExtensionDisconnected?.Invoke(user.SessionId); // first: see ExtensionService.ConnectAsync
        await db.ExtensionConnections.Where(c => c.SessionId == user.SessionId).ExecuteDeleteAsync(ct);
    }

    /// <summary>For <see cref="Extension.ExtensionService"/>, which may have given out a code for the session just before.</summary>
    internal event Action<string?>? ExtensionDisconnected;

    /// <summary>
    /// Whether a request with the cookie shows that somebody is there. An open page's own connection does not:
    /// since .NET 11 it renews its sign-in by itself, and any page comes back by itself after a break in the
    /// network. What people do on such a page counts through <see cref="RequireLiveAsync"/>.
    /// </summary>
    public static bool IsActivity(PathString path) => !path.StartsWithSegments("/_blazor");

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
    /// <param name="activity">False for what a page asks by itself; see <see cref="IsLiveAsync"/>.</param>
    public async Task RequireLiveAsync(UserContext user, CancellationToken ct = default, bool activity = true)
    {
        if (user.SessionId is null)
        {
            return; // built in-process, never signed in — see UserContext.SessionId
        }
        var session = await FindLiveAsync(user.SessionId, touch: activity, ct);
        // The claims were issued together with the row, so these match; checked
        // anyway so a mismatch can only ever deny.
        if (session is null || session.Username != user.Username || (session.IsSiteAdmin != user.IsSiteAdmin && !(user is { IsMemberOnly: true, IsSiteAdmin: false })) || session.LinkId != user.LinkId)
        {
            throw new VaultAccessDeniedException(SessionEndedMessage) { SessionEnded = true };
        }
    }

    /// <summary>Whose session it is, without the rights of a site administrator; null once it has ended. Counts as activity.</summary>
    public async Task<UserContext?> FindMemberAsync(string sessionId, CancellationToken ct = default) =>
        await FindLiveAsync(sessionId, touch: true, ct) is { } session
            ? new UserContext(session.Username, session.Username, IsSiteAdmin: false) { IsMemberOnly = true, SessionId = session.Id, LinkId = session.LinkId }
            : null;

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
            var deleted = await DeleteAsync(db.UserSessions.Where(s => s.Id == sessionId), ct);
            if (!IsPastLifetime(session, now))
            {
                NoteEnded(session.Username, GraceEndedReason(session), deleted);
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
        now >= (IsExtended(session) ? session.LastSeenAtUtc : session.CreatedAtUtc) + Lifetime;

    /// <summary>Whether activity extends it. Not if nobody can be asked whether the person is still with the provider.</summary>
    private bool IsExtended(UserSession session) => _options.SlidingExpiration
        && (!AsksProvider(session) || (RevalidationEnabled && session.EncryptedRefreshToken.Length > 0));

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
    /// once), usernames that may be somebody else's, and sign-in methods switched off
    /// since. Asks no directory. Returns the number ended.
    /// </summary>
    public async Task<int> EndOutdatedAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var sessions = await db.UserSessions.AsNoTracking().ToListAsync(ct);
        if (sessions.Count == 0)
        {
            return 0;
        }
        var ended = 0;
        foreach (var group in sessions.Zip(await OutdatedReasonsAsync(db, sessions, ct), (s, reason) => (Session: s, Reason: reason))
            .Where(s => s.Reason is not null)
            .GroupBy(s => (s.Session.Username, s.Session.CredentialStamp, s.Reason)))
        {
            var (username, stamp, reason) = group.Key;
            var ids = group.Select(s => s.Session.Id).ToList();
            // Not one that moved on to a new password after it was read above.
            var count = await DeleteAsync(db.UserSessions.Where(s => ids.Contains(s.Id) && s.CredentialStamp == stamp), ct);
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
            await DeleteAsync(PastLifetime(db, now), ct);
            due = await db.UserSessions.AsNoTracking().Where(s => s.LastValidatedAtUtc <= dueBefore).ToListAsync(ct);
        }

        var ended = await RevalidateWithProviderAsync(due.Where(AsksProvider).ToList(), now, ct);
        foreach (var account in due.Where(s => !AsksProvider(s)).GroupBy(s => s.Username))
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
                    var count = await DeleteAsync(db.UserSessions.Where(s => s.Username == account.Key), ct);
                    ended += count;
                    NoteEnded(account.Key, EndedSessions.Disabled, count);
                    _logger.LogWarning(
                        "{User} is disabled or gone in the directory: ended {Count} session(s)", account.Key, count);
                    break;

                case DirectoryAccountStatus.Active:
                    // Somebody else may have been given the username: not whom the link was made for.
                    var linkIds = _methods.Directory ? account.Select(s => s.LinkId).OfType<Guid>().Distinct().ToList() : [];
                    if (linkIds.Count > 0 && result.DirectoryId.Length == 0)
                    {
                        // Who has the name now is not known, which is as good as no answer. Passwords do not depend on it.
                        _logger.LogError("Harpo cannot read objectGUID of {User} in Active Directory, so it cannot tell whether that is still the account of the person who is signed in. Give Auth:Ldap:ServiceUser the right to read it.", account.Key);
                        var linkedIds = account.Where(s => s.LinkId is not null).Select(s => s.Id).ToList();
                        ended += await EndPastGraceAsync(db, account.Key, linkedIds, now, ct);
                        ids = ids.Except(linkedIds).ToList();
                        linkIds = [];
                    }
                    var theirs = linkIds.Count > 0 ? await SignInLinkService.AccountsOfAsync(db, linkIds, ct) : null;
                    var others = linkIds.Where(l => !theirs![l].Contains(result.DirectoryId)).ToList();
                    if (others.Count > 0)
                    {
                        var endedByLink = await DeleteAsync(db.UserSessions.Where(s => s.Username == account.Key && s.LinkId != null && others.Contains(s.LinkId.Value)), ct);
                        ended += endedByLink;
                        NoteEnded(account.Key, EndedSessions.LinkUnproven, endedByLink);
                        _logger.LogWarning("The account that has the username {User} in the directory now is not the one linked: ended {Count} session(s)", account.Key, endedByLink);
                    }
                    // The same with a password. Those of the one who has the name now stay.
                    var byPassword = account.Where(s => IsByDirectoryPassword(s) && s.DirectoryId.Length > 0 && result.DirectoryId.Length > 0 && s.DirectoryId != result.DirectoryId)
                        .Select(s => s.Id).ToList();
                    if (byPassword.Count > 0)
                    {
                        var endedByName = await DeleteAsync(db.UserSessions.Where(s => byPassword.Contains(s.Id)), ct);
                        ended += endedByName;
                        NoteEnded(account.Key, EndedSessions.NameReused, endedByName);
                        _logger.LogWarning("The username {User} is another account's in the directory now: ended {Count} session(s)", account.Key, endedByName);
                    }
                    var roleChanged = account.Where(s => s.IsSiteAdmin != result.IsSiteAdmin).Select(s => s.Id).ToList();
                    if (roleChanged.Count > 0)
                    {
                        var endedByRole = await DeleteAsync(db.UserSessions.Where(s => roleChanged.Contains(s.Id)), ct);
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
                    ended += await EndPastGraceAsync(db, account.Key, ids, now, ct);
                    break;
            }
        }
        return ended;
    }

    private async Task<int> EndPastGraceAsync(HarpoDbContext db, string username, List<string> ids, DateTime now, CancellationToken ct)
    {
        var graceEnd = now - RevalidateInterval - Grace;
        var expired = await DeleteAsync(db.UserSessions.Where(s => ids.Contains(s.Id) && s.LastValidatedAtUtc <= graceEnd), ct);
        if (expired > 0)
        {
            NoteEnded(username, EndedSessions.Unreachable, expired);
            _logger.LogWarning(
                "No answer from the directory for longer than the grace period: ended {Count} session(s) of {User}", expired, username);
        }
        return expired;
    }

    /// <summary>
    /// The same for people from an OpenID Connect provider, one session at a time: each has a
    /// refresh token of its own. Only a clear refusal ends a session at once.
    /// </summary>
    private async Task<int> RevalidateWithProviderAsync(List<UserSession> due, DateTime now, CancellationToken ct)
    {
        var ended = 0;
        var unanswered = 0;
        // Those without a token first: they need no answer, and must not wait for a provider that is down.
        // Then those that had no answer the longest ago, so that whoever the provider never answers for
        // does not keep the others from being asked about.
        var ids = due.Select(s => s.Id).ToHashSet();
        _unanswered.Keys.Where(id => !ids.Contains(id)).ToList().ForEach(id => _unanswered.Remove(id));
        foreach (var session in due.OrderBy(s => s.EncryptedRefreshToken.Length > 0).ThenBy(s => _unanswered.GetValueOrDefault(s.Id)))
        {
            await using var db = await _dbFactory.CreateDbContextAsync(ct);
            var link = await db.SignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == session.LinkId, ct);
            var answer = link is null || _provider is null || session.EncryptedRefreshToken.Length == 0
                ? new ProviderAnswer(DirectoryAccountStatus.Unknown)
                : await _provider.RecheckAsync(link, session.EncryptedRefreshToken);
            if (answer.Status != DirectoryAccountStatus.Unknown)
            {
                _providerFailing = answer.Status == DirectoryAccountStatus.Unavailable;
            }
            var row = db.UserSessions.Where(s => s.Id == session.Id);
            var reason = answer.Status == DirectoryAccountStatus.Disabled ? EndedSessions.ProviderRefused
                : answer.Status == DirectoryAccountStatus.Active && answer.IsSiteAdmin != session.IsSiteAdmin ? EndedSessions.RoleChanged
                : null;

            // From here to the end whatever happens to the site: the old token may be used up already.
            if (reason is null)
            {
                // Without an answer to go by, the session gets a fixed end, as if there had been no token.
                var token = answer.Status == DirectoryAccountStatus.Unknown ? "" : answer.EncryptedRefreshToken ?? session.EncryptedRefreshToken;
                var checkedAt = answer.Status == DirectoryAccountStatus.Unavailable ? session.LastValidatedAtUtc : now;
                var there = await row.ExecuteUpdateAsync(
                    set => set.SetProperty(s => s.EncryptedRefreshToken, token).SetProperty(s => s.LastValidatedAtUtc, checkedAt), CancellationToken.None);
                if (there == 0 || (token.Length == 0 && session.EncryptedRefreshToken.Length > 0))
                {
                    Discard(answer.EncryptedRefreshToken ?? session.EncryptedRefreshToken, session.LinkId); // signed out meanwhile, or not used any more
                }
            }
            else
            {
                var count = await DeleteAsync(row, CancellationToken.None);
                Discard(answer.EncryptedRefreshToken ?? "", session.LinkId);
                ended += count;
                NoteEnded(session.Username, reason, count);
                _logger.LogWarning("Ended a session of {User}: {Reason}", session.Username, reason);
            }
            if (!answer.IsDown)
            {
                unanswered = 0;
                continue;
            }
            _unanswered[session.Id] = ++_unansweredSoFar;
            if (++unanswered == ProviderIsDownAfter)
            {
                break; // the rest stay due; past the grace period PurgeExpiredAsync ends them
            }
        }
        return ended;
    }

    /// <summary>As <see cref="IsPastLifetime"/>.</summary>
    private IQueryable<UserSession> PastLifetime(HarpoDbContext db, DateTime now)
    {
        var cutoff = now - Lifetime;
        var (canAsk, directory) = (RevalidationEnabled, _methods.Directory);
        return _options.SlidingExpiration
            ? db.UserSessions.Where(s => s.LinkId == null || directory || (canAsk && s.EncryptedRefreshToken != "") ? s.LastSeenAtUtc <= cutoff : s.CreatedAtUtc <= cutoff)
            : db.UserSessions.Where(s => s.CreatedAtUtc <= cutoff);
    }

    /// <summary>Deletes expired sessions (their cookies are refused anyway; this keeps the table small).</summary>
    public async Task<int> PurgeExpiredAsync(CancellationToken ct = default)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var purged = await DeleteAsync(PastLifetime(db, now), ct);
        if (RevalidationEnabled)
        {
            var validatedCutoff = now - RevalidateInterval - Grace;
            // Usually none: the revalidation just before ends these. But it asks about
            // one account at a time, and with the directory timing out more sessions
            // pass the end of the grace period before it is done.
            var overdue = await db.UserSessions.AsNoTracking()
                .Where(s => s.LastValidatedAtUtc <= validatedCutoff)
                .ToListAsync(ct);
            foreach (var account in overdue.GroupBy(s => (s.Username, Reason: GraceEndedReason(s))))
            {
                var ids = account.Select(s => s.Id).ToList();
                var deleted = await DeleteAsync(db.UserSessions.Where(s => ids.Contains(s.Id)), ct);
                NoteEnded(account.Key.Username, account.Key.Reason, deleted);
                purged += deleted;
            }
        }
        // They count for nothing without their session, or when they are too old, so this only tidies up.
        var oldest = now - Extension.ExtensionService.MaxAge;
        await db.ExtensionConnections.Where(c => c.ConnectedAtUtc <= oldest || !db.UserSessions.Any(s => s.Id == c.SessionId)).ExecuteDeleteAsync(ct);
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
            // Two loops: what this site knows by itself must not wait for a directory or provider that is slow to answer.
            await Task.WhenAll(
                EverySweepAsync(() => _sessions.EndOutdatedAsync(stoppingToken), stoppingToken),
                EverySweepAsync(async () =>
                {
                    await _sessions.RevalidateDueAsync(stoppingToken);
                    await _sessions.PurgeExpiredAsync(stoppingToken);
                    await _sessions.RevokeEndedAsync(stoppingToken);
                }, stoppingToken));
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

    private async Task EverySweepAsync(Func<Task> work, CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(SessionService.SweepInterval, _time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await work();
                await _signIns.SessionsEndedAsync(_sessions.TakeEnded());
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Session maintenance sweep failed");
            }
        }
    }
}
