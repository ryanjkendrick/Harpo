using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Harpo.Data;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Extension;

/// <summary>What the extension gets when it is connected.</summary>
public sealed record NewConnection(string Token, UserContext User);

/// <summary>A connection as its owner sees it.</summary>
public sealed record MyConnection(Guid Id, string Browser, DateTime ConnectedAtUtc, DateTime LastUsedAtUtc, bool IsThisSession);

/// <summary>Too many passwords in a minute.</summary>
public sealed class ExtensionLimitException(TimeSpan retryAfter) : Exception("Too many passwords were requested in a short time. Wait a moment, then try again.")
{
    public TimeSpan RetryAfter { get; } = retryAfter;
}

/// <summary>
/// Connects the browser extension to somebody's session, and knows it again. As in OAuth, with
/// PKCE: Harpo's page sends a code to an address only the extension can receive, and the
/// extension exchanges it for a token with a secret it made up before.
///
/// The token stands for the session and ends with it, however that ends. It allows less:
/// <see cref="ExtensionEndpoints"/> is the only place that takes it, and what
/// it opens there is what the person has as a member, never as a site administrator.
/// </summary>
public sealed class ExtensionService
{
    internal static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(1);

    /// <summary>However much it is used. The session goes on with use, and so would a token that somebody has stolen.</summary>
    internal static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);

    /// <summary>How many passwords and codes one person gets in a minute.</summary>
    internal const int PerMinute = 20;

    private sealed record Grant(string SessionId, string CodeHash, string Address, string Challenge, DateTimeOffset Expires)
    {
        public bool IsUsed { get; set; }
    }

    private readonly Lock _lock = new();
    private readonly List<Grant> _grants = []; // one for each session at most
    private readonly Dictionary<string, Queue<DateTimeOffset>> _taken = [];

    private readonly HashSet<string> _allowed;

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly ExtensionOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<ExtensionService> _logger;

    public ExtensionService(
        IDbContextFactory<HarpoDbContext> dbFactory, SessionService sessions, AuditService audit,
        IOptions<ExtensionOptions> options, TimeProvider time, ILogger<ExtensionService> logger)
    {
        (_dbFactory, _sessions, _audit, _options, _time, _logger) = (dbFactory, sessions, audit, options.Value, time, logger);
        _allowed = [.. ExtensionAddress.Official, .. Split(_options.AllowedIds).Where(ExtensionAddress.IsId)];
        // Whoever changed their password within the minute that a code lasts gets no connection from it.
        sessions.ExtensionDisconnected += id =>
        {
            lock (_lock)
            {
                _grants.RemoveAll(g => g.SessionId == id);
            }
        };
    }

    public bool Enabled => _options.Enabled;

    private static string[] Split(string ids) => ids.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Before the first request.</summary>
    public async Task StartAsync()
    {
        foreach (var id in Split(_options.AllowedIds).Where(id => !ExtensionAddress.IsId(id)))
        {
            _logger.LogWarning("Harpo:Extension:AllowedIds has '{Id}', which is not the id of an extension. In Chrome and Edge that is 32 letters from a to p", id);
        }
        var allowed = Enabled ? _allowed.ToList() : [];
        await using var db = await _dbFactory.CreateDbContextAsync();
        if (await db.ExtensionConnections.Where(c => !allowed.Contains(c.ExtensionId)).ExecuteDeleteAsync() is > 0 and var ended)
        {
            _logger.LogInformation("Ended {Count} connection(s) of a browser extension that is switched off or no longer allowed", ended);
        }
    }

    /// <summary>The extension behind the address, if it may be connected here.</summary>
    public ExtensionAddress? Find(string? address) =>
        Enabled && ExtensionAddress.Of(address) is { } found && _allowed.Contains(found.Id) ? found : null;

    /// <summary>PKCE with SHA-256, the only kind there is here.</summary>
    public static bool IsChallenge(string? challenge) => challenge is { Length: 43 } && Base64Url.IsValid(challenge);

    /// <summary>The person has agreed: a code for the extension, which works once and for a minute.</summary>
    public async Task<string> GrantAsync(UserContext user, string address, string challenge, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        if (Find(address) is null || !IsChallenge(challenge) || string.IsNullOrEmpty(user.SessionId))
        {
            throw new VaultValidationException("The browser extension cannot be connected like this.");
        }
        var code = NewSecret();
        lock (_lock)
        {
            var now = _time.GetUtcNow();
            _grants.RemoveAll(g => g.Expires <= now || g.SessionId == user.SessionId);
            _grants.Add(new Grant(user.SessionId, Hash(code), address, challenge, now + CodeLifetime));
        }
        return code;
    }

    /// <summary>Null if the code is not good, or not any more; a wrong secret uses it up as well.</summary>
    public async Task<NewConnection?> ConnectAsync(string? code, string? secret, string? address, CancellationToken ct = default)
    {
        if (!Enabled || code is not { Length: 43 } || secret is not { Length: >= 43 and <= 128 })
        {
            return null;
        }
        var hash = Hash(code);
        Grant? grant;
        lock (_lock)
        {
            grant = _grants.Find(g => g.CodeHash == hash && !g.IsUsed);
            _ = grant?.IsUsed = true; // it stays on the list until there is a connection, see below
        }
        if (grant is null || grant.Expires <= _time.GetUtcNow() || grant.Address != address
            || !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(grant.Challenge), Encoding.ASCII.GetBytes(Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)))))
            || await _sessions.FindMemberAsync(grant.SessionId, ct) is not { } user)
        {
            return null;
        }

        var extension = ExtensionAddress.Of(grant.Address)!;
        var token = NewSecret();
        var now = _time.GetUtcNow().UtcDateTime;
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using (await db.BeginExclusiveWriteAsync(ct))
        {
            // The same browser once more: the token from before is of no use to anybody.
            await db.ExtensionConnections.Where(c => c.SessionId == grant.SessionId).ExecuteDeleteAsync(ct);
            db.ExtensionConnections.Add(new ExtensionConnection
            {
                Id = Guid.NewGuid(), SessionId = grant.SessionId, TokenHash = Hash(token),
                ExtensionId = extension.Id, Browser = extension.Browser, ConnectedAtUtc = now, LastUsedAtUtc = now,
            });
            await db.SaveChangesAsync(ct);
        }
        bool isWanted;
        lock (_lock)
        {
            isWanted = _grants.Remove(grant);
        }
        if (!isWanted)
        {
            // They changed their password or set up one-time codes at this very moment, which takes the code off the list
            // first and ends the connections then. This one may have come too late for that.
            await db.ExtensionConnections.Where(c => c.TokenHash == Hash(token)).ExecuteDeleteAsync(CancellationToken.None);
            return null;
        }
        _logger.LogInformation("{User} connected the browser extension", user.Username);
        await _audit.RecordAsync(user, AuditActions.ExtensionConnect, "browser extension", extension.Browser);
        return new NewConnection(token, user);
    }

    /// <summary>Whose token it is, without any rights as a site administrator; null once their session has ended. Counts as activity.</summary>
    public async Task<UserContext?> FindUserAsync(string? token, CancellationToken ct = default)
    {
        if (!Enabled || token is not { Length: 43 })
        {
            return null;
        }
        var hash = Hash(token);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        if (await db.ExtensionConnections.AsNoTracking().SingleOrDefaultAsync(c => c.TokenHash == hash, ct) is not { } connection
            || !_allowed.Contains(connection.ExtensionId)
            || _time.GetUtcNow().UtcDateTime - connection.ConnectedAtUtc >= MaxAge
            || await _sessions.FindMemberAsync(connection.SessionId, ct) is not { } user)
        {
            return null;
        }
        var now = _time.GetUtcNow().UtcDateTime;
        if (now - connection.LastUsedAtUtc >= SessionService.TouchInterval)
        {
            await db.ExtensionConnections.Where(c => c.Id == connection.Id).ExecuteUpdateAsync(set => set.SetProperty(c => c.LastUsedAtUtc, now), ct);
        }
        return user;
    }

    /// <summary>Counts one password or code. Throws <see cref="ExtensionLimitException"/> if that is one too many.</summary>
    public void TakeOne(UserContext user)
    {
        lock (_lock)
        {
            var now = _time.GetUtcNow();
            var minute = TimeSpan.FromMinutes(1);
            foreach (var (name, times) in _taken.ToList())
            {
                while (times.TryPeek(out var first) && now - first >= minute)
                {
                    times.Dequeue();
                }
                if (times.Count == 0)
                {
                    _taken.Remove(name);
                }
            }
            if (!_taken.TryGetValue(user.Username, out var mine))
            {
                _taken[user.Username] = mine = new();
            }
            if (mine.Count >= PerMinute)
            {
                _logger.LogWarning("{User} asked for more than {Limit} passwords in a minute with the browser extension", user.Username, PerMinute);
                throw new ExtensionLimitException(minute - (now - mine.Peek()));
            }
            mine.Enqueue(now);
        }
    }

    /// <summary>Somebody's connections at this site, the newest first.</summary>
    public async Task<List<MyConnection>> GetMineAsync(UserContext user, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await Of(db, user).OrderByDescending(c => c.ConnectedAtUtc)
            .Select(c => new MyConnection(c.Id, c.Browser, c.ConnectedAtUtc, c.LastUsedAtUtc, c.SessionId == user.SessionId)).ToListAsync(ct);
    }

    /// <summary>Ends one of somebody's own connections; they stay signed in.</summary>
    public async Task DisconnectAsync(UserContext user, Guid id, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        await EndAsync(user, Of(db, user).Where(c => c.Id == id), ct);
    }

    /// <summary>The same, from the extension.</summary>
    public async Task DisconnectAsync(UserContext user, string token, CancellationToken ct = default)
    {
        var hash = Hash(token);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        await EndAsync(user, db.ExtensionConnections.Where(c => c.TokenHash == hash), ct);
    }

    // Somebody with the same username who signed in another way may be another person: see UserSession.LinkId.
    private static IQueryable<ExtensionConnection> Of(HarpoDbContext db, UserContext user) =>
        db.ExtensionConnections.Where(c => db.UserSessions.Any(s => s.Id == c.SessionId && s.Username == user.Username && s.LinkId == user.LinkId));

    private async Task EndAsync(UserContext user, IQueryable<ExtensionConnection> connection, CancellationToken ct)
    {
        if (await connection.ExecuteDeleteAsync(ct) > 0)
        {
            await _audit.RecordAsync(user, AuditActions.ExtensionDisconnect, "browser extension");
        }
    }

    private static string NewSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static string Hash(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}
