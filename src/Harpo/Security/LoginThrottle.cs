using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Options;

namespace Harpo.Security;

public class LoginThrottleOptions
{
    public bool Enabled { get; set; } = true;
    /// <summary>Failed attempts against one account before it is temporarily blocked (mirrors ASP.NET Identity's default of 5).</summary>
    public int MaxFailuresPerAccount { get; set; } = 5;
    /// <summary>Failed attempts from one address (across any accounts) before that address is temporarily blocked.</summary>
    public int MaxFailuresPerIp { get; set; } = 20;
    /// <summary>How long failures keep counting toward the limits.</summary>
    public int WindowMinutes { get; set; } = 15;
    /// <summary>How long a block lasts once a limit is hit.</summary>
    public int LockoutMinutes { get; set; } = 5;
}

public sealed record LoginGate(bool Allowed, TimeSpan RetryAfter);

/// <summary>A block that a failed attempt has just started; <see cref="Kind"/> is <see cref="Account"/> or <see cref="Address"/>.</summary>
public sealed record LoginBlock(string Kind, TimeSpan Duration)
{
    public const string Account = "account";
    public const string Address = "address";
    /// <summary>For wrong one-time codes, which are counted on their own; see SecondFactorService.</summary>
    public const string Codes = "one-time codes";
}

/// <summary>
/// An attempt that may be checked, or a refusal (<see cref="Gate"/>). Record how it
/// went before disposing of it: that lets in the next one waiting.
/// </summary>
public sealed class LoginAttempt(LoginGate gate, Action? end = null) : IDisposable
{
    private Action? _end = end;

    public LoginGate Gate { get; } = gate;

    public void Dispose() => Interlocked.Exchange(ref _end, null)?.Invoke();
}

/// <summary>
/// Brute-force protection for the sign-in form. Counts only *failed* attempts,
/// per normalized account name and per client address; hitting a limit blocks
/// further attempts for a cooldown period — during which nothing reaches the
/// authenticator at all, so a spray also stops generating LDAP binds against
/// your domain controllers (and stops feeding AD's own account-lockout counter).
///
/// Attempts sent all at once are held to the same limits: no more run together
/// than there are failures left (<see cref="BeginAsync"/>).
///
/// State is in-memory and per-site: each Harpo instance defends itself.
/// Note the inherent trade-off of any lockout scheme: someone who knows a
/// username can nuisance-lock that account's *Harpo sign-in* for LockoutMinutes.
/// </summary>
public class LoginThrottle
{
    private sealed class Bucket
    {
        public int Failures;
        public DateTimeOffset WindowStart;
        public DateTimeOffset? LockedUntil;
        /// <summary>Attempts being checked right now, any of which may yet fail.</summary>
        public int Running;
        /// <summary>Taken out of the dictionary: whoever still holds it must look again.</summary>
        public bool Pruned;
        /// <summary>Completed, and replaced, when an attempt ends: those waiting then look again.</summary>
        public TaskCompletionSource Ended = NewSignal();

        public static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private readonly ConcurrentDictionary<string, Bucket> _byAccount = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Bucket> _byAddress = new(StringComparer.Ordinal);
    private readonly LoginThrottleOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<LoginThrottle> _logger;
    private long _lastPruneTicks;

    public LoginThrottle(IOptions<LoginThrottleOptions> options, TimeProvider time, ILogger<LoginThrottle> logger)
    {
        _options = options.Value;
        _time = time;
        _logger = logger;
    }

    private TimeSpan Window => TimeSpan.FromMinutes(Math.Max(1, _options.WindowMinutes));
    private TimeSpan Lockout => TimeSpan.FromMinutes(Math.Max(1, _options.LockoutMinutes));

    /// <summary>
    /// Must be consulted before checking a password. Failures count only once the
    /// check is over, which takes a while, so without more care any number of guesses
    /// sent together would all get past. Hence no more run at once than may still
    /// fail before the block. The rest wait rather than being refused: many people
    /// signing in at the same moment can share one address.
    /// </summary>
    public async Task<LoginAttempt> BeginAsync(string username, string? address, CancellationToken cancellationToken)
    {
        if (!_options.Enabled)
        {
            return new LoginAttempt(new LoginGate(true, TimeSpan.Zero));
        }
        PruneIfDue(_time.GetUtcNow());
        var held = new List<Bucket>();
        try
        {
            // Always the account first. Whoever holds an address then waits for nothing, so nobody waits in a circle.
            var refusedFor = TimeSpan.Zero;
            if (NormalizeUsername(username) is { Length: > 0 } name)
            {
                refusedFor = await EnterAsync(_byAccount, name, _options.MaxFailuresPerAccount, held, cancellationToken);
            }
            if (refusedFor == TimeSpan.Zero && address is not null)
            {
                refusedFor = await EnterAsync(_byAddress, address, _options.MaxFailuresPerIp, held, cancellationToken);
            }
            if (refusedFor == TimeSpan.Zero)
            {
                var taken = held;
                held = [];
                return new LoginAttempt(new LoginGate(true, TimeSpan.Zero), () => taken.ForEach(Leave));
            }
            return new LoginAttempt(new LoginGate(false, refusedFor));
        }
        finally
        {
            held.ForEach(Leave);
        }
    }

    /// <summary>Waits for room in the bucket and takes it; or returns how long the block still lasts.</summary>
    private async Task<TimeSpan> EnterAsync(
        ConcurrentDictionary<string, Bucket> buckets, string key, int max, List<Bucket> held, CancellationToken cancellationToken)
    {
        while (true)
        {
            var bucket = buckets.GetOrAdd(key, _ => new Bucket());
            Task ended;
            lock (bucket)
            {
                var now = _time.GetUtcNow();
                if (bucket.Pruned)
                {
                    continue;
                }
                if (bucket.LockedUntil is { } until && until > now)
                {
                    return until - now;
                }
                var failures = now - bucket.WindowStart > Window ? 0 : bucket.Failures;
                if (bucket.Running < Math.Max(1, max) - failures)
                {
                    bucket.Running++;
                    held.Add(bucket);
                    return TimeSpan.Zero;
                }
                ended = bucket.Ended.Task;
            }
            await ended.WaitAsync(cancellationToken);
        }
    }

    private static void Leave(Bucket bucket)
    {
        TaskCompletionSource ended;
        lock (bucket)
        {
            bucket.Running--;
            ended = bucket.Ended;
            bucket.Ended = Bucket.NewSignal();
        }
        ended.SetResult();
    }

    /// <summary>
    /// Whether attempts are blocked at the moment. Enough by itself only for what
    /// cannot be guessed (links, setup codes); passwords need <see cref="BeginAsync"/>.
    /// </summary>
    /// <remarks>
    /// A name that comes down to nothing ("", "@x", "CORP\") is no account: it
    /// neither counts nor blocks as one, or a few of them would block everybody.
    /// </remarks>
    public LoginGate Check(string username, string? address)
    {
        if (!_options.Enabled)
        {
            return new LoginGate(true, TimeSpan.Zero);
        }
        var now = _time.GetUtcNow();
        PruneIfDue(now);

        var retryAfter = TimeSpan.Zero;
        if (NormalizeUsername(username) is { Length: > 0 } name && _byAccount.TryGetValue(name, out var account))
        {
            retryAfter = Max(retryAfter, Remaining(account, now));
        }
        if (address is not null && _byAddress.TryGetValue(address, out var addr))
        {
            retryAfter = Max(retryAfter, Remaining(addr, now));
        }
        return retryAfter > TimeSpan.Zero ? new LoginGate(false, retryAfter) : new LoginGate(true, TimeSpan.Zero);
    }

    /// <summary>For attempts that name no account: a setup code or a link.</summary>
    public LoginGate Check(string? address) => Check("", address);

    /// <summary>Counts a failed attempt. Returns the blocks this attempt started — usually none.</summary>
    public IReadOnlyList<LoginBlock> RecordFailure(string username, string? address)
    {
        if (!_options.Enabled)
        {
            return [];
        }
        var started = new List<LoginBlock>();
        if (NormalizeUsername(username) is { Length: > 0 } name && Fail(_byAccount, name, _options.MaxFailuresPerAccount, LoginBlock.Account))
        {
            started.Add(new LoginBlock(LoginBlock.Account, Lockout));
        }
        if (address is not null && Fail(_byAddress, address, _options.MaxFailuresPerIp, LoginBlock.Address))
        {
            started.Add(new LoginBlock(LoginBlock.Address, Lockout));
        }
        return started;
    }

    /// <summary>
    /// Counts a failed attempt that names no account: a wrong setup code or link.
    /// Only the address is limited, so nobody can block these for everyone else.
    /// </summary>
    public void RecordFailure(string? address)
    {
        if (_options.Enabled && address is not null)
        {
            Fail(_byAddress, address, _options.MaxFailuresPerIp, LoginBlock.Address);
        }
    }

    /// <summary>A successful sign-in clears the account's failure count — but not the address budget.</summary>
    public void RecordSuccess(string username)
    {
        // Cleared, not taken out: other attempts may be running in it.
        if (_byAccount.TryGetValue(NormalizeUsername(username), out var bucket))
        {
            lock (bucket)
            {
                (bucket.Failures, bucket.WindowStart, bucket.LockedUntil) = (0, default, null);
            }
        }
    }

    /// <summary>True when this failure is the one that starts a block.</summary>
    private bool Fail(ConcurrentDictionary<string, Bucket> buckets, string key, int max, string kind)
    {
        var bucket = buckets.GetOrAdd(key, _ => new Bucket());
        lock (bucket)
        {
            var now = _time.GetUtcNow();
            if (bucket.LockedUntil is { } lockedUntil && lockedUntil > now)
            {
                return false; // already blocked; gated attempts never even reach here
            }
            if (bucket.WindowStart == default || now - bucket.WindowStart > Window)
            {
                bucket.WindowStart = now;
                bucket.Failures = 0;
            }
            bucket.Failures++;
            if (bucket.Failures >= Math.Max(1, max))
            {
                bucket.LockedUntil = now + Lockout;
                bucket.Failures = 0;
                bucket.WindowStart = now;
                _logger.LogWarning(
                    "Blocking sign-in attempts for {Kind} {Key} for {Minutes} minutes after too many failures",
                    kind, key, Lockout.TotalMinutes);
                return true;
            }
            return false;
        }
    }

    private static TimeSpan Remaining(Bucket bucket, DateTimeOffset now)
    {
        lock (bucket)
        {
            return bucket.LockedUntil is { } until && until > now ? until - now : TimeSpan.Zero;
        }
    }

    private static TimeSpan Max(TimeSpan a, TimeSpan b) => a >= b ? a : b;

    private void PruneIfDue(DateTimeOffset now)
    {
        var last = Interlocked.Read(ref _lastPruneTicks);
        if (now.UtcTicks - last < TimeSpan.FromMinutes(10).Ticks
            || Interlocked.CompareExchange(ref _lastPruneTicks, now.UtcTicks, last) != last)
        {
            return;
        }
        foreach (var buckets in new[] { _byAccount, _byAddress })
        {
            foreach (var (key, bucket) in buckets)
            {
                lock (bucket)
                {
                    var expiredLock = bucket.LockedUntil is null || bucket.LockedUntil <= now;
                    if (expiredLock && bucket.Running == 0 && now - bucket.WindowStart > Window)
                    {
                        bucket.Pruned = true;
                        buckets.TryRemove(key, out _);
                    }
                }
            }
        }
    }

    /// <summary>Same normalization the authenticator applies: bare, lower-case account name.</summary>
    public static string NormalizeUsername(string username)
    {
        var bare = username.Trim();
        var slash = bare.LastIndexOf('\\');
        if (slash >= 0)
        {
            bare = bare[(slash + 1)..];
        }
        var at = bare.IndexOf('@');
        if (at >= 0)
        {
            bare = bare[..at];
        }
        return bare.ToLowerInvariant();
    }

    /// <summary>Stable string form of the client address (IPv4-mapped IPv6 folded to IPv4).</summary>
    public static string? NormalizeAddress(IPAddress? address)
    {
        if (address is null)
        {
            return null;
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        return address.ToString();
    }
}
