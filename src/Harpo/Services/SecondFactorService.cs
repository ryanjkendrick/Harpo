using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Harpo.Data;
using Harpo.Security;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Services;

/// <summary>Whether people sign in with a one-time code as well as their password, from <c>Auth:SecondFactor</c>.</summary>
public enum SecondFactorPolicy
{
    /// <summary>Nobody is asked for a code on this site, not even those who have set them up.</summary>
    Off,

    /// <summary>Those who have set codes up are asked for one. Site admins who have not are reminded.</summary>
    Optional,

    /// <summary>Everybody is asked for one, and sets them up at their next sign-in if they have not yet.</summary>
    Required,
}

/// <summary>What someone needs to set up their authenticator app.</summary>
/// <param name="Key">To type in, in groups of four.</param>
/// <param name="Modules">The same as a QR code; null if the username is too long for one.</param>
public sealed record CodeSetup(string Key, string Uri, bool[,]? Modules);

/// <summary>Someone's one-time codes, as they and site admins see them.</summary>
public sealed record SecondFactorSummary(string Username, DateTime SetAtUtc, int RecoveryCodesLeft);

/// <summary>What came of a code. <see cref="Wait"/>: how long none is accepted, if this or an earlier wrong one led to that.</summary>
public readonly record struct CodeCheck(CodeResult Result, TimeSpan Wait = default)
{
    /// <summary>What this attempt set off: <paramref name="blocks"/> of the sign-in, and perhaps one of codes.</summary>
    internal IReadOnlyList<LoginBlock> And(IReadOnlyList<LoginBlock> blocks) =>
        Wait > TimeSpan.Zero ? [.. blocks, new LoginBlock(LoginBlock.Codes, Wait)] : blocks;

    /// <summary>What to tell the person, or null if the code was accepted.</summary>
    public string? Problem => Result switch
    {
        CodeResult.Right or CodeResult.Recovery => null,
        CodeResult.Used => "That code has been used already. Wait for the next one.",
        CodeResult.NotSetUp => "Your one-time codes were removed just now. Start again.",
        CodeResult.Blocked => $"Too many wrong codes. Try again in about {SignInService.FormatWait(Wait)}, or use a recovery code.",
        _ => "That is not the code. Use the one your app shows now for Harpo, or a recovery code you have not used yet.",
    };
}

public enum CodeResult
{
    Wrong,
    /// <summary>Not looked at: there were too many wrong ones. Recovery codes are still accepted.</summary>
    Blocked,
    /// <summary>Right, but used already.</summary>
    Used,
    Right,
    /// <summary>One of the recovery codes; it is used up now.</summary>
    Recovery,
    /// <summary>There are no codes for this person (any more).</summary>
    NotSetUp,
}

/// <summary>
/// One-time codes from an authenticator app (RFC 6238), and the recovery codes for
/// when the phone is gone. They belong to a username, so they work alike for local
/// accounts and people from the directory. See docs/local-accounts-design.md.
/// </summary>
public sealed class SecondFactorService
{
    public const int RecoveryCodeCount = 10;
    public static readonly TimeSpan SetupLifetime = TimeSpan.FromMinutes(15);

    /// <summary>How long after they were made the recovery codes are shown again to the same browser, if it asks.</summary>
    public static readonly TimeSpan ShownAgainFor = TimeSpan.FromMinutes(5);

    // Wrong codes of one key before none is accepted for a while. That while doubles with
    // every further wrong one, and only a right code starts the count again: whoever knows
    // the password gets 24 guesses a day, each with a chance of three in a million.
    private const int MaxWrong = 5;
    private static readonly TimeSpan FirstWait = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LongestWait = TimeSpan.FromHours(1);

    private const string Issuer = "Harpo";
    private const int Period = 30;
    // As for setup codes: nothing that looks like something else.
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int RecoveryCodeLength = 15; // 73 bits: a stolen database does not give them away

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly CryptoService _crypto;
    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly SignInAudit _signInAudit;
    private readonly LoginThrottle _throttle;
    private readonly IAuthenticator _authenticator;
    private readonly TimeProvider _time;
    private readonly ILogger<SecondFactorService> _logger;

    // Keys shown to someone but not confirmed yet. By session or pending sign-in and
    // never by username: whoever knows only the password must not be shown the key
    // that the person themselves is about to use.
    private readonly ConcurrentDictionary<string, (byte[] Secret, DateTimeOffset Expires)> _setups = new(StringComparer.Ordinal);

    // What codes of each key were given here. By key as well as person: moving to another
    // app takes a code of both within the same 30 seconds. Under its own lock.
    private readonly Dictionary<string, KeyUse> _uses = new(StringComparer.Ordinal);

    private sealed class KeyUse
    {
        public long LastUsed; // the latest code, as the number of its 30 seconds
        public int Wrong;
        public DateTimeOffset BlockedUntil;
    }

    // Recovery codes just made, by session: a double click or a reload must not lose them.
    private readonly ConcurrentDictionary<string, (string Request, IReadOnlyList<string> Codes, DateTimeOffset Expires)> _fresh =
        new(StringComparer.Ordinal);

    // One request of a session at a time, or the second of a double click would not find what the first did.
    private readonly SemaphoreSlim[] _turns = [.. Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1))];

    public SecondFactorService(
        IDbContextFactory<HarpoDbContext> dbFactory, CryptoService crypto, SecondFactorPolicy policy, SessionService sessions,
        AuditService audit, SignInAudit signInAudit, LoginThrottle throttle, IAuthenticator authenticator, TimeProvider time,
        ILogger<SecondFactorService> logger)
    {
        _dbFactory = dbFactory;
        _crypto = crypto;
        Policy = policy;
        _sessions = sessions;
        _audit = audit;
        _signInAudit = signInAudit;
        _throttle = throttle;
        _authenticator = authenticator;
        _time = time;
        _logger = logger;
    }

    public SecondFactorPolicy Policy { get; }

    public static SecondFactorPolicy Resolve(IConfiguration configuration)
    {
        var value = configuration["Auth:SecondFactor"]?.Trim() ?? "";
        return value.Length == 0 ? SecondFactorPolicy.Optional
            : Enum.GetNames<SecondFactorPolicy>().FirstOrDefault(n => n.Equals(value, StringComparison.OrdinalIgnoreCase)) is { } name
                ? Enum.Parse<SecondFactorPolicy>(name)
            : throw new InvalidOperationException($"Auth:SecondFactor is '{value}', which Harpo does not know. Use Off, Optional or Required.");
    }

    // ---- signing in ----

    public async Task<bool> HasAsync(string username, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindAsync(db, username, ct) is not null;
    }

    /// <summary>
    /// Checks a code from the app, or a recovery code, and uses it up. Wrong codes are
    /// limited here, whatever else limits the caller: changing the password clears the
    /// count of failed sign-ins, and a site may have switched that limit off.
    /// </summary>
    public async Task<CodeCheck> UseCodeAsync(string username, string code, CancellationToken ct = default)
    {
        username = Normalize(username);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct); // a recovery code must not be used twice at once
        if (await FindAsync(db, username, ct) is not { } row)
        {
            return new(CodeResult.NotSetUp);
        }
        code = Plain(code);
        var readable = _crypto.TryDecrypt(row.EncryptedSecret, out var secret, out _);
        if (code.Length != RecoveryCodeLength)
        {
            if (!readable)
            {
                _logger.LogError("The one-time code key of {Username} cannot be decrypted, so no code of theirs is accepted", username);
                return new(CodeResult.Wrong);
            }
            return Use(username, Convert.FromBase64String(secret), code, guessable: true);
        }
        // Too long to be guessed, so never blocked: whoever tries codes with a stolen
        // password must not be able to keep the person themselves out.
        var given = HashOf(username, code);
        var used = UsedId(username, given);
        if (!(await HashesAsync(db, row, ct)).Contains(given) || await db.UsedRecoveryCodes.AnyAsync(u => u.Id == used, ct))
        {
            return new(CodeResult.Wrong);
        }
        db.UsedRecoveryCodes.Add(new UsedRecoveryCode { Id = used, Username = username });
        await db.SaveChangesAsync(ct);
        if (readable)
        {
            lock (_uses)
            {
                if (_uses.TryGetValue(KeyOf(username, Convert.FromBase64String(secret)), out var use))
                {
                    (use.Wrong, use.BlockedUntil) = (0, default);
                }
            }
        }
        return new(CodeResult.Recovery);
    }

    private static string KeyOf(string username, byte[] secret) => HashOf(username, Convert.ToBase64String(secret));

    private static Guid UsedId(string username, string hash) => DeterministicGuid.For("used-recovery-code", username, hash);

    /// <summary>
    /// A code counts for its own 30 seconds and the ones on either side, for clocks
    /// that differ a little; then never again, nor does one from before it.
    /// </summary>
    /// <param name="guessable">Whether wrong ones count; not while setting up, where the key is on the same page.</param>
    private CodeCheck Use(string username, byte[] secret, string code, bool guessable)
    {
        var now = _time.GetUtcNow();
        lock (_uses)
        {
            var key = KeyOf(username, secret);
            if (!_uses.TryGetValue(key, out var use))
            {
                _uses[key] = use = new KeyUse();
            }
            if (use.BlockedUntil > now)
            {
                return new(CodeResult.Blocked, use.BlockedUntil - now);
            }
            if (Matching(secret, code) is not { } step)
            {
                if (!guessable || ++use.Wrong < MaxWrong)
                {
                    return new(CodeResult.Wrong);
                }
                var wait = FirstWait * Math.Pow(2, Math.Min(use.Wrong - MaxWrong, 10));
                wait = wait < LongestWait ? wait : LongestWait;
                use.BlockedUntil = now + wait;
                return new(CodeResult.Wrong, wait);
            }
            if (step <= use.LastUsed)
            {
                return new(CodeResult.Used);
            }
            (use.LastUsed, use.Wrong) = (step, 0);
            return new(CodeResult.Right);
        }
    }

    /// <summary>Which 30 seconds the code belongs to; null if it is not one that counts now.</summary>
    private long? Matching(byte[] secret, string code)
    {
        var parameters = new TotpParameters(secret, 6, Period, "SHA1");
        var now = _time.GetUtcNow().ToUnixTimeSeconds() / Period;
        long? matching = null;
        for (var step = now - 1; step <= now + 1; step++)
        {
            var right = Totp.Generate(parameters, DateTimeOffset.FromUnixTimeSeconds(step * Period));
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(right), Encoding.UTF8.GetBytes(code)))
            {
                matching = step;
            }
        }
        return matching;
    }

    // ---- setting up ----

    /// <summary>
    /// The key to put in the app. Nothing is stored until a code from it is given to
    /// <see cref="ConfirmSetupAsync"/>. The same <paramref name="holder"/>, a session or
    /// pending sign-in, gets the same key again, so reloading the page changes nothing.
    /// </summary>
    public CodeSetup BeginSetup(string holder, string username)
    {
        username = Normalize(username);
        var now = _time.GetUtcNow();
        foreach (var (key, value) in _setups)
        {
            if (value.Expires <= now)
            {
                _setups.TryRemove(key, out _);
            }
        }
        var secret = _setups.GetOrAdd(holder, _ => (RandomNumberGenerator.GetBytes(20), now + SetupLifetime)).Secret;
        var text = Totp.Base32Encode(secret);
        var uri = $"otpauth://totp/{Issuer}:{Uri.EscapeDataString(username)}?secret={text}&issuer={Issuer}";
        return new CodeSetup(string.Join(' ', text.Chunk(4).Select(c => new string(c))), uri, QrCode.Encode(uri));
    }

    /// <summary>
    /// Turns codes on once the app has shown a right one, and returns the recovery codes,
    /// which are shown now and never again. <paramref name="replacing"/>: the person has
    /// just proved that they hold the codes they have now.
    /// </summary>
    private async Task<IReadOnlyList<string>> ConfirmAsync(
        string holder, string username, string code, bool replacing, CancellationToken ct)
    {
        username = Normalize(username);
        var secret = SetupSecret(holder);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        var row = await db.SecondFactors.SingleOrDefaultAsync(f => f.Id == IdOf(username), ct);
        if (IsOn(row) && !replacing)
        {
            // Set up meanwhile, perhaps by the person themselves on another device.
            throw new VaultValidationException("One-time codes have been set up already. Sign in again.");
        }
        switch (Use(username, secret, Plain(code), guessable: false).Result)
        {
            case CodeResult.Right:
                break;
            case CodeResult.Used:
                throw new VaultValidationException("That code has been used already. Wait for the next one.", "code");
            default:
                throw WrongNewCode();
        }
        if (row is null)
        {
            db.SecondFactors.Add(row = new SecondFactor { Id = IdOf(username), Username = username });
        }
        var recovery = NewRecoveryCodes();
        row.EncryptedSecret = _crypto.Encrypt(Convert.ToBase64String(secret));
        (row.KeyId, row.SetAtUtc, row.IsDeleted) = (Guid.NewGuid(), _time.GetUtcNow().UtcDateTime, false);
        await SetRecoveryCodesAsync(db, row, recovery, ct);
        await db.SaveChangesAsync(ct);
        _setups.TryRemove(holder, out _);
        return recovery;
    }

    private byte[] SetupSecret(string holder) =>
        _setups.TryGetValue(holder, out var setup) && setup.Expires > _time.GetUtcNow() ? setup.Secret
            : throw new VaultValidationException("This took too long, so there is a new key now. Add it to your app and try again.");

    private static VaultValidationException WrongNewCode() => new(
        "That is not the code. Use the one your app shows now for Harpo. If it keeps failing, check the clock on your phone.", "code");

    /// <summary>
    /// During a sign-in, for someone whose password was right and who has no codes yet.
    /// Once this returns the codes are on, so the caller first keeps the recovery codes
    /// where a second click finds them, and then calls <see cref="FirstConfirmedAsync"/>.
    /// </summary>
    internal Task<IReadOnlyList<string>> ConfirmFirstAsync(string holder, string username, string code) =>
        ConfirmAsync(holder, username, code, replacing: false, CancellationToken.None);

    internal async Task FirstConfirmedAsync(string username)
    {
        await _sessions.EndAllForUserAsync(username); // opened with the password alone
        await RecordAsync(username, "set up while signing in");
    }

    /// <summary>The key for someone who is signed in.</summary>
    public CodeSetup BeginSetup(UserContext user) => BeginSetup(HolderOf(user), user.Username);

    /// <summary>
    /// For someone who is signed in. <paramref name="proof"/> is their password, or if they
    /// have codes already, which are replaced (another phone), one from the old app or a
    /// recovery code: an unlocked computer is not enough to put one's own phone on somebody's
    /// account. Their other sessions on this site end.
    /// </summary>
    public Task<IReadOnlyList<string>> ConfirmSetupAsync(
        UserContext user, string code, string proof, string? address, CancellationToken ct = default)
    {
        var replacing = false;
        return OnceAsync(user, "set-up", code, async () =>
        {
            RequireOn();
            if (user.LinkId is not null)
            {
                // Nor is that harmless: codes under a name say that somebody with a password has it (see SignInLinkService).
                throw new VaultValidationException("You sign in with single sign-on, so Harpo asks you for no codes.");
            }
            replacing = await HasAsync(user.Username, ct);
            // First, or a slip here would have used up a recovery code for nothing.
            if (Matching(SetupSecret(HolderOf(user)), Plain(code)) is null)
            {
                throw WrongNewCode();
            }
            await (replacing ? RequireCodeAsync(user, proof, address, "proof", ct) : RequirePasswordAsync(user, proof, address, ct));
            return await ConfirmAsync(HolderOf(user), user.Username, code, replacing, CancellationToken.None);
        }, async () =>
        {
            await _sessions.EndOthersAsync(user);
            await RecordAsync(user.Username, replacing ? "replaced by another app" : "set up");
        }, ct);
    }

    /// <summary>
    /// Makes recovery codes once for each request, however often it arrives: the browser
    /// shows only the answer to the second click of a double click.
    /// </summary>
    /// <param name="then">What follows once they are made. If it fails, the codes can still be shown.</param>
    private async Task<IReadOnlyList<string>> OnceAsync(
        UserContext user, string action, string code, Func<Task<IReadOnlyList<string>>> make, Func<Task> then, CancellationToken ct)
    {
        await _sessions.RequireLiveAsync(user, ct);
        var holder = HolderOf(user);
        var turn = _turns[(uint)holder.GetHashCode() % _turns.Length];
        await turn.WaitAsync(ct);
        try
        {
            if (await FindFreshAsync(user, action, code, ct) is { } made)
            {
                return made;
            }
            var codes = await make();
            _fresh[holder] = (Request(action, code), codes, _time.GetUtcNow() + ShownAgainFor);
            await then();
            return codes;
        }
        finally
        {
            turn.Release();
        }
    }

    /// <summary>
    /// The recovery codes this session made in the last minutes; null if there are none,
    /// or none made by this <paramref name="action"/> with this <paramref name="code"/>.
    /// </summary>
    public async Task<IReadOnlyList<string>?> FindFreshAsync(
        UserContext user, string? action = null, string code = "", CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        foreach (var (key, value) in _fresh)
        {
            if (value.Expires <= _time.GetUtcNow())
            {
                _fresh.TryRemove(key, out _);
            }
        }
        return _fresh.TryGetValue(HolderOf(user), out var fresh) && (action is null || fresh.Request == Request(action, code)) ? fresh.Codes : null;
    }

    /// <summary>The person has saved them.</summary>
    public void ForgetFresh(UserContext user) => _fresh.TryRemove(HolderOf(user), out _);

    private static string Request(string action, string code) => $"{action} {Plain(code)}";

    // ---- afterwards ----

    /// <summary>The caller's own codes; null if they have none.</summary>
    public async Task<SecondFactorSummary?> GetMineAsync(UserContext user, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindAsync(db, user.Username, ct) is { } row ? (await SummariesAsync(db, [row], ct))[0] : null;
    }

    /// <summary>The times a site admin removed the caller's codes, newest first.</summary>
    public async Task<List<CodeRemoval>> GetRemovalsAsync(UserContext user, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.CodeRemovals.AsNoTracking().Where(r => r.Username == user.Username && !r.IsDeleted)
            .OrderByDescending(r => r.RemovedAtUtc).ToListAsync(ct);
    }

    /// <summary>Marks as read the removals the person was shown, and no others. Their account page goes on listing them.</summary>
    public async Task DismissRemovalsAsync(UserContext user, IReadOnlyCollection<Guid> shown, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        foreach (var removal in await db.CodeRemovals.Where(r => r.Username == user.Username && !r.Seen && shown.Contains(r.Id)).ToListAsync(ct))
        {
            removal.Seen = true;
        }
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Ten new recovery codes; the old ones stop working.</summary>
    public Task<IReadOnlyList<string>> RenewRecoveryCodesAsync(
        UserContext user, string code, string? address, CancellationToken ct = default) =>
        OnceAsync(user, "renew", code, async () =>
        {
            await RequireCodeAsync(user, code, address, "code", ct);
            // The code is used up now, so a closed connection changes nothing any more.
            var recovery = NewRecoveryCodes();
            await using var db = await _dbFactory.CreateDbContextAsync(CancellationToken.None);
            using var gate = await db.BeginExclusiveWriteAsync(CancellationToken.None);
            var row = await FindAsync(db, user.Username, CancellationToken.None)
                ?? throw new VaultValidationException("You have no one-time codes any more. Set them up again.");
            await SetRecoveryCodesAsync(db, row, recovery, CancellationToken.None);
            await db.SaveChangesAsync(CancellationToken.None);
            return recovery;
        }, () => RecordAsync(user.Username, "new recovery codes"), ct);

    public async Task TurnOffAsync(UserContext user, string code, string? address, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        if (Policy == SecondFactorPolicy.Required)
        {
            throw new VaultValidationException("Everyone signs in with a code on this site, so yours can only be moved to another app.");
        }
        await RequireCodeAsync(user, code, address, "code", ct);
        await ClearAsync(user.Username, "", CancellationToken.None);
        await RecordAsync(user.Username, "turned off");
    }

    private async Task RequireCodeAsync(UserContext user, string code, string? address, string field, CancellationToken ct)
    {
        using var attempt = await _throttle.BeginAsync(user.Username, address, ct);
        if (!attempt.Gate.Allowed)
        {
            throw new VaultValidationException(SignInService.TooManyAttempts(attempt.Gate));
        }
        var check = await UseCodeAsync(user.Username, code, ct);
        if (check.Result == CodeResult.Wrong)
        {
            // Somebody at an unlocked computer, perhaps: as worth knowing as at the sign-in page.
            var blocks = _throttle.RecordFailure(user.Username, address);
            await _signInAudit.WrongOnAccountPageAsync(
                user.Username, AuditActions.SecondFactor, "wrong code when changing one-time codes", address, check.And(blocks));
        }
        if (check.Problem is { } problem)
        {
            throw new VaultValidationException(problem, field);
        }
    }

    private async Task RequirePasswordAsync(UserContext user, string password, string? address, CancellationToken ct)
    {
        using var attempt = await _throttle.BeginAsync(user.Username, address, ct);
        if (!attempt.Gate.Allowed)
        {
            throw new VaultValidationException(SignInService.TooManyAttempts(attempt.Gate));
        }
        AuthResult? result;
        try
        {
            result = await _authenticator.AuthenticateAsync(user.TypedName, password, ct);
        }
        catch (AuthenticationUnavailableException ex)
        {
            throw new VaultValidationException(ex.Message);
        }
        if (result?.Username.Equals(user.Username, StringComparison.OrdinalIgnoreCase) != true)
        {
            await _signInAudit.WrongOnAccountPageAsync(user.Username, AuditActions.SecondFactor, "wrong password when setting up one-time codes",
                address, _throttle.RecordFailure(user.Username, address));
            throw new VaultValidationException("That is not your password.", "proof");
        }
    }

    // ---- site admins ----

    public async Task<List<SecondFactorSummary>> GetAllAsync(UserContext admin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await SummariesAsync(
            db, await db.SecondFactors.Where(f => !f.IsDeleted && f.EncryptedSecret != "").OrderBy(f => f.Username).ToListAsync(ct), ct);
    }

    /// <summary>For someone who has lost both phone and recovery codes. Their password is all they need until they set codes up again.</summary>
    public async Task RemoveAsync(UserContext admin, string username, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        username = Normalize(username);
        if (username == admin.Username)
        {
            // Or an unlocked computer would be enough to get rid of them.
            throw new VaultValidationException("Turn off your own codes on your account page. That takes a code, or a recovery code.");
        }
        if (await ClearAsync(username, admin.Username, ct))
        {
            await _audit.RecordAsync(admin, AuditActions.SecondFactor, username, "removed by a site admin");
        }
    }

    /// <summary>How many people have codes; for a warning at the start where nobody is asked for them.</summary>
    internal async Task<int> CountAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.SecondFactors.CountAsync(f => !f.IsDeleted && f.EncryptedSecret != "", ct);
    }

    // ---- shared steps ----

    private async Task<bool> ClearAsync(string username, string removedBy, CancellationToken ct)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        var cleared = await ClearAsync(db, username, removedBy, _time.GetUtcNow().UtcDateTime, ct);
        await db.SaveChangesAsync(ct);
        return cleared;
    }

    /// <summary>Blanked, not deleted: the row has to tell the other sites. The caller saves. False if there were none.</summary>
    internal static async Task<bool> ClearAsync(
        HarpoDbContext db, string username, string removedBy, DateTime now, CancellationToken ct)
    {
        if (await FindAsync(db, username, ct) is not { } row)
        {
            return false;
        }
        row.EncryptedSecret = "";
        if (removedBy.Length > 0)
        {
            db.CodeRemovals.Add(new CodeRemoval { Id = Guid.NewGuid(), Username = row.Username, RemovedBy = removedBy, RemovedAtUtc = now });
        }
        return true;
    }

    internal static async Task<SecondFactor?> FindAsync(HarpoDbContext db, string username, CancellationToken ct)
    {
        var id = IdOf(Normalize(username));
        var row = await db.SecondFactors.SingleOrDefaultAsync(f => f.Id == id, ct);
        return IsOn(row) ? row : null;
    }

    private static bool IsOn(SecondFactor? row) => row is { IsDeleted: false, EncryptedSecret.Length: > 0 };

    private static Guid IdOf(string username) => DeterministicGuid.For("second-factor", username);

    private static string Normalize(string username) => username.Trim().ToLowerInvariant();

    private static string HolderOf(UserContext user) => $"session {user.SessionId ?? user.Username}";

    private static Guid SetIdOf(SecondFactor row) => DeterministicGuid.For("recovery-codes", row.KeyId.ToString("N"));

    private static async Task<string[]> HashesAsync(HarpoDbContext db, SecondFactor row, CancellationToken ct)
    {
        var id = SetIdOf(row);
        return Lines(await db.RecoveryCodeSets.Where(s => s.Id == id).Select(s => s.Hashes).SingleOrDefaultAsync(ct));
    }

    private static string[] Lines(string? hashes) => (hashes ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>The caller saves.</summary>
    private static async Task SetRecoveryCodesAsync(HarpoDbContext db, SecondFactor row, List<string> codes, CancellationToken ct)
    {
        var id = SetIdOf(row);
        if (await db.RecoveryCodeSets.SingleOrDefaultAsync(s => s.Id == id, ct) is not { } set)
        {
            db.RecoveryCodeSets.Add(set = new RecoveryCodeSet { Id = id, Username = row.Username });
        }
        set.Hashes = string.Join('\n', codes.Select(c => HashOf(row.Username, Plain(c))));
    }

    private static async Task<List<SecondFactorSummary>> SummariesAsync(HarpoDbContext db, List<SecondFactor> rows, CancellationToken ct)
    {
        // For one person their own; for a list everybody's, a few dozen for each person at most.
        var username = rows.Count == 1 ? rows[0].Username : null;
        var used = (await db.UsedRecoveryCodes.Where(u => username == null || u.Username == username).Select(u => u.Id).ToListAsync(ct)).ToHashSet();
        var sets = await db.RecoveryCodeSets.Where(s => username == null || s.Username == username).ToDictionaryAsync(s => s.Id, s => s.Hashes, ct);
        return rows.Select(row => new SecondFactorSummary(row.Username, row.SetAtUtc,
            Lines(sets.GetValueOrDefault(SetIdOf(row))).Count(h => !used.Contains(UsedId(row.Username, h))))).ToList();
    }

    private static List<string> NewRecoveryCodes() => Enumerable.Range(0, RecoveryCodeCount)
        .Select(_ => string.Join('-', RandomNumberGenerator.GetString(Alphabet, RecoveryCodeLength).Chunk(5).Select(c => new string(c))))
        .ToList();

    private static string HashOf(string username, string plainCode) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{username}\n{plainCode}")));

    private static string Plain(string code) =>
        new(code.Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

    private Task RecordAsync(string username, string detail) =>
        _audit.RecordAsync(new UserContext(username, username, false), AuditActions.SecondFactor, username, detail);

    private void RequireOn()
    {
        if (Policy == SecondFactorPolicy.Off)
        {
            throw new VaultValidationException("One-time codes are switched off on this site.");
        }
    }

    private async Task RequireAdminAsync(UserContext admin, CancellationToken ct)
    {
        if (!admin.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can manage one-time codes.");
        }
        await _sessions.RequireLiveAsync(admin, ct);
    }
}
