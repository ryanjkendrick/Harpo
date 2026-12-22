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

public enum CodeResult
{
    Wrong,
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

    private const string Issuer = "Harpo";
    private const int Period = 30;
    // As for setup codes: nothing that looks like something else.
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int RecoveryCodeLength = 15; // 73 bits: a stolen database does not give them away

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly CryptoService _crypto;
    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly LoginThrottle _throttle;
    private readonly TimeProvider _time;
    private readonly ILogger<SecondFactorService> _logger;

    // Keys shown to someone but not confirmed yet. By session or pending sign-in and
    // never by username: whoever knows only the password must not be shown the key
    // that the person themselves is about to use.
    private readonly ConcurrentDictionary<string, (byte[] Secret, DateTimeOffset Expires)> _setups = new(StringComparer.Ordinal);

    // The latest code used here of each key, as the number of its 30 seconds. By key as
    // well as person: moving to another app takes a code of both within the same 30.
    private readonly ConcurrentDictionary<string, long> _lastUsed = new(StringComparer.Ordinal);

    public SecondFactorService(
        IDbContextFactory<HarpoDbContext> dbFactory, CryptoService crypto, SecondFactorPolicy policy, SessionService sessions,
        AuditService audit, LoginThrottle throttle, TimeProvider time, ILogger<SecondFactorService> logger)
    {
        _dbFactory = dbFactory;
        _crypto = crypto;
        Policy = policy;
        _sessions = sessions;
        _audit = audit;
        _throttle = throttle;
        _time = time;
        _logger = logger;
    }

    public SecondFactorPolicy Policy { get; }

    public static SecondFactorPolicy Resolve(IConfiguration configuration)
    {
        var value = configuration["Auth:SecondFactor"]?.Trim() ?? "";
        return value.Length == 0 ? SecondFactorPolicy.Optional
            : Enum.TryParse<SecondFactorPolicy>(value, ignoreCase: true, out var policy) && !char.IsDigit(value[0]) ? policy
            : throw new InvalidOperationException($"Auth:SecondFactor is '{value}', which Harpo does not know. Use Off, Optional or Required.");
    }

    // ---- signing in ----

    public async Task<bool> HasAsync(string username, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindAsync(db, username, ct) is not null;
    }

    /// <summary>
    /// Checks a code from the app, or a recovery code, and uses it up. Callers hold it
    /// to the limit on failed attempts (<see cref="LoginThrottle.BeginAsync"/>).
    /// </summary>
    public async Task<CodeResult> UseCodeAsync(string username, string code, CancellationToken ct = default)
    {
        username = Normalize(username);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct); // a recovery code must not be used twice at once
        if (await FindAsync(db, username, ct) is not { } row)
        {
            return CodeResult.NotSetUp;
        }
        code = Plain(code);
        if (code.Length == 6)
        {
            if (!_crypto.TryDecrypt(row.EncryptedSecret, out var secret, out _))
            {
                _logger.LogError("The one-time code key of {Username} cannot be decrypted, so no code of theirs is accepted", username);
                return CodeResult.Wrong;
            }
            return Use(username, Convert.FromBase64String(secret), code);
        }
        var hashes = Hashes(row);
        var given = HashOf(username, code);
        if (code.Length != RecoveryCodeLength || !hashes.Remove(given))
        {
            return CodeResult.Wrong;
        }
        row.RecoveryCodeHashes = string.Join('\n', hashes);
        await db.SaveChangesAsync(ct);
        return CodeResult.Recovery;
    }

    /// <summary>
    /// A code counts for its own 30 seconds and the ones on either side, for clocks
    /// that differ a little; then never again, nor does one from before it.
    /// </summary>
    private CodeResult Use(string username, byte[] secret, string code)
    {
        if (Matching(secret, code) is not { } used)
        {
            return CodeResult.Wrong;
        }
        var key = HashOf(username, Convert.ToBase64String(secret));
        while (true)
        {
            if (!_lastUsed.TryGetValue(key, out var last))
            {
                if (_lastUsed.TryAdd(key, used))
                {
                    return CodeResult.Right;
                }
            }
            else if (used <= last)
            {
                return CodeResult.Used;
            }
            else if (_lastUsed.TryUpdate(key, used, last))
            {
                return CodeResult.Right;
            }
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
        switch (Use(username, secret, Plain(code)))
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
        row.RecoveryCodeHashes = string.Join('\n', recovery.Select(c => HashOf(username, Plain(c))));
        (row.SetAtUtc, row.IsDeleted) = (_time.GetUtcNow().UtcDateTime, false);
        await db.SaveChangesAsync(ct);
        _setups.TryRemove(holder, out _);
        return recovery;
    }

    private byte[] SetupSecret(string holder) =>
        _setups.TryGetValue(holder, out var setup) && setup.Expires > _time.GetUtcNow() ? setup.Secret
            : throw new VaultValidationException("This took too long, so there is a new key now. Add it to your app and try again.");

    private static VaultValidationException WrongNewCode() => new(
        "That is not the code. Use the one your app shows now for Harpo. If it keeps failing, check the clock on your phone.", "code");

    /// <summary>During a sign-in, for someone whose password was right and who has no codes yet.</summary>
    internal async Task<IReadOnlyList<string>> ConfirmFirstAsync(string holder, string username, string code, CancellationToken ct)
    {
        var recovery = await ConfirmAsync(holder, username, code, replacing: false, ct);
        await RecordAsync(username, "set up while signing in");
        return recovery;
    }

    /// <summary>The key for someone who is signed in.</summary>
    public CodeSetup BeginSetup(UserContext user) => BeginSetup(HolderOf(user), user.Username);

    /// <summary>
    /// For someone who is signed in. If they have codes already, these are replaced
    /// (another phone), which takes one from the old app or a recovery code.
    /// </summary>
    public async Task<IReadOnlyList<string>> ConfirmSetupAsync(
        UserContext user, string code, string currentCode, string? address, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        RequireOn();
        var replacing = await HasAsync(user.Username, ct);
        if (replacing)
        {
            // First, or a slip here would have used up a recovery code for nothing.
            if (Matching(SetupSecret(HolderOf(user)), Plain(code)) is null)
            {
                throw WrongNewCode();
            }
            await RequireCodeAsync(user, currentCode, address, "currentCode", ct);
        }
        var recovery = await ConfirmAsync(HolderOf(user), user.Username, code, replacing, ct);
        await RecordAsync(user.Username, replacing ? "replaced by another app" : "set up");
        return recovery;
    }

    // ---- afterwards ----

    /// <summary>The caller's own codes; null if they have none.</summary>
    public async Task<SecondFactorSummary?> GetMineAsync(UserContext user, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await FindAsync(db, user.Username, ct) is { } row ? Summary(row) : null;
    }

    /// <summary>Ten new recovery codes; the old ones stop working.</summary>
    public async Task<IReadOnlyList<string>> RenewRecoveryCodesAsync(
        UserContext user, string code, string? address, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await RequireCodeAsync(user, code, address, "code", ct);
        var recovery = NewRecoveryCodes();
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var row = await FindAsync(db, user.Username, ct)
                ?? throw new VaultValidationException("You have no one-time codes any more. Set them up again.");
            row.RecoveryCodeHashes = string.Join('\n', recovery.Select(c => HashOf(row.Username, Plain(c))));
            await db.SaveChangesAsync(ct);
        }
        await RecordAsync(user.Username, "new recovery codes");
        return recovery;
    }

    public async Task TurnOffAsync(UserContext user, string code, string? address, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        if (Policy == SecondFactorPolicy.Required)
        {
            throw new VaultValidationException("Everybody signs in with a code on this site, so yours can only be moved to another app.");
        }
        await RequireCodeAsync(user, code, address, "code", ct);
        await ClearAsync(user.Username, ct);
        await RecordAsync(user.Username, "turned off");
    }

    private async Task RequireCodeAsync(UserContext user, string code, string? address, string field, CancellationToken ct)
    {
        using var attempt = await _throttle.BeginAsync(user.Username, address, ct);
        if (!attempt.Gate.Allowed)
        {
            throw new VaultValidationException(SignInService.TooManyAttempts(attempt.Gate));
        }
        var result = await UseCodeAsync(user.Username, code, ct);
        if (result == CodeResult.Wrong)
        {
            _throttle.RecordFailure(user.Username, address);
        }
        if (Explain(result) is { } problem)
        {
            throw new VaultValidationException(problem, field);
        }
    }

    /// <summary>What to tell the person, or null if the code was accepted.</summary>
    public static string? Explain(CodeResult result) => result switch
    {
        CodeResult.Right or CodeResult.Recovery => null,
        CodeResult.Used => "That code has been used already. Wait for the next one.",
        CodeResult.NotSetUp => "Your one-time codes were removed just now. Start again.",
        _ => "That is not the code. Use the one your app shows now for Harpo, or a recovery code you have not used yet.",
    };

    // ---- site admins ----

    public async Task<List<SecondFactorSummary>> GetAllAsync(UserContext admin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await db.SecondFactors.Where(f => !f.IsDeleted && f.EncryptedSecret != "").OrderBy(f => f.Username).ToListAsync(ct))
            .Select(Summary).ToList();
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
        if (await ClearAsync(username, ct))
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

    private async Task<bool> ClearAsync(string username, CancellationToken ct)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        var cleared = await ClearAsync(db, username, ct);
        await db.SaveChangesAsync(ct);
        return cleared;
    }

    /// <summary>Blanked, not deleted: the row has to tell the other sites. The caller saves. False if there were none.</summary>
    internal static async Task<bool> ClearAsync(HarpoDbContext db, string username, CancellationToken ct)
    {
        if (await FindAsync(db, username, ct) is not { } row)
        {
            return false;
        }
        (row.EncryptedSecret, row.RecoveryCodeHashes) = ("", "");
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

    private static List<string> Hashes(SecondFactor row) =>
        [.. row.RecoveryCodeHashes.Split('\n', StringSplitOptions.RemoveEmptyEntries)];

    private static SecondFactorSummary Summary(SecondFactor row) => new(row.Username, row.SetAtUtc, Hashes(row).Count);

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
