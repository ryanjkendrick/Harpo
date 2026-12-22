using System.Text;
using Harpo.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Harpo.Security;

public class LocalPasswordOptions
{
    public const int LowestMinimum = 8;

    /// <summary>
    /// The shortest password accepted. 15 is what NIST SP 800-63B-4 asks for when
    /// a password is the only protection; never less than <see cref="LowestMinimum"/>.
    /// </summary>
    public int MinPasswordLength { get; set; } = 15;
}

/// <summary>What a local account's password must be like, how it is stored, and how it is checked.</summary>
public sealed class LocalPasswords
{
    /// <summary>OWASP's figure for PBKDF2 with HMAC-SHA-512, which is what the hasher uses.</summary>
    private const int Iterations = 220_000;

    /// <summary>Long enough for any passphrase; without a limit, someone not signed in could make the server hash megabytes.</summary>
    public const int MaxLength = 256;

    private const string KeyboardRows = "qwertyuiopasdfghjklzxcvbnm";

    private readonly PasswordHasher<Account> _hasher =
        new(Options.Create(new PasswordHasherOptions { IterationCount = Iterations }));
    private readonly CryptoService _crypto;
    private readonly string _decoy;

    public LocalPasswords(CryptoService crypto, IOptions<LocalPasswordOptions> options)
    {
        _crypto = crypto;
        MinLength = Math.Clamp(options.Value.MinPasswordLength, LocalPasswordOptions.LowestMinimum, 64);
        _decoy = Protect(Guid.NewGuid().ToString());
    }

    public int MinLength { get; }

    /// <summary>The stored form: hashed, then encrypted with the master key.</summary>
    public string Protect(string password) =>
        _crypto.Encrypt(_hasher.HashPassword(null!, Normalize(password)));

    /// <summary>
    /// Whether the password is the stored one. With nothing stored it takes just
    /// as long and says no, so that the time gives away nothing about the account.
    /// </summary>
    public bool Verify(string? stored, string password)
    {
        if (password.Length > MaxLength)
        {
            return false;
        }
        var known = _crypto.TryDecrypt(string.IsNullOrEmpty(stored) ? _decoy : stored, out var hash, out _);
        if (!known)
        {
            _crypto.TryDecrypt(_decoy, out hash, out _);
        }
        var matches = _hasher.VerifyHashedPassword(null!, hash, Normalize(password)) != PasswordVerificationResult.Failed;
        return matches && known && !string.IsNullOrEmpty(stored);
    }

    /// <summary>Why a new password is not good enough, or null if it is. No rules about symbols or capitals.</summary>
    public string? Problem(string password, string username)
    {
        if (password.Length < MinLength)
        {
            return $"Use at least {MinLength} characters. Several words in a row are easier to remember than symbols.";
        }
        if (password.Length > MaxLength)
        {
            return $"Use at most {MaxLength} characters.";
        }
        var lower = password.ToLowerInvariant();
        var rest = lower.Replace("harpo", "");
        if (username.Length >= 3)
        {
            rest = rest.Replace(username.ToLowerInvariant(), "");
        }
        return rest.Length < LocalPasswordOptions.LowestMinimum
            || KeyboardRows.Contains(lower) || PasswordStrength.Score(Unit(password)) < 2
                ? "That password is too easy to guess. Avoid common passwords, patterns and your own username."
                : null;
    }

    /// <summary>"passwordpassword" is no harder to guess than "password": the shortest piece that, repeated, makes the whole.</summary>
    private static string Unit(string password)
    {
        for (var length = 1; length <= password.Length / 2; length++)
        {
            var unit = password[..length];
            if (Enumerable.Range(0, password.Length).All(i => password[i] == unit[i % length]))
            {
                return unit;
            }
        }
        return password;
    }

    /// <summary>The same characters can arrive encoded differently from different keyboards and devices.</summary>
    private static string Normalize(string password)
    {
        try
        {
            return password.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            return password; // not valid Unicode: used as it is
        }
    }
}
