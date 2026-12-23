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

    /// <summary>Along the rows both ways, down the columns, up and down them, and zigzag between two rows.</summary>
    private static readonly string[] KeyboardRuns =
    [
        "1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "poiuytrewq", "lkjhgfdsa", "mnbvcxz",
        "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "zaq1xsw2cde3vfr4bgt5nhy6mju7ki8lo9p0", "1qazxsw23edcvfr45tgbnhy67ujm",
        "qazwsxedcrfvtgbyhnujmikolp", "qazxswedcvfrtgbnhyujm",
        "1q2w3e4r5t6y7u8i9o0p", "q1w2e3r4t5y6u7i8o9p0", "qawsedrftgyhujikolp", "azsxdcfvgbhnjm",
    ];

    private static readonly string[] Predictable =
    [
        .. PasswordStrength.CommonWords, "harpo", "spring", "summer", "autumn", "winter", "january", "february", "march", "april",
        "june", "july", "august", "september", "october", "november", "december", "monday", "friday", "company", "hello", "love",
    ];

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
        return Substance(password, username) < LocalPasswordOptions.LowestMinimum || PasswordStrength.Score(Unit(password)) < 2
            ? "That password is too easy to guess. Avoid common passwords, patterns and your own username."
            : null;
    }

    /// <summary>
    /// How many characters are left once every predictable piece counts for two and a
    /// repeat of one for nothing: well-known passwords, the username, runs like
    /// "3456", "aaaa" and "asdf", and years. Knows the commonest only; it is not a
    /// list of leaked passwords.
    /// </summary>
    internal static int Substance(string password, string username)
    {
        var text = password.ToLowerInvariant();
        var words = Predictable.Append(username.ToLowerInvariant()).Where(w => w.Length >= 3).OrderByDescending(w => w.Length).ToList();
        var seen = new HashSet<string>();
        var count = 0;
        for (var i = 0; i < text.Length;)
        {
            var rest = text.AsSpan(i);
            var length = 0;
            foreach (var word in words)
            {
                if (rest.StartsWith(word, StringComparison.Ordinal))
                {
                    length = word.Length;
                    break;
                }
            }
            length = Math.Max(length, RunLength(rest));
            if (length == 0 && rest.Length >= 4 && (rest.StartsWith("19") || rest.StartsWith("20"))
                && char.IsAsciiDigit(rest[2]) && char.IsAsciiDigit(rest[3]))
            {
                length = 4;
            }
            count += length == 0 ? 1 : seen.Add(text.Substring(i, length)) ? 2 : 0;
            i += Math.Max(length, 1);
        }
        return count;
    }

    /// <summary>The length of the run the text starts with, if it is at least four characters: the same, counting up or down, or along the keyboard.</summary>
    private static int RunLength(ReadOnlySpan<char> text)
    {
        var longest = 1;
        foreach (var step in (ReadOnlySpan<int>)[-1, 0, 1])
        {
            var length = 1;
            while (length < text.Length && text[length] - text[length - 1] == step)
            {
                length++;
            }
            longest = Math.Max(longest, length);
        }
        foreach (var row in KeyboardRuns)
        {
            var length = 0;
            var at = row.IndexOf(text[0]);
            while (at >= 0 && length < text.Length && at + length < row.Length && text[length] == row[at + length])
            {
                length++;
            }
            longest = Math.Max(longest, length);
        }
        return longest >= 4 ? longest : 0;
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
