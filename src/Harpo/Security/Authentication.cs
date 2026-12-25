using System.Security.Claims;

namespace Harpo.Security;

/// <summary>Result of a successful credential check.</summary>
/// <param name="CredentialStamp">For a local account, which version of its password was used; see <see cref="Harpo.Data.UserSession.CredentialStamp"/>.</param>
/// <param name="LinkId">For someone from an OpenID Connect provider, their link; see <see cref="Harpo.Data.UserSession.LinkId"/>.</param>
/// <param name="EncryptedRefreshToken">For the same, if the provider sent one.</param>
/// <param name="DirectoryId">For someone from a directory, <see cref="DirectoryAccount.Id"/>.</param>
public sealed record AuthResult(
    string Username, string DisplayName, bool IsSiteAdmin, string CredentialStamp = "", Guid? LinkId = null, string EncryptedRefreshToken = "",
    string DirectoryId = "");

/// <summary>Thrown when the directory itself is unreachable (as opposed to bad credentials).</summary>
public sealed class AuthenticationUnavailableException : Exception
{
    public AuthenticationUnavailableException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}

/// <summary>What the directory says about an account that already holds a session.</summary>
public enum DirectoryAccountStatus
{
    /// <summary>The account exists and is enabled; <see cref="RevalidationResult.IsSiteAdmin"/> is current.</summary>
    Active,

    /// <summary>The account is disabled, has expired or no longer exists: its sessions end.</summary>
    Disabled,

    /// <summary>
    /// The directory cannot be asked without the user's password (no service
    /// account configured). Nothing is learned; the session lives until it
    /// expires or the user signs out.
    /// </summary>
    Unknown,

    /// <summary>
    /// The directory could not be reached, or refused the service account.
    /// Retried at every sweep; the session survives this for a bounded grace
    /// period (<c>Auth:RevalidateGraceMinutes</c>).
    /// </summary>
    Unavailable,
}

/// <param name="DirectoryId">For an active account of a directory, <see cref="DirectoryAccount.Id"/>.</param>
public sealed record RevalidationResult(DirectoryAccountStatus Status, bool IsSiteAdmin = false, string DirectoryId = "")
{
    public static readonly RevalidationResult Disabled = new(DirectoryAccountStatus.Disabled);
    public static readonly RevalidationResult Unknown = new(DirectoryAccountStatus.Unknown);
    public static readonly RevalidationResult Unavailable = new(DirectoryAccountStatus.Unavailable);

    public static RevalidationResult Active(bool isSiteAdmin, string directoryId = "") => new(DirectoryAccountStatus.Active, isSiteAdmin, directoryId);
}

/// <summary>Checks a name and password. One of three separate jobs, with <see cref="IAccountStatus"/> and <see cref="IDirectory"/>.</summary>
public interface IAuthenticator
{
    /// <summary>Returns null for invalid credentials; throws <see cref="AuthenticationUnavailableException"/> if the backend is down.</summary>
    Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken cancellationToken);
}

/// <summary>
/// Says whether someone who signed in earlier may stay signed in. Apart from
/// <see cref="IAuthenticator"/>, because what checks a password is not always
/// what can answer this later.
/// </summary>
public interface IAccountStatus
{
    /// <summary>
    /// Re-checks an already signed-in account <b>without its password</b>: is it
    /// still enabled, and is it still a site admin? Called by
    /// <see cref="Harpo.Services.SessionService"/> every <c>Auth:RevalidateMinutes</c>.
    /// Directory trouble is reported as <see cref="DirectoryAccountStatus.Unavailable"/>, not thrown.
    /// </summary>
    Task<RevalidationResult> RevalidateAsync(string username, CancellationToken cancellationToken);
}

/// <summary>An account as the directory describes it.</summary>
/// <param name="Username">The lower-cased <c>sAMAccountName</c> (the dev user name in Development mode).</param>
/// <param name="DisplayName">The directory's display name, or the account name when it has none.</param>
/// <param name="Disabled">Whether the account is disabled (AD's ACCOUNTDISABLE flag), or its end date has passed.</param>
/// <param name="Id">
/// What never changes about the account, AD's <c>objectGUID</c>: a username can be given to somebody
/// else after a rename. Empty if the directory does not say, or for a local account.
/// </param>
public sealed record DirectoryAccount(string Username, string DisplayName, bool Disabled, string Id = "");

public enum DirectoryLookupStatus
{
    /// <summary>Exactly one account has that name; see <see cref="DirectoryLookup.Account"/>.</summary>
    Found,

    /// <summary>The directory was asked and has no such account under its search base.</summary>
    NotFound,

    /// <summary>
    /// More than one account answers to the name (possible only when the search
    /// base spans several domains). Nothing is assumed about which was meant.
    /// </summary>
    Ambiguous,

    /// <summary>
    /// The directory cannot be asked: no service account is configured, or the
    /// server could not be reached or refused the service account. Nothing was learned.
    /// </summary>
    Unavailable,
}

public sealed record DirectoryLookup(DirectoryLookupStatus Status, DirectoryAccount? Account = null)
{
    public static readonly DirectoryLookup NotFound = new(DirectoryLookupStatus.NotFound);
    public static readonly DirectoryLookup Ambiguous = new(DirectoryLookupStatus.Ambiguous);
    public static readonly DirectoryLookup Unavailable = new(DirectoryLookupStatus.Unavailable);

    public static DirectoryLookup Found(DirectoryAccount account) => new(DirectoryLookupStatus.Found, account);
}

/// <summary>
/// Suggestions for a search term. <see cref="Available"/> is false when the
/// directory could not be asked at all, so "no matches" and "could not look"
/// are never confused.
/// </summary>
public sealed record DirectorySearchResult(bool Available, IReadOnlyList<DirectoryAccount> Accounts)
{
    public static readonly DirectorySearchResult Unavailable = new(false, []);
}

/// <summary>
/// Read-only questions about accounts other than the signed-in user's, asked
/// without any user's password — what group admins need to add the right
/// person. Both authenticators implement it: LDAP through the optional service
/// account (Unavailable without one), Development mode from its user list.
/// Directory trouble is reported as Unavailable, never thrown.
/// </summary>
public interface IDirectory
{
    /// <summary>The account whose <c>sAMAccountName</c> is exactly <paramref name="username"/> (case-insensitive).</summary>
    Task<DirectoryLookup> LookupAccountAsync(string username, CancellationToken cancellationToken);

    /// <summary>
    /// Up to <paramref name="limit"/> accounts whose <c>sAMAccountName</c> starts
    /// with <paramref name="term"/> or whose display name contains it, case-insensitively,
    /// ordered by account name.
    /// </summary>
    Task<DirectorySearchResult> SearchAccountsAsync(string term, int limit, CancellationToken cancellationToken);
}

/// <summary>
/// For a site where everybody comes from an OpenID Connect provider: no password lets anybody
/// in, and there is no directory to ask. The provider is asked about sessions, not usernames
/// (see <see cref="IProviderSessions"/>).
/// </summary>
public sealed class NoPasswords : IAuthenticator, IAccountStatus, IDirectory
{
    public Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken cancellationToken) =>
        Task.FromResult<AuthResult?>(null);

    public Task<RevalidationResult> RevalidateAsync(string username, CancellationToken cancellationToken) =>
        Task.FromResult(RevalidationResult.Disabled);

    public Task<DirectoryLookup> LookupAccountAsync(string username, CancellationToken cancellationToken) =>
        Task.FromResult(DirectoryLookup.Unavailable);

    public Task<DirectorySearchResult> SearchAccountsAsync(string term, int limit, CancellationToken cancellationToken) =>
        Task.FromResult(DirectorySearchResult.Unavailable);
}

public static class HarpoClaims
{
    public const string DisplayName = "harpo:displayname";
    public const string SiteAdminRole = "HarpoSiteAdmin";

    /// <summary>
    /// Id of the server-side session (a <see cref="Harpo.Data.UserSession"/> row)
    /// the sign-in created. The cookie is honoured only while that row exists;
    /// see <see cref="Harpo.Services.SessionService"/>.
    /// </summary>
    public const string SessionId = "harpo:sid";

    /// <summary>
    /// The username as it was typed. A directory may not accept a password for the
    /// bare account name, so asking for it again later takes the same form.
    /// </summary>
    public const string TypedName = "harpo:typed";

    /// <summary>For someone from an OpenID Connect provider, their link; see <see cref="Harpo.Data.UserSession.LinkId"/>.</summary>
    public const string LinkId = "harpo:link";

    public static ClaimsPrincipal CreatePrincipal(AuthResult result, string sessionId, string typedName = "")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, result.Username),
            new(ClaimTypes.Name, result.Username),
            new(DisplayName, result.DisplayName),
            new(SessionId, sessionId),
            new(TypedName, typedName.Length > 0 ? typedName : result.Username),
        };
        if (result.IsSiteAdmin)
        {
            claims.Add(new Claim(ClaimTypes.Role, SiteAdminRole));
        }
        if (result.LinkId is { } link)
        {
            claims.Add(new Claim(LinkId, link.ToString("N")));
        }
        var identity = new ClaimsIdentity(claims, authenticationType: "Harpo");
        return new ClaimsPrincipal(identity);
    }
}
