using System.Text.RegularExpressions;
using Harpo.Data;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Security;

/// <summary>
/// A local account with the rows that belong to it. <see cref="Clashes"/>: another live
/// account has the same name, or someone from an OpenID Connect provider does.
/// </summary>
public sealed record LocalAccount(Account Account, AccountState? State, AccountPassword? Password, bool Clashes)
{
    /// <summary>
    /// Blocked while two accounts share the name, or an account and someone from an
    /// OpenID Connect provider. They may be two people, made on two sites before those
    /// synced, so neither is taken for the right one.
    /// </summary>
    public bool CanSignIn => !Clashes && State?.IsDisabled != true && !string.IsNullOrEmpty(Password?.EncryptedHash);

    /// <summary>Which version of the password a session was opened with; see <see cref="UserSession.CredentialStamp"/>.</summary>
    public string Stamp => Password is null ? "" : StampOf(Password);

    public static string StampOf(AccountPassword password) => $"{password.OriginSiteId}:{password.OriginSeq}";
}

/// <summary>Signs people in with the accounts Harpo keeps itself (see docs/local-accounts-design.md).</summary>
public sealed partial class LocalAuthenticator : IAuthenticator, IAccountStatus, IDirectory
{
    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly LocalPasswords _passwords;

    public LocalAuthenticator(IDbContextFactory<HarpoDbContext> dbFactory, LocalPasswords passwords)
    {
        _dbFactory = dbFactory;
        _passwords = passwords;
    }

    // No @ and no \: with a directory switched on, those already mean one of its accounts.
    [GeneratedRegex(@"^[a-z0-9][a-z0-9._\-]{0,63}\z")]
    private static partial Regex ValidUsername();

    public static bool IsValidUsername(string username) => ValidUsername().IsMatch(username);

    public static string Normalize(string username) => username.Trim().ToLowerInvariant();

    /// <summary>The live accounts of these names (all of them, if null), clashes marked.</summary>
    internal static async Task<List<LocalAccount>> LoadAsync(
        HarpoDbContext db, IReadOnlyCollection<string>? usernames, CancellationToken ct)
    {
        var accounts = await db.Accounts
            .Where(a => !a.IsDeleted && (usernames == null || usernames.Contains(a.Username)))
            .OrderBy(a => a.Username).ThenBy(a => a.CreatedAtUtc).ThenBy(a => a.Id)
            .ToListAsync(ct);
        var ids = accounts.Select(a => a.Id).ToList();
        var states = await db.AccountStates.Where(s => usernames == null || ids.Contains(s.Id)).ToDictionaryAsync(s => s.Id, ct);
        var passwords = await db.AccountPasswords.Where(p => usernames == null || ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, ct);
        var names = accounts.CountBy(a => a.Username).ToDictionary();
        var held = names.Keys.ToList();
        var linked = held.Count == 0 ? []
            : await db.LiveSignInLinks.Where(l => held.Contains(l.Username)).Select(l => l.Username).ToListAsync(ct);
        return accounts
            .Select(a => new LocalAccount(a, states.GetValueOrDefault(a.Id), passwords.GetValueOrDefault(a.Id),
                names[a.Username] > 1 || linked.Contains(a.Username)))
            .ToList();
    }

    /// <summary>The account of that name; if several share it, one of them, marked as clashing.</summary>
    public async Task<LocalAccount?> FindAsync(string username, CancellationToken ct)
    {
        var normalized = Normalize(username);
        if (!IsValidUsername(normalized))
        {
            return null;
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await LoadAsync(db, [normalized], ct)).FirstOrDefault();
    }

    public async Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken cancellationToken)
    {
        var found = await FindAsync(username, cancellationToken);
        var usable = found is { CanSignIn: true } ? found : null;
        // Always one hash, whether or not there is an account to check.
        return _passwords.Verify(usable?.Password!.EncryptedHash, password) && usable is not null
            ? new AuthResult(usable.Account.Username, usable.Account.DisplayName, usable.Account.IsSiteAdmin, usable.Stamp)
            : null;
    }

    public async Task<RevalidationResult> RevalidateAsync(string username, CancellationToken cancellationToken) =>
        await FindAsync(username, cancellationToken) is { CanSignIn: true } found
            ? RevalidationResult.Active(found.Account.IsSiteAdmin)
            : RevalidationResult.Disabled;

    public async Task<DirectoryLookup> LookupAccountAsync(string username, CancellationToken cancellationToken) =>
        await FindAsync(username, cancellationToken) is { } found
            ? DirectoryLookup.Found(ToDirectoryAccount(found))
            : DirectoryLookup.NotFound;

    public async Task<DirectorySearchResult> SearchAccountsAsync(string term, int limit, CancellationToken cancellationToken)
    {
        term = term.Trim();
        if (term.Length == 0 || limit <= 0)
        {
            return new DirectorySearchResult(true, []);
        }
        await using var db = await _dbFactory.CreateDbContextAsync(cancellationToken);
        return new DirectorySearchResult(true, (await LoadAsync(db, null, cancellationToken))
            .DistinctBy(a => a.Account.Username)
            .Where(a => a.Account.Username.StartsWith(term, StringComparison.OrdinalIgnoreCase)
                || a.Account.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase))
            .Take(limit)
            .Select(ToDirectoryAccount)
            .ToList());
    }

    // Someone who has not chosen a password yet can already be added to groups.
    private static DirectoryAccount ToDirectoryAccount(LocalAccount found) =>
        new(found.Account.Username, found.Account.DisplayName, found.Clashes || found.State?.IsDisabled == true);
}

/// <summary>
/// The directory plus local accounts. One name is one person: a name with a local
/// account is never tried against the directory, and never accepted from it.
/// </summary>
public sealed class DirectoryAndLocalAuthenticator<TDirectory>(LocalAuthenticator local, TDirectory directory)
    : IAuthenticator, IAccountStatus, IDirectory
    where TDirectory : class, IAuthenticator, IAccountStatus, IDirectory
{
    public async Task<AuthResult?> AuthenticateAsync(string username, string password, CancellationToken cancellationToken)
    {
        // DOMAIN\ann and ann@domain become plain "ann" only once the directory has
        // answered; SessionService refuses that one if there is a local "ann".
        return await local.FindAsync(username, cancellationToken) is not null
            ? await local.AuthenticateAsync(username, password, cancellationToken)
            : await directory.AuthenticateAsync(username, password, cancellationToken);
    }

    public async Task<RevalidationResult> RevalidateAsync(string username, CancellationToken cancellationToken) =>
        await local.FindAsync(username, cancellationToken) is not null
            ? await local.RevalidateAsync(username, cancellationToken)
            : await directory.RevalidateAsync(username, cancellationToken);

    public async Task<DirectoryLookup> LookupAccountAsync(string username, CancellationToken cancellationToken)
    {
        var found = await local.LookupAccountAsync(username, cancellationToken);
        return found.Status == DirectoryLookupStatus.Found
            ? found
            : await directory.LookupAccountAsync(username, cancellationToken);
    }

    public async Task<DirectorySearchResult> SearchAccountsAsync(string term, int limit, CancellationToken cancellationToken)
    {
        var own = await local.SearchAccountsAsync(term, limit, cancellationToken);
        var others = await directory.SearchAccountsAsync(term, limit, cancellationToken);
        return new DirectorySearchResult(
            others.Available || own.Accounts.Count > 0,
            own.Accounts.Concat(others.Accounts).DistinctBy(a => a.Username).Take(limit).ToList());
    }
}
