using System.Security.Cryptography;
using System.Text;
using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Services;

/// <summary>A local account as the Administration page lists it.</summary>
public sealed record AccountSummary(
    Guid Id, string Username, string DisplayName, bool IsSiteAdmin, bool IsDisabled, bool HasPassword, bool Clashes,
    string CreatedBy, DateTime CreatedAtUtc, DateTime? LinkExpiresAtUtc);

/// <summary>A one-time link just made. The secret is shown now and never again: only its hash is stored.</summary>
public sealed record NewAccountLink(string Username, string Secret, DateTime ExpiresAtUtc)
{
    /// <summary>
    /// The part after the site's address. Everything secret follows the "#", which
    /// browsers do not send: it reaches no log, and a chat app that previews the
    /// link cannot use it up.
    /// </summary>
    public string Path => $"choose-password#{Username}:{Secret}";
}

/// <summary>What someone sees about their own local account.</summary>
public sealed record MyAccount(string Username, DateTime PasswordSetAtUtc, string PasswordSetBy, AccountNotice? Notice);

/// <summary>
/// The name already means something in Harpo: whoever gets an account of that name
/// gets what belongs to it. Thrown until the caller confirms having seen that.
/// </summary>
public sealed class NameInUseException(string message) : Exception(message);

/// <summary>
/// Local accounts: making them, the links people choose a password with, and what
/// site admins and the people themselves can change. Every change takes effect on
/// this site at once, and on others within one sweep of arriving there
/// (<see cref="SessionService.EndOutdatedAsync"/>). See docs/local-accounts-design.md.
/// </summary>
public sealed class AccountService
{
    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromDays(3);
    public static readonly TimeSpan ResetLifetime = TimeSpan.FromDays(1);

    private const string LinkRefused = "This link has expired, has been used already, or was replaced by a newer one. Ask a site administrator for another.";

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly SignInMethods _methods;
    private readonly LocalPasswords _passwords;
    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly LoginThrottle _throttle;
    private readonly IDirectory _directory;
    private readonly ReplicationStatusTracker _tracker;
    private readonly TimeProvider _time;
    private readonly ILogger<AccountService> _logger;

    public AccountService(
        IDbContextFactory<HarpoDbContext> dbFactory, SignInMethods methods, LocalPasswords passwords,
        SessionService sessions, AuditService audit, LoginThrottle throttle, IDirectory directory,
        ReplicationStatusTracker tracker, TimeProvider time, ILogger<AccountService> logger)
    {
        _dbFactory = dbFactory;
        _methods = methods;
        _passwords = passwords;
        _sessions = sessions;
        _audit = audit;
        _throttle = throttle;
        _directory = directory;
        _tracker = tracker;
        _time = time;
        _logger = logger;
    }

    /// <summary>Whether this site signs people in with local accounts.</summary>
    public bool Enabled => _methods.LocalAccounts;

    public int MinPasswordLength => _passwords.MinLength;

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    // ---- site admins ----

    public async Task<List<AccountSummary>> GetAccountsAsync(UserContext admin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var now = Now;
        var links = await db.AccountLinks.Where(l => l.ExpiresAtUtc > now)
            .ToDictionaryAsync(l => l.AccountId, l => l.ExpiresAtUtc, ct);
        return (await LocalAuthenticator.LoadAsync(db, null, ct))
            .Select(a => new AccountSummary(
                a.Account.Id, a.Account.Username, a.Account.DisplayName, a.Account.IsSiteAdmin,
                a.State?.IsDisabled == true, !string.IsNullOrEmpty(a.Password?.EncryptedHash), a.Clashes,
                a.Account.CreatedBy, a.Account.CreatedAtUtc,
                links.TryGetValue(a.Account.Id, out var expires) ? expires : null))
            .ToList();
    }

    /// <summary>The sites heard from whose version has no local accounts. None can be created until they are upgraded.</summary>
    public IReadOnlyList<string> SitesWithoutAccounts =>
        _tracker.Sites.Where(s => !s.KnowsAccounts).Select(s => s.SiteId).ToList();

    /// <summary>
    /// Makes an account and the link its owner chooses a password with.
    /// <paramref name="confirmNameInUse"/>: the admin has been shown what already
    /// belongs to the name (see <see cref="NameInUseException"/>).
    /// </summary>
    public async Task<NewAccountLink> CreateAsync(
        UserContext admin, string username, string displayName, bool siteAdmin, bool confirmNameInUse = false,
        CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        var (account, inUse) = await AddAsync(admin.Username, username, displayName, siteAdmin, null, confirmNameInUse, ct);
        await _audit.RecordAsync(admin, AuditActions.AccountCreate, account.Username,
            (siteAdmin ? "as a site admin" : "") + (inUse.Length > 0 ? $"{(siteAdmin ? ", " : "")}taking over {inUse}" : ""));
        return await MakeLinkAsync(admin, account.Id, ct);
    }

    /// <summary>
    /// A new link for an account: to choose a first password, or another one when
    /// it is forgotten. It replaces an earlier link, and changes nothing until it is used.
    /// </summary>
    public async Task<NewAccountLink> CreateLinkAsync(UserContext admin, Guid accountId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        return await MakeLinkAsync(admin, accountId, ct);
    }

    private async Task<NewAccountLink> MakeLinkAsync(UserContext admin, Guid accountId, CancellationToken ct)
    {
        var secret = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var now = Now;
        LocalAccount account;
        bool reset;
        DateTime expires;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            account = await RequireAccountAsync(db, accountId, ct);
            if (account.Clashes)
            {
                throw new VaultValidationException("Two accounts have this name. Remove one of them first.");
            }
            if (account.State?.IsDisabled == true)
            {
                throw new VaultValidationException("The account is disabled. Enable it first.");
            }
            reset = !string.IsNullOrEmpty(account.Password?.EncryptedHash);
            expires = now + (reset ? ResetLifetime : InvitationLifetime);
            db.AccountLinks.RemoveRange(await db.AccountLinks
                .Where(l => l.AccountId == accountId || l.ExpiresAtUtc <= now).ToListAsync(ct));
            db.AccountLinks.Add(new AccountLink
            {
                Id = HashOf(secret), AccountId = accountId, CreatedBy = admin.Username, CreatedAtUtc = now, ExpiresAtUtc = expires,
            });
            if (reset)
            {
                var notice = await db.AccountNotices.SingleOrDefaultAsync(n => n.Id == accountId, ct);
                if (notice is null)
                {
                    db.AccountNotices.Add(notice = new AccountNotice { Id = accountId });
                }
                (notice.LinkMadeBy, notice.LinkMadeAtUtc, notice.Seen, notice.IsDeleted) = (admin.Username, now, false, false);
            }
            await db.SaveChangesAsync(ct);
        }
        await _audit.RecordAsync(admin, AuditActions.AccountLink, account.Account.Username,
            reset ? "to reset the password" : "to choose a first password");
        return new NewAccountLink(account.Account.Username, secret, expires);
    }

    public async Task SetDisabledAsync(UserContext admin, Guid accountId, bool disabled, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        string username;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var account = await RequireAccountAsync(db, accountId, ct);
            username = account.Account.Username;
            if ((account.State?.IsDisabled == true) == disabled)
            {
                return;
            }
            if (disabled)
            {
                await RequireAnotherAdminAsync(db, account, ct);
                db.AccountLinks.RemoveRange(await db.AccountLinks.Where(l => l.AccountId == accountId).ToListAsync(ct));
            }
            await SetStateAsync(db, accountId, disabled, admin.Username, ct);
            await db.SaveChangesAsync(ct);
        }
        if (disabled)
        {
            await _sessions.EndAllForUserAsync(username, ct);
        }
        await _audit.RecordAsync(admin, disabled ? AuditActions.AccountDisable : AuditActions.AccountEnable, username);
    }

    public async Task SetSiteAdminAsync(UserContext admin, Guid accountId, bool siteAdmin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        string username;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var account = await RequireAccountAsync(db, accountId, ct);
            username = account.Account.Username;
            if (account.Account.IsSiteAdmin == siteAdmin)
            {
                return;
            }
            if (!siteAdmin)
            {
                await RequireAnotherAdminAsync(db, account, ct);
            }
            account.Account.IsSiteAdmin = siteAdmin;
            await db.SaveChangesAsync(ct);
        }
        // They sign in again with the right role, as when a directory changes it.
        await _sessions.EndAllForUserAsync(username, ct);
        await _audit.RecordAsync(admin, AuditActions.AccountAdmin, username, siteAdmin ? "made a site admin" : "no longer a site admin");
    }

    /// <summary>
    /// Settles a name clash by removing one of the accounts. Only for that: an
    /// account that is merely unwanted is disabled, because a name set free could
    /// be given to someone new, who would inherit what belongs to it.
    /// </summary>
    public async Task RemoveClashingAsync(UserContext admin, Guid accountId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        LocalAccount account;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            account = await RequireAccountAsync(db, accountId, ct);
            if (!account.Clashes)
            {
                throw new VaultValidationException("Only one of two accounts with the same name can be removed. Disable this one instead.");
            }
            await RemoveAsync(db, account, ct);
            await db.SaveChangesAsync(ct);
        }
        await _audit.RecordAsync(admin, AuditActions.AccountRemove, account.Account.Username,
            $"the one {account.Account.CreatedBy} made on {account.Account.CreatedAtUtc:yyyy-MM-dd HH:mm} UTC; another has the same name");
    }

    // ---- the people themselves ----

    /// <summary>Sets the password of the account a link was made for. Returns its username.</summary>
    public async Task<string> UseLinkAsync(string secret, string password, string? address, CancellationToken ct = default)
    {
        RequireEnabled();
        RequireNotBlocked("", address);
        var id = HashOf(secret.Trim());
        var now = Now;
        // Looked up first, so that a guess costs no hashing and a weak password does not use the link up.
        await using (var peek = await _dbFactory.CreateDbContextAsync(ct))
        {
            var (link, account) = await FindLinkAsync(peek, id, now, ct);
            if (link is null || account is null)
            {
                _throttle.RecordFailure(address);
                throw new VaultValidationException(LinkRefused);
            }
            RequireGoodPassword(password, account.Account.Username);
        }

        var stored = _passwords.Protect(password);
        string username;
        string madeBy;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var (link, account) = await FindLinkAsync(db, id, now, ct); // again: someone else may just have used it
            if (link is null || account is null)
            {
                throw new VaultValidationException(LinkRefused);
            }
            (username, madeBy) = (account.Account.Username, link.CreatedBy);
            db.AccountLinks.Remove(link);
            await SetPasswordAsync(db, account.Account.Id, stored, $"a link made by {madeBy}", ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(username, ct);
        _throttle.RecordSuccess(username); // failures with the forgotten password no longer count
        await _audit.RecordAsync(new UserContext(username, username, false), AuditActions.AccountPassword, username,
            $"with a link made by {madeBy}");
        return username;
    }

    /// <summary>The caller's own local account; null if they sign in some other way.</summary>
    public async Task<MyAccount?> GetMineAsync(UserContext user, CancellationToken ct = default)
    {
        if (!Enabled)
        {
            return null;
        }
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var mine = (await LocalAuthenticator.LoadAsync(db, [user.Username], ct)).SingleOrDefaultOrNone();
        return mine?.Password is not { } password ? null
            : new MyAccount(mine.Account.Username, password.SetAtUtc, password.SetBy,
                await db.AccountNotices.SingleOrDefaultAsync(n => n.Id == mine.Account.Id && !n.IsDeleted, ct));
    }

    public async Task DismissNoticeAsync(UserContext user, CancellationToken ct = default)
    {
        if (await GetMineAsync(user, ct) is not { Notice: { Seen: false } notice })
        {
            return;
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        var row = await db.AccountNotices.SingleAsync(n => n.Id == notice.Id, ct);
        if (row.LinkMadeAtUtc == notice.LinkMadeAtUtc) // not one made since the page was drawn
        {
            row.Seen = true;
            await db.SaveChangesAsync(ct);
        }
    }

    /// <summary>Changes the caller's password. Their other sessions end; the one they are using goes on.</summary>
    public async Task ChangePasswordAsync(
        UserContext user, string current, string password, string? address, CancellationToken ct = default)
    {
        RequireEnabled();
        await _sessions.RequireLiveAsync(user, ct);
        // Someone at an unlocked computer is guessing just as much as someone at the sign-in page.
        RequireNotBlocked(user.Username, address);
        LocalAccount? account;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            account = (await LocalAuthenticator.LoadAsync(db, [user.Username], ct)).SingleOrDefaultOrNone();
        }
        if (account is not { CanSignIn: true })
        {
            throw new VaultValidationException("Your password is not kept in Harpo, so it cannot be changed here.");
        }
        if (!_passwords.Verify(account.Password!.EncryptedHash, current))
        {
            _throttle.RecordFailure(user.Username, address);
            throw new VaultValidationException("That is not your current password.", "current");
        }
        RequireGoodPassword(password, user.Username);
        if (password == current)
        {
            throw new VaultValidationException("Choose a password other than your current one.", "password");
        }

        var stored = _passwords.Protect(password);
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            // Together, so that no sweep sees the new password with this session still on the old one.
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            var row = await db.AccountPasswords.SingleAsync(p => p.Id == account.Account.Id, ct);
            if (LocalAccount.StampOf(row) != account.Stamp)
            {
                throw new VaultValidationException("Your password was changed somewhere else just now. Sign in again.");
            }
            await SetPasswordAsync(db, row.Id, stored, "", ct);
            await db.SaveChangesAsync(ct);
            var stamp = LocalAccount.StampOf(row);
            await db.UserSessions.Where(s => s.Username == user.Username && s.Id != user.SessionId).ExecuteDeleteAsync(ct);
            await db.UserSessions.Where(s => s.Id == user.SessionId)
                .ExecuteUpdateAsync(set => set.SetProperty(s => s.CredentialStamp, stamp), ct);
            await transaction.CommitAsync(ct);
        }
        _throttle.RecordSuccess(user.Username);
        await _audit.RecordAsync(user, AuditActions.AccountPassword, user.Username, "changed by themselves");
    }

    // ---- from the server: first start and recovery (see SetupService, which checks the codes) ----

    /// <summary>Whether any local account exists or ever did, here or on a site this one has synced with.</summary>
    internal async Task<bool> AnyAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.Accounts.AnyAsync(ct);
    }

    internal async Task<AuthResult> CreateFirstAdminAsync(
        string username, string displayName, string password, bool confirmNameInUse, CancellationToken ct)
    {
        username = RequireValidName(username);
        RequireGoodPassword(password, username);
        var (account, inUse) = await AddAsync(username, username, displayName, siteAdmin: true, _passwords.Protect(password), confirmNameInUse, ct);
        await _audit.RecordAsync(new UserContext(username, account.DisplayName, true), AuditActions.AccountCreate, username,
            "as the first site admin, with the setup code" + (inUse.Length > 0 ? $", taking over {inUse}" : ""));
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var row = await db.AccountPasswords.SingleAsync(p => p.Id == account.Id, ct);
        return new AuthResult(username, account.DisplayName, true, LocalAccount.StampOf(row));
    }

    /// <summary>
    /// Gives the account a new password, enables it and makes it a site admin. If
    /// two accounts share the name, the older one is kept: with both blocked, there
    /// may be nobody left who could settle it on the Administration page.
    /// </summary>
    internal async Task RecoverAsync(string username, string password, CancellationToken ct)
    {
        username = LocalAuthenticator.Normalize(username);
        RequireGoodPassword(password, username);
        var stored = _passwords.Protect(password);
        int removed;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var accounts = await LocalAuthenticator.LoadAsync(db, [username], ct); // oldest first
            if (accounts.Count == 0)
            {
                throw new VaultValidationException($"There is no local account named '{username}'.");
            }
            foreach (var other in accounts.Skip(1))
            {
                await RemoveAsync(db, other, ct);
            }
            removed = accounts.Count - 1;
            var kept = accounts[0].Account;
            kept.IsSiteAdmin = true;
            await SetStateAsync(db, kept.Id, disabled: false, "recovery", ct);
            await SetPasswordAsync(db, kept.Id, stored, "recovery from the server", ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(username, ct);
        _throttle.RecordSuccess(username);
        await _audit.RecordAsync(new UserContext(username, username, true), AuditActions.AccountRecover, username,
            "new password, enabled, site admin; with the code from the server's log"
            + (removed > 0 ? $"; removed {removed} other account(s) of the same name" : ""));
    }

    // ---- shared steps ----

    private async Task<(Account Account, string InUse)> AddAsync(
        string createdBy, string username, string displayName, bool siteAdmin, string? storedPassword,
        bool confirmNameInUse, CancellationToken ct)
    {
        username = RequireValidName(username);
        displayName = displayName.Trim();
        if (displayName.Length == 0)
        {
            displayName = username;
        }
        if (displayName.Length > 100)
        {
            throw new VaultValidationException("Use at most 100 characters for the name.", "displayName");
        }
        if (SitesWithoutAccounts is { Count: > 0 } older)
        {
            throw new VaultValidationException(
                $"Upgrade {string.Join(" and ", older)} first. {(older.Count == 1 ? "That site runs" : "Those sites run")} a version of Harpo "
                + "without local accounts: nobody could sign in there with one, and disabling it would not reach the sites beyond.");
        }
        var directory = _methods.Directory ? await _directory.LookupAccountAsync(username, ct) : null;

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        if (await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == username, ct))
        {
            throw new VaultValidationException($"There is already an account named '{username}'.", "username");
        }
        if (storedPassword is not null && await db.Accounts.AnyAsync(ct))
        {
            throw new VaultValidationException("Harpo has been set up already.");
        }
        var inUse = await WhatBelongsToAsync(db, username, ct);
        if (directory is not null)
        {
            // The name may be a person in the directory, and that person's passwords would come with it.
            if (directory.Status is DirectoryLookupStatus.Found or DirectoryLookupStatus.Ambiguous)
            {
                throw new VaultValidationException($"'{username}' is an account in the directory. Choose another name.", "username");
            }
            if (inUse.Length > 0)
            {
                throw new VaultValidationException(
                    $"'{username}' already has {inUse}, so it may belong to someone from the directory. Choose another name.", "username");
            }
        }
        else if (inUse.Length > 0 && !confirmNameInUse)
        {
            throw new NameInUseException($"'{username}' already has {inUse}. Whoever gets this account gets those too.");
        }

        var account = new Account
        {
            Id = Guid.NewGuid(), Username = username, DisplayName = displayName, IsSiteAdmin = siteAdmin,
            CreatedBy = createdBy, CreatedAtUtc = Now,
        };
        db.Accounts.Add(account);
        if (storedPassword is not null)
        {
            await SetPasswordAsync(db, account.Id, storedPassword, "", ct);
        }
        await db.SaveChangesAsync(ct);
        return (account, inUse);
    }

    /// <summary>"3 group memberships and a personal vault with 12 passwords", or "".</summary>
    private static async Task<string> WhatBelongsToAsync(HarpoDbContext db, string username, CancellationToken ct)
    {
        var groups = await db.GroupMembers.CountAsync(m => !m.IsDeleted && m.Username == username
            && db.Groups.Any(g => g.Id == m.GroupId && !g.IsDeleted && g.OwnerUsername == ""), ct);
        var vaults = await db.Groups.Where(g => !g.IsDeleted && g.OwnerUsername == username).Select(g => g.Id).ToListAsync(ct);
        var parts = new List<string>();
        if (groups > 0)
        {
            parts.Add(groups == 1 ? "1 group membership" : $"{groups} group memberships");
        }
        if (vaults.Count > 0)
        {
            var entries = await db.PasswordEntries.CountAsync(e => !e.IsDeleted && vaults.Contains(e.GroupId), ct);
            parts.Add($"a personal vault with {(entries == 1 ? "1 password" : $"{entries} passwords")}");
        }
        return string.Join(" and ", parts);
    }

    private async Task SetPasswordAsync(HarpoDbContext db, Guid accountId, string stored, string setBy, CancellationToken ct)
    {
        var row = await db.AccountPasswords.SingleOrDefaultAsync(p => p.Id == accountId, ct);
        if (row is null)
        {
            db.AccountPasswords.Add(row = new AccountPassword { Id = accountId });
        }
        (row.EncryptedHash, row.SetBy, row.SetAtUtc, row.IsDeleted) = (stored, setBy, Now, false);
    }

    private static async Task SetStateAsync(HarpoDbContext db, Guid accountId, bool disabled, string by, CancellationToken ct)
    {
        var row = await db.AccountStates.SingleOrDefaultAsync(s => s.Id == accountId, ct);
        if (row is null)
        {
            db.AccountStates.Add(row = new AccountState { Id = accountId });
        }
        (row.IsDisabled, row.ChangedBy) = (disabled, by);
    }

    private static async Task RemoveAsync(HarpoDbContext db, LocalAccount account, CancellationToken ct)
    {
        account.Account.IsDeleted = true;
        if (account.Password is { } password)
        {
            (password.EncryptedHash, password.IsDeleted) = ("", true);
        }
        db.AccountLinks.RemoveRange(await db.AccountLinks.Where(l => l.AccountId == account.Account.Id).ToListAsync(ct));
    }

    private static async Task<(AccountLink? Link, LocalAccount? Account)> FindLinkAsync(
        HarpoDbContext db, string id, DateTime now, CancellationToken ct)
    {
        var link = await db.AccountLinks.SingleOrDefaultAsync(l => l.Id == id && l.ExpiresAtUtc > now, ct);
        var username = link is null ? null
            : (await db.Accounts.SingleOrDefaultAsync(a => a.Id == link.AccountId && !a.IsDeleted, ct))?.Username;
        if (username is null)
        {
            return default;
        }
        var account = (await LocalAuthenticator.LoadAsync(db, [username], ct)).Single(a => a.Account.Id == link!.AccountId);
        // Disabled or clashing on another site since the link was made here.
        return account.Clashes || account.State?.IsDisabled == true ? default : (link, account);
    }

    private static async Task<LocalAccount> RequireAccountAsync(HarpoDbContext db, Guid accountId, CancellationToken ct)
    {
        var username = (await db.Accounts.SingleOrDefaultAsync(a => a.Id == accountId && !a.IsDeleted, ct))?.Username
            ?? throw new VaultNotFoundException("That account no longer exists.");
        return (await LocalAuthenticator.LoadAsync(db, [username], ct)).Single(a => a.Account.Id == accountId);
    }

    /// <summary>
    /// Refuses to take away the last site admin who can sign in. Not where the
    /// directory has admins of its own: there, an emergency account can go.
    /// </summary>
    private async Task RequireAnotherAdminAsync(HarpoDbContext db, LocalAccount account, CancellationToken ct)
    {
        if (!_methods.OnlyLocalAccounts || !account.Account.IsSiteAdmin)
        {
            return;
        }
        if (!(await LocalAuthenticator.LoadAsync(db, null, ct))
                .Any(a => a.Account.Id != account.Account.Id && a.Account.IsSiteAdmin && a.CanSignIn))
        {
            throw new VaultValidationException("This is the only site admin who can sign in. Make someone else one first.");
        }
    }

    private void RequireGoodPassword(string password, string username)
    {
        if (_passwords.Problem(password, username) is { } problem)
        {
            throw new VaultValidationException(problem, "password");
        }
    }

    private static string RequireValidName(string username)
    {
        username = LocalAuthenticator.Normalize(username);
        return LocalAuthenticator.IsValidUsername(username) ? username
            : throw new VaultValidationException(
                "Usernames are up to 64 letters, digits, dots, hyphens and underscores, starting with a letter or digit.", "username");
    }

    private void RequireNotBlocked(string username, string? address)
    {
        var gate = _throttle.Check(username, address);
        if (!gate.Allowed)
        {
            throw new VaultValidationException(SignInService.TooManyAttempts(gate));
        }
    }

    private void RequireEnabled()
    {
        if (!Enabled)
        {
            throw new VaultValidationException("Local accounts are switched off on this site.");
        }
    }

    private async Task RequireAdminAsync(UserContext admin, CancellationToken ct)
    {
        if (!admin.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can manage accounts.");
        }
        RequireEnabled();
        await _sessions.RequireLiveAsync(admin, ct);
    }

    private static string HashOf(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}

file static class LocalAccountExtensions
{
    /// <summary>The one account of a name, or null if there is none or the name clashes.</summary>
    public static LocalAccount? SingleOrDefaultOrNone(this List<LocalAccount> accounts) =>
        accounts.Count == 1 ? accounts[0] : null;
}
