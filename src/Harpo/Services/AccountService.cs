using System.Security.Cryptography;
using System.Text;
using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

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
public sealed record MyAccount(string Username, DateTime PasswordSetAtUtc, string PasswordSetBy, IReadOnlyList<AccountNotice> Notices)
{
    /// <summary>Reset links they have not said they know about, latest first.</summary>
    public IEnumerable<AccountNotice> Unread => Notices.Where(n => !n.Seen);
}

/// <summary>For a site without local accounts: those of the sites it syncs with, and who was refused here for having one's name.</summary>
public sealed record AccountsElsewhere(IReadOnlyList<string> Usernames, IReadOnlyList<string> RefusedHere);

/// <summary>
/// The name already means something in Harpo: whoever gets an account of that name
/// gets what belongs to it. Thrown until the caller confirms having seen that.
/// </summary>
public class NameInUseException(string message) : Exception(message);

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
    private readonly SignInAudit _signInAudit;
    private readonly LoginThrottle _throttle;
    private readonly IDirectory _directory;
    private readonly ReplicationStatusTracker _tracker;
    private readonly ReplicationOptions _replication;
    private readonly TimeProvider _time;
    private readonly ILogger<AccountService> _logger;

    public AccountService(
        IDbContextFactory<HarpoDbContext> dbFactory, SignInMethods methods, LocalPasswords passwords,
        SessionService sessions, AuditService audit, SignInAudit signInAudit, LoginThrottle throttle, IDirectory directory,
        ReplicationStatusTracker tracker, IOptions<ReplicationOptions> replication, TimeProvider time, ILogger<AccountService> logger)
    {
        _dbFactory = dbFactory;
        _methods = methods;
        _passwords = passwords;
        _sessions = sessions;
        _audit = audit;
        _signInAudit = signInAudit;
        _throttle = throttle;
        _directory = directory;
        _tracker = tracker;
        _replication = replication.Value;
        _time = time;
        _logger = logger;
    }

    /// <summary>Whether this site signs people in with local accounts.</summary>
    public bool Enabled => _methods.LocalAccounts;

    /// <summary>Whether a directory signs people in here too, so that a username can be handed over to it.</summary>
    public bool BesideDirectory => _methods.LocalAccounts && _methods.Directory;

    public int MinPasswordLength => _passwords.MinLength;

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    // ---- site admins ----

    public async Task<List<AccountSummary>> GetAccountsAsync(UserContext admin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var now = Now;
        var accounts = await LocalAuthenticator.LoadAsync(db, null, ct);
        var links = (await db.AccountLinks.Where(l => l.ExpiresAtUtc > now).ToListAsync(ct))
            .Where(l => accounts.Any(a => a.Account.Id == l.AccountId && Works(l, a, accounts)))
            .ToDictionary(l => l.AccountId, l => l.ExpiresAtUtc);
        return accounts
            .Select(a => new AccountSummary(
                a.Account.Id, a.Account.Username, a.Account.DisplayName, a.Account.IsSiteAdmin,
                a.State?.IsDisabled == true, !string.IsNullOrEmpty(a.Password?.EncryptedHash), a.Clashes,
                a.Account.CreatedBy, a.Account.CreatedAtUtc,
                links.TryGetValue(a.Account.Id, out var expires) ? expires : null))
            .ToList();
    }

    /// <summary>The sites that keep an account from being added.</summary>
    public async Task<IReadOnlyList<BlockingSite>> GetBlockingSitesAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Accounts, ct);
    }

    /// <summary>
    /// On a site that does not use local accounts: the ones other sites made. Someone
    /// here with the same username is refused (<see cref="EndedSessions.NameTaken"/>).
    /// </summary>
    public async Task<AccountsElsewhere> GetElsewhereAsync(UserContext admin, CancellationToken ct = default)
    {
        RequireSiteAdmin(admin);
        await _sessions.RequireLiveAsync(admin, ct);
        if (Enabled)
        {
            return new AccountsElsewhere([], []);
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var names = await db.Accounts.Where(a => !a.IsDeleted).Select(a => a.Username).Distinct().OrderBy(n => n).ToListAsync(ct);
        var since = Now.AddDays(-30);
        var here = await OwnRows.NamesAsync(db, ct);
        var refused = names.Count == 0 ? []
            : await db.AuditEvents
                .Where(e => here.Contains(e.OriginSiteId) && e.Action == AuditActions.LoginFailure && e.Detail == EndedSessions.NameTaken && e.OccurredAtUtc > since)
                .Select(e => e.Username).Distinct().ToListAsync(ct);
        return new AccountsElsewhere(names, refused.Where(names.Contains).Order(StringComparer.Ordinal).ToList());
    }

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
                throw new VaultValidationException("Two accounts have this username. Remove one of them first.");
            }
            if (account.State?.IsDisabled == true)
            {
                throw new VaultValidationException("The account is disabled. Enable it first.");
            }
            reset = !string.IsNullOrEmpty(account.Password?.EncryptedHash);
            if (reset)
            {
                // It would set a password without asking for the current one, so an
                // unlocked screen would be enough to take the account over.
                RequireSomeoneElse(admin, account, "Change your own password on your account page. That takes the current one.");
            }
            expires = now + (reset ? ResetLifetime : InvitationLifetime);
            db.AccountLinks.RemoveRange(await db.AccountLinks
                .Where(l => l.AccountId == accountId || l.ExpiresAtUtc <= now).ToListAsync(ct));
            db.AccountLinks.Add(new AccountLink
            {
                Id = HashOf(secret), AccountId = accountId, CreatedBy = admin.Username, CreatedAtUtc = now, ExpiresAtUtc = expires,
                IssuedFor = IssuedFor(account, (await LocalAuthenticator.LoadAsync(db, [admin.Username], ct)).FirstOrDefault()),
            });
            if (reset)
            {
                db.AccountNotices.Add(new AccountNotice
                {
                    Id = Guid.NewGuid(), AccountId = accountId, LinkMadeBy = admin.Username, LinkMadeAtUtc = now,
                });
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
                RequireSomeoneElse(admin, account, "You cannot disable your own account. Another site administrator can.");
                await RequireAnotherAdminAsync(db, account, ct);
                await CancelLinksAsync(db, account, ct);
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
                RequireSomeoneElse(admin, account, "You cannot remove yourself as a site administrator. Another one can do it.");
                await RequireAnotherAdminAsync(db, account, ct);
                await CancelLinksAsync(db, account, ct);
            }
            account.Account.IsSiteAdmin = siteAdmin;
            await db.SaveChangesAsync(ct);
        }
        // They sign in again with the right role, as when a directory changes it.
        await _sessions.EndAllForUserAsync(username, ct);
        await _audit.RecordAsync(admin, AuditActions.AccountAdmin, username, siteAdmin ? "made a site admin" : "no longer a site admin");
    }

    /// <summary>
    /// Removes one of two accounts of the same name, or one that is no longer wanted.
    /// Groups and a vault belong to the name, not to the account: they stay, for the
    /// person who has that username in a directory. <paramref name="confirmBelongings"/>:
    /// the admin has been shown them (see <see cref="NameInUseException"/>).
    /// </summary>
    public async Task RemoveAsync(UserContext admin, Guid accountId, bool confirmBelongings = false, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        LocalAccount account;
        bool another; // account of the same name
        var linked = false;
        var belongs = "";
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            account = await RequireAccountAsync(db, accountId, ct);
            another = await db.Accounts.AnyAsync(a => a.Id != accountId && !a.IsDeleted && a.Username == account.Account.Username, ct);
            if (!another)
            {
                linked = await db.LiveSignInLinks.AnyAsync(l => l.Username == account.Account.Username, ct);
                // Beside a directory this hands the name over to it, which an admin must
                // be able to do for their own account too: nobody else may be left.
                if (account.State?.IsDisabled != true && !BesideDirectory && !linked)
                {
                    throw new VaultValidationException("Disable the account first.");
                }
                belongs = await WhatBelongsToAsync(db, account.Account.Username, ct);
                if (belongs.Length > 0 && !confirmBelongings)
                {
                    throw new NameInUseException(
                        $"'{account.Account.Username}' still has {belongs}. That stays with the username: " + (linked
                            ? "somebody from single sign-on has it too, and gets all of that once you say, under Single sign-on, that the username is theirs."
                            : "whoever signs in with it next, through a directory or with a new account, normally gets it too."));
                }
            }
            await MarkRemovedAsync(db, account, ct);
            await db.SaveChangesAsync(ct);
        }
        if (!another)
        {
            await _sessions.EndAllForUserAsync(account.Account.Username, ct);
        }
        await _audit.RecordAsync(admin, AuditActions.AccountRemove, account.Account.Username,
            $"the one {account.Account.CreatedBy} made on {account.Account.CreatedAtUtc:yyyy-MM-dd HH:mm} UTC"
            + (another ? "; another has the same name"
                : belongs.Length > 0 ? $"; {belongs} stayed with the username" : "; nothing belonged to it"));
    }

    // ---- the people themselves ----

    /// <summary>Sets the password of the account a link was made for. Returns its username.</summary>
    public async Task<string> UseLinkAsync(string secret, string password, string? address, CancellationToken ct = default)
    {
        RequireEnabled();
        RequireNotBlocked(_throttle.Check(address));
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
                await db.AccountNotices.Where(n => n.AccountId == mine.Account.Id && !n.IsDeleted)
                    .OrderByDescending(n => n.LinkMadeAtUtc).ToListAsync(ct));
    }

    /// <summary>Marks as read the notices the person was shown, and no others: another link may have been made since.</summary>
    public async Task DismissNoticesAsync(UserContext user, IReadOnlyCollection<Guid> shown, CancellationToken ct = default)
    {
        var ids = (await GetMineAsync(user, ct))?.Unread.Select(n => n.Id).Where(shown.Contains).ToList() ?? [];
        if (ids.Count == 0)
        {
            return;
        }
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        foreach (var notice in await db.AccountNotices.Where(n => ids.Contains(n.Id)).ToListAsync(ct))
        {
            notice.Seen = true;
        }
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Changes the caller's password. Their other sessions end; the one they are using goes on.</summary>
    public async Task ChangePasswordAsync(
        UserContext user, string current, string password, string? address, CancellationToken ct = default)
    {
        RequireEnabled();
        await _sessions.RequireLiveAsync(user, ct);
        // Someone at an unlocked computer is guessing just as much as someone at the sign-in page.
        using var attempt = await _throttle.BeginAsync(user.Username, address, ct);
        RequireNotBlocked(attempt.Gate);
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
            await _signInAudit.WrongOnAccountPageAsync(user.Username, AuditActions.AccountPassword, "wrong current password given to change it",
                address, _throttle.RecordFailure(user.Username, address));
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
            // Nor does this browser's extension stay connected: whoever changes a password may think that somebody has more than that.
            await db.ExtensionConnections.Where(c => c.SessionId == user.SessionId).ExecuteDeleteAsync(ct);
            await transaction.CommitAsync(ct);
        }
        _throttle.RecordSuccess(user.Username);
        await _audit.RecordAsync(user, AuditActions.AccountPassword, user.Username, "changed by the account's owner");
    }

    // ---- from the server: first start and recovery (see SetupService, which checks the codes) ----

    /// <summary>Whether some local account can sign in as a site admin.</summary>
    internal async Task<bool> HasAdminAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return (await LocalAuthenticator.LoadAsync(db, null, ct)).Any(a => a.Account.IsSiteAdmin && a.CanSignIn);
    }

    /// <summary>Whether any local account exists, made here or on a site this one has synced with. Removed ones do not count: nobody can sign in with those.</summary>
    internal async Task<bool> AnyAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.Accounts.AnyAsync(a => !a.IsDeleted, ct);
    }

    internal async Task<int> CountNamesAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.Accounts.Where(a => !a.IsDeleted).Select(a => a.Username).Distinct().CountAsync(ct);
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
        bool hadCodes;
        int unlinked;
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
                await MarkRemovedAsync(db, other, ct);
            }
            removed = accounts.Count - 1;
            unlinked = await SignInLinkService.RemoveAllAsync(db, username, username, Now, ct); // it would go on blocking the account
            var kept = accounts[0].Account;
            kept.IsSiteAdmin = true;
            await SetStateAsync(db, kept.Id, disabled: false, "recovery", ct);
            await SetPasswordAsync(db, kept.Id, stored, "recovery from the server", ct);
            // Whoever is locked out may have lost their phone as well.
            hadCodes = await SecondFactorService.ClearAsync(db, username, "", Now, ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(username, ct);
        _throttle.RecordSuccess(username);
        await _audit.RecordAsync(new UserContext(username, username, true), AuditActions.AccountRecover, username,
            "new password, enabled, site admin; with the code from the server's log"
            + (removed > 0 ? $"; removed {removed} other account(s) of the same name" : "")
            + (unlinked > 0 ? "; unlinked from single sign-on" : "")
            + (hadCodes ? "; one-time codes removed" : ""));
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
        var blocking = await GetBlockingSitesAsync(ct);
        if (blocking.Where(s => s.IsOlder).Select(s => s.Name).ToList() is { Count: > 0 } older)
        {
            throw new VaultValidationException(
                $"Upgrade {string.Join(" and ", older)} first. {(older.Count == 1 ? "That site runs" : "Those sites run")} a version of Harpo "
                + "without local accounts: nobody could sign in there with the new account, and disabling it would not reach the sites beyond.");
        }
        // At setup one answer is enough (see SetupService): whoever is at the server knows what its peers are.
        if (storedPassword is null && blocking.FirstOrDefault(s => !s.IsOlder) is { } silent)
        {
            throw new VaultValidationException(
                $"Harpo has never heard from the peer '{silent.Name}', so it cannot tell whether that site has local accounts. "
                + "Try again once the two have synced, or take it out of the configuration.");
        }
        var directory = _methods.Directory ? await _directory.LookupAccountAsync(username, ct) : null;

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        if (await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == username, ct))
        {
            throw new VaultValidationException($"There is already an account named '{username}'.", "username");
        }
        if (await db.LiveSignInLinks.AnyAsync(l => l.Username == username, ct))
        {
            throw new VaultValidationException($"'{username}' is someone who signs in with single sign-on. Choose another username.", "username");
        }
        if (storedPassword is not null && await db.Accounts.AnyAsync(a => !a.IsDeleted, ct))
        {
            throw new VaultValidationException("Harpo has been set up already.");
        }
        var inUse = await WhatBelongsToAsync(db, username, ct);
        if (directory is not null)
        {
            // The name may be a person in the directory, and that person's passwords would come with it.
            if (directory.Status is DirectoryLookupStatus.Found or DirectoryLookupStatus.Ambiguous)
            {
                throw new VaultValidationException($"'{username}' is an account in the directory. Choose another username.", "username");
            }
            // Unless it had a local account before: then it was a person of ours.
            var wasOurs = directory.Status == DirectoryLookupStatus.NotFound && await db.Accounts.AnyAsync(a => a.Username == username, ct);
            if (inUse.Length > 0 && !wasOurs)
            {
                throw new VaultValidationException(
                    $"'{username}' already has {inUse}, so it may belong to someone from the directory. Choose another username.", "username");
            }
        }
        if (inUse.Length > 0 && !confirmNameInUse)
        {
            throw new NameInUseException($"'{username}' already has {inUse}. All of that goes to whoever gets this account.");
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
    internal static async Task<string> WhatBelongsToAsync(HarpoDbContext db, string username, CancellationToken ct, bool codes = true)
    {
        var groups = await db.GroupMembers.CountAsync(m => !m.IsDeleted && m.Username == username
            // A deleted group can be restored, members and all; a purged one cannot.
            && db.Groups.Any(g => g.Id == m.GroupId && !g.IsPurged && g.OwnerUsername == ""), ct);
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
        if (codes && await SecondFactorService.FindAsync(db, username, ct) is not null)
        {
            parts.Add("one-time codes for signing in");
        }
        return parts.Count < 3 ? string.Join(" and ", parts) : $"{parts[0]}, {parts[1]} and {parts[2]}";
    }

    /// <summary>Which things <see cref="WhatBelongsToAsync"/> counts, and which accounts have the name: the same number may be others.</summary>
    internal static async Task<List<Guid>> IdsBehindAsync(HarpoDbContext db, string username, CancellationToken ct)
    {
        var vaults = db.Groups.Where(g => !g.IsDeleted && g.OwnerUsername == username).Select(g => g.Id);
        return await db.Accounts.Where(a => !a.IsDeleted && a.Username == username).Select(a => a.Id)
            .Concat(db.GroupMembers.Where(m => !m.IsDeleted && m.Username == username
                && db.Groups.Any(g => g.Id == m.GroupId && !g.IsPurged && g.OwnerUsername == "")).Select(m => m.GroupId))
            .Concat(vaults)
            .Concat(db.PasswordEntries.Where(e => !e.IsDeleted && vaults.Contains(e.GroupId)).Select(e => e.Id))
            .ToListAsync(ct);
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
        else
        {
            // A new version even if nothing differs. Links go by it (see IssuedFor), so
            // recovery cancels those that someone else made while in as this admin.
            db.Entry(row).State = EntityState.Modified;
        }
        (row.IsDisabled, row.ChangedBy) = (disabled, by);
    }

    /// <summary>The caller saves.</summary>
    internal static async Task MarkRemovedAsync(HarpoDbContext db, LocalAccount account, CancellationToken ct)
    {
        account.Account.IsDeleted = true;
        if (account.Password is { } password)
        {
            (password.EncryptedHash, password.IsDeleted) = ("", true);
        }
        await CancelLinksAsync(db, account, ct);
    }

    /// <summary>The links for this account, and the ones its owner made for others as an admin.</summary>
    private static async Task CancelLinksAsync(HarpoDbContext db, LocalAccount account, CancellationToken ct) =>
        db.AccountLinks.RemoveRange(await db.AccountLinks
            .Where(l => l.AccountId == account.Account.Id || l.CreatedBy == account.Account.Username).ToListAsync(ct));

    /// <summary>
    /// Whether a link that has not expired can still be used: nothing it depends on
    /// has changed since, here or on another site.
    /// </summary>
    private static bool Works(AccountLink link, LocalAccount account, IEnumerable<LocalAccount> accounts)
    {
        var maker = accounts.FirstOrDefault(a => a.Account.Username == link.CreatedBy);
        return !account.Clashes && account.State?.IsDisabled != true
            && (maker is null || maker is { CanSignIn: true, Account.IsSiteAdmin: true })
            && link.IssuedFor == IssuedFor(account, maker);
    }

    /// <summary>
    /// The versions a link depends on: the account's password and whether it is
    /// disabled; its maker's role and whether they are. An admin from the directory
    /// has no account, which differs from having one that has since been removed.
    /// </summary>
    private static string IssuedFor(LocalAccount account, LocalAccount? maker)
    {
        static string Version(IReplicatedRow? row) => row is null ? "-" : $"{row.OriginSiteId}:{row.OriginSeq}";
        return string.Join('|', Version(account.Password), Version(account.State), Version(maker?.Account), Version(maker?.State));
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
        var accounts = await LocalAuthenticator.LoadAsync(db, [username, link!.CreatedBy], ct);
        var account = accounts.Single(a => a.Account.Id == link.AccountId);
        return Works(link, account, accounts) ? (link, account) : default;
    }

    private static async Task<LocalAccount> RequireAccountAsync(HarpoDbContext db, Guid accountId, CancellationToken ct)
    {
        var username = (await db.Accounts.SingleOrDefaultAsync(a => a.Id == accountId && !a.IsDeleted, ct))?.Username
            ?? throw new VaultNotFoundException("That account no longer exists.");
        return (await LocalAuthenticator.LoadAsync(db, [username], ct)).Single(a => a.Account.Id == accountId);
    }

    /// <summary>
    /// Refuses to take away the last site admin who can sign in. Nobody can do that to
    /// themselves (<see cref="RequireSomeoneElse"/>), but two could to each other at the
    /// same moment. Not where the directory has admins of its own: there, an emergency
    /// account can go.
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
            throw new VaultValidationException("This is the only site administrator who can sign in. Make someone else a site administrator first.");
        }
    }

    private static void RequireSomeoneElse(UserContext admin, LocalAccount account, string refusal)
    {
        if (account.Account.Username == admin.Username)
        {
            throw new VaultValidationException(refusal);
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

    private static void RequireNotBlocked(LoginGate gate)
    {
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
        RequireSiteAdmin(admin);
        RequireEnabled();
        await _sessions.RequireLiveAsync(admin, ct);
    }

    private static void RequireSiteAdmin(UserContext admin)
    {
        if (!admin.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can manage accounts.");
        }
    }

    private static string HashOf(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
}

file static class LocalAccountExtensions
{
    /// <summary>The one account of a name, or null if there is none or the name clashes.</summary>
    public static LocalAccount? SingleOrDefaultOrNone(this List<LocalAccount> accounts) =>
        accounts.Count == 1 ? accounts[0] : null;
}
