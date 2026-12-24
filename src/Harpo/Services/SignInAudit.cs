using Harpo.Data;
using Harpo.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

/// <summary>
/// Puts sign-ins into the audit trail: who got in, who tried, what was blocked,
/// and whose sessions ended. Unlike every other event these can be caused by
/// someone who is not signed in, which sets two rules:
///
///  - what was typed as a username is stored only if Harpo already knows that
///    account. People type their password into the wrong box, and audit rows
///    replicate to every site and are never edited;
///  - failures and blocks are capped per hour, so that an attack from many
///    addresses (or with the throttle switched off) cannot flood the database of
///    every site. Each known account has a cap of its own, so that neither
///    made-up names nor failures against someone else can hide those against it.
///    A daily cap bounds an attack that goes on for longer, or on many accounts;
///    past it, the first event against each known account is still recorded.
///
/// Fail-open like the rest of the trail: nothing here can stop a sign-in.
/// </summary>
public sealed class SignInAudit
{
    /// <summary>Stands in for a typed username that belongs to no account Harpo knows.</summary>
    public const string UnknownAccount = "(unknown account)";

    /// <summary>The most failures, and the most blocks, this site records in an hour that name no account.</summary>
    public const int MaxUnnamedPerHour = 200;

    /// <summary>The most failures, and the most blocks, this site records in an hour for one known account.</summary>
    public const int MaxPerAccountPerHour = 10;

    /// <summary>The most failures and blocks together that this site records in a day that name no account.</summary>
    public const int MaxUnnamedPerDay = 1000;

    /// <summary>The same for known accounts, all of them together. The first event against each is recorded even past it.</summary>
    public const int MaxNamedPerDay = 2000;

    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly AuditService _audit;
    private readonly AuditOptions _options;
    private readonly string _upnSuffix;
    private readonly TimeProvider _time;
    private readonly ILogger<SignInAudit> _logger;

    // All four under the lock on _hourly.
    private readonly Dictionary<(string Action, string Account), Budget> _hourly = [];
    private readonly Budget _unnamedToday = new();
    private readonly Budget _namedToday = new();
    private readonly Budget _refusedToday = new();
    private readonly HashSet<string> _accountsToday = new(StringComparer.Ordinal);

    private sealed class Budget
    {
        private DateTimeOffset _windowStart;
        public int Count;

        /// <summary>Starts afresh if the window is over; true if it did.</summary>
        public bool Renew(DateTimeOffset now, TimeSpan window)
        {
            if (now - _windowStart < window)
            {
                return false;
            }
            (_windowStart, Count) = (now, 0);
            return true;
        }
    }

    /// <summary>What to write for one failure or block: itself, and a note that a limit has just been reached.</summary>
    private readonly record struct Allowance(bool Event, bool HourNote = false, bool DayNote = false);

    public SignInAudit(
        IDbContextFactory<HarpoDbContext> dbFactory, AuditService audit,
        IOptions<AuditOptions> options, IOptions<LdapOptions> directory, TimeProvider time, ILogger<SignInAudit> logger)
    {
        _dbFactory = dbFactory;
        _audit = audit;
        _options = options.Value;
        _upnSuffix = directory.Value.UpnSuffix.Trim().TrimStart('@');
        _time = time;
        _logger = logger;
    }

    /// <summary>Whether THIS site records sign-ins.</summary>
    public bool Enabled => _options.Enabled && _options.SignIns;

    /// <param name="detail">With what besides the password, if anything.</param>
    public Task SucceededAsync(AuthResult result, string detail = "") =>
        Enabled ? RecordAsync(result.Username.ToLowerInvariant(), AuditActions.LoginSuccess, "sign-in", detail) : Task.CompletedTask;

    public Task SignedOutAsync(string username) =>
        Enabled ? RecordAsync(username.ToLowerInvariant(), AuditActions.Logout, "sign-in") : Task.CompletedTask;

    /// <summary>The directory refused the name and password; <paramref name="blocks"/> is what that attempt set off.</summary>
    public async Task FailedAsync(string typedUsername, string? address, IReadOnlyList<LoginBlock> blocks)
    {
        if (!Enabled)
        {
            return;
        }
        // Looked up whether or not it will be shown, so that known and unknown
        // names take the same queries.
        var account = await KnownAccountAsync(typedUsername);
        // OTHER\bob or bob@elsewhere is not necessarily bob, so it is not recorded
        // as bob. But the directory takes more domains than the one configured, so
        // it may well be: the detail says whose name it matches (that name is known;
        // the rest of what was typed is not stored), and it counts towards bob's
        // allowance, where made-up names cannot crowd it out.
        var foreign = account != UnknownAccount && !IsLocalName(typedUsername);
        await RecordCappedAsync(account, AuditActions.LoginFailure, "sign-in",
            foreign ? $"given with a domain other than the configured one; the name matches {account}" : "", address,
            recordAs: foreign ? UnknownAccount : account);
        await BlockedAsync(account, address, blocks);
    }

    /// <summary>
    /// The right password but a wrong one-time code. Worth telling apart from other
    /// failures: whoever that was may know the password.
    /// </summary>
    public async Task WrongCodeAsync(string username, string? address, IReadOnlyList<LoginBlock> blocks)
    {
        if (!Enabled)
        {
            return;
        }
        await RecordCappedAsync(username, AuditActions.LoginFailure, "sign-in", "right password, wrong one-time code", address,
            spendAs: OwnAllowance(username));
        await BlockedAsync(username, address, blocks);
    }

    /// <summary>
    /// A wrong password or code from someone who is signed in, to change their own
    /// (<paramref name="action"/>): perhaps somebody else at an unlocked computer.
    /// </summary>
    public async Task WrongOnAccountPageAsync(
        string username, string action, string detail, string? address, IReadOnlyList<LoginBlock> blocks)
    {
        if (!Enabled)
        {
            return;
        }
        await RecordCappedAsync(username, action, username, detail, address);
        await BlockedAsync(username, address, blocks);
    }

    /// <summary>
    /// Wrong codes have an allowance of their own. Anybody can use up the one for
    /// wrong passwords, and would hide the one event that says a password is known.
    /// </summary>
    private static string OwnAllowance(string username) => $"{username}\n{LoginBlock.Codes}";

    private async Task BlockedAsync(string account, string? address, IReadOnlyList<LoginBlock> blocks)
    {
        foreach (var block in blocks)
        {
            // An address is blocked for failures against any number of accounts,
            // so that event names none; the address is in its own column. A blocked
            // account is blocked whatever domain was typed, so that one is named.
            var ofAccount = block.Kind != LoginBlock.Address;
            await RecordCappedAsync(ofAccount ? account : "", AuditActions.LoginBlocked, block.Kind,
                $"for {block.Duration.TotalMinutes:0} minutes, after too many failed sign-ins", address,
                spendAs: block.Kind == LoginBlock.Codes ? OwnAllowance(account) : null);
        }
    }

    /// <summary>The right password, but no session: see <see cref="SessionRefusedException"/>.</summary>
    public async Task RefusedAsync(string username, string reason)
    {
        if (Enabled)
        {
            await RecordCappedAsync(username, AuditActions.LoginFailure, "sign-in", reason, null, recordAs: username);
        }
    }

    /// <summary>
    /// A provider vouched for somebody who gets no username here, or not now. Under
    /// <see cref="UnknownAccount"/>, as it is not the person known by <paramref name="username"/>.
    /// </summary>
    /// <param name="username">The one they would have; "" if none.</param>
    public async Task ProviderRefusedAsync(string username, string detail)
    {
        if (Enabled)
        {
            await RecordCappedAsync(UnknownAccount, AuditActions.SignInLinkRefuse, username.Length > 0 ? username : "single sign-on", detail, null);
        }
    }

    /// <summary>Sessions Harpo ended by itself, as collected by <see cref="SessionService.TakeEnded"/>.</summary>
    public async Task SessionsEndedAsync(IEnumerable<EndedSessions> ended)
    {
        if (!Enabled)
        {
            return;
        }
        foreach (var group in ended.GroupBy(e => (e.Username, e.Reason)))
        {
            var count = group.Sum(e => e.Count);
            await RecordAsync(group.Key.Username, AuditActions.SessionEnded, group.Key.Reason,
                count == 1 ? "1 session" : $"{count} sessions", group.Max(e => e.AtUtc));
        }
    }

    private Task RecordAsync(
        string username, string action, string target, string detail = "", DateTime? occurredAtUtc = null) =>
        _audit.RecordAsync(new UserContext(username, username, IsSiteAdmin: false), action, target, detail,
            occurredAtUtc: occurredAtUtc);

    /// <param name="account">Whose allowance it counts towards: a known account, <see cref="UnknownAccount"/> or, for an address, "".</param>
    /// <param name="recordAs">The name in the event, if not <paramref name="account"/>.</param>
    /// <param name="spendAs">Whose allowance it uses, if not that of <paramref name="account"/>.</param>
    private async Task RecordCappedAsync(
        string account, string action, string target, string detail, string? address, string? recordAs = null, string? spendAs = null)
    {
        var named = account is not ("" or UnknownAccount);
        var max = named ? MaxPerAccountPerHour : MaxUnnamedPerHour;
        var allowance = Spend(action, spendAs ?? account, named, max);
        if (allowance.Event)
        {
            await RecordAsync(recordAs ?? account, action, target, detail);
        }
        else
        {
            _logger.LogInformation(
                "{Action} for {Account} from {Address} not written to the audit log: over the limit per hour or day",
                action, account.Length > 0 ? account : "the address", address ?? "an unknown address");
        }
        const string Note = "more than the log records";
        if (allowance.HourNote)
        {
            await RecordAsync(account, action, Note, $"over {max} within an hour; the rest of this hour's are not recorded");
        }
        if (allowance.DayNote)
        {
            await RecordAsync("", action, Note, named
                ? $"over {MaxNamedPerDay} against known accounts within a day; for the rest of it only the first against each is recorded"
                : $"over {MaxUnnamedPerDay} that match no account within a day; the rest of this day's are not recorded");
        }
    }

    private Allowance Spend(string action, string account, bool named, int maxPerHour)
    {
        var now = _time.GetUtcNow();
        lock (_hourly) // a handful of entries per known account at most, so it stays small
        {
            if (!_hourly.TryGetValue((action, account), out var hour))
            {
                _hourly[(action, account)] = hour = new Budget();
            }
            hour.Renew(now, Hour);
            // Those a provider vouched for apart: anybody can use up the allowance for wrong passwords.
            var today = named ? _namedToday : action == AuditActions.SignInLinkRefuse ? _refusedToday : _unnamedToday;
            if (today.Renew(now, Day) && named)
            {
                _accountsToday.Clear();
            }

            if (hour.Count > maxPerHour)
            {
                return default; // already noted
            }
            hour.Count++;
            var firstToday = named && _accountsToday.Add(account);
            var maxPerDay = named ? MaxNamedPerDay : MaxUnnamedPerDay;
            if (today.Count < maxPerDay)
            {
                today.Count++;
                return hour.Count > maxPerHour ? new Allowance(Event: false, HourNote: true) : new Allowance(Event: true);
            }
            var dayNote = today.Count == maxPerDay;
            if (dayNote)
            {
                today.Count++;
            }
            return new Allowance(Event: firstToday, DayNote: dayNote);
        }
    }

    /// <summary>
    /// Whether a typed name is a bare account name or is qualified with this site's
    /// own domain: name@UpnSuffix, or DOMAIN\name where DOMAIN is the suffix or its
    /// first label. Harpo is not told the NetBIOS name, which is usually that label.
    /// </summary>
    private bool IsLocalName(string typed)
    {
        typed = typed.Trim();
        var slash = typed.LastIndexOf('\\');
        if (slash >= 0)
        {
            var domain = typed[..slash];
            return !typed.Contains('@') && _upnSuffix.Length > 0
                && (domain.Equals(_upnSuffix, StringComparison.OrdinalIgnoreCase)
                    || domain.Equals(_upnSuffix.Split('.')[0], StringComparison.OrdinalIgnoreCase));
        }
        var at = typed.IndexOf('@');
        return at < 0 || (_upnSuffix.Length > 0 && typed[(at + 1)..].Equals(_upnSuffix, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The account name behind what was typed, if Harpo knows it: it owns a
    /// personal vault (everyone who has opened Harpo does), has a local account, or
    /// has, or had, a membership anywhere. Otherwise <see cref="UnknownAccount"/>.
    /// </summary>
    private async Task<string> KnownAccountAsync(string typedUsername)
    {
        var username = LoginThrottle.NormalizeUsername(typedUsername);
        if (username.Length == 0)
        {
            return UnknownAccount;
        }
        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            // All are always asked, so a known name takes no fewer queries.
            var isMember = await db.GroupMembers.AnyAsync(m => m.Username == username);
            var ownsVault = await db.Groups.AnyAsync(g => g.OwnerUsername == username);
            var hasAccount = await db.Accounts.AnyAsync(a => a.Username == username);
            return isMember || ownsVault || hasAccount ? username : UnknownAccount;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not check whether a failed sign-in named a known account");
            return UnknownAccount;
        }
    }
}
