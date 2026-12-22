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

    private static readonly TimeSpan CapWindow = TimeSpan.FromHours(1);

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly AuditService _audit;
    private readonly AuditOptions _options;
    private readonly string _upnSuffix;
    private readonly TimeProvider _time;
    private readonly ILogger<SignInAudit> _logger;
    private readonly Dictionary<(string Action, string Username), Budget> _budgets = [];

    private sealed class Budget
    {
        public DateTimeOffset WindowStart;
        public int Count;
    }

    private enum Allowance { Record, RecordLast, Skip }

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

    public Task SucceededAsync(AuthResult result) =>
        Enabled ? RecordAsync(result.Username.ToLowerInvariant(), AuditActions.LoginSuccess, "sign-in") : Task.CompletedTask;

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
        foreach (var block in blocks)
        {
            // An address is blocked for failures against any number of accounts,
            // so that event names none; the address is in its own column. A blocked
            // account is blocked whatever domain was typed, so that one is named.
            var ofAccount = block.Kind == LoginBlock.Account;
            await RecordCappedAsync(ofAccount ? account : "", AuditActions.LoginBlocked, block.Kind,
                $"for {block.Duration.TotalMinutes:0} minutes, after too many failed sign-ins", address);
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
    private async Task RecordCappedAsync(
        string account, string action, string target, string detail, string? address, string? recordAs = null)
    {
        var max = account is "" or UnknownAccount ? MaxUnnamedPerHour : MaxPerAccountPerHour;
        var allowance = Spend((action, account), max);
        if (allowance == Allowance.Record)
        {
            await RecordAsync(recordAs ?? account, action, target, detail);
            return;
        }
        _logger.LogInformation(
            "{Action} for {Account} from {Address} not written to the audit log: more than {Max} within an hour",
            action, account.Length > 0 ? account : "the address", address ?? "an unknown address", max);
        if (allowance == Allowance.RecordLast)
        {
            await RecordAsync(account, action, "more than the log records",
                $"over {max} within an hour; the rest of this hour's are not recorded");
        }
    }

    private Allowance Spend((string Action, string Username) key, int max)
    {
        var now = _time.GetUtcNow();
        lock (_budgets) // two entries per known account at most, so it stays small
        {
            if (!_budgets.TryGetValue(key, out var budget) || now - budget.WindowStart >= CapWindow)
            {
                _budgets[key] = budget = new Budget { WindowStart = now };
            }
            if (budget.Count > max)
            {
                return Allowance.Skip;
            }
            budget.Count++;
            return budget.Count > max ? Allowance.RecordLast : Allowance.Record;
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
    /// personal vault (everyone who has opened Harpo does) or has, or had, a
    /// membership anywhere. Otherwise <see cref="UnknownAccount"/>.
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
            // Both are always asked, so a known name takes no fewer queries.
            var isMember = await db.GroupMembers.AnyAsync(m => m.Username == username);
            var ownsVault = await db.Groups.AnyAsync(g => g.OwnerUsername == username);
            return isMember || ownsVault ? username : UnknownAccount;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not check whether a failed sign-in named a known account");
            return UnknownAccount;
        }
    }
}
