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
///  - failures and blocks are capped per site and hour, so that an attack from
///    many addresses (or with the throttle switched off) cannot fill the
///    database of every site.
///
/// Fail-open like the rest of the trail: nothing here can stop a sign-in.
/// </summary>
public sealed class SignInAudit
{
    /// <summary>Stands in for a typed username that belongs to no account Harpo knows.</summary>
    public const string UnknownAccount = "(unknown account)";

    /// <summary>The most events of one kind (failures, blocks) this site records in an hour.</summary>
    public const int MaxPerHour = 200;

    private static readonly TimeSpan CapWindow = TimeSpan.FromHours(1);

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly AuditService _audit;
    private readonly AuditOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<SignInAudit> _logger;
    private readonly Dictionary<string, Budget> _budgets = new(StringComparer.Ordinal);

    private sealed class Budget
    {
        public DateTimeOffset WindowStart;
        public int Count;
    }

    private enum Allowance { Record, RecordLast, Skip }

    public SignInAudit(
        IDbContextFactory<HarpoDbContext> dbFactory, AuditService audit,
        IOptions<AuditOptions> options, TimeProvider time, ILogger<SignInAudit> logger)
    {
        _dbFactory = dbFactory;
        _audit = audit;
        _options = options.Value;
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
    public async Task FailedAsync(string typedUsername, IReadOnlyList<LoginBlock> blocks)
    {
        if (!Enabled)
        {
            return;
        }
        // Looked up whether or not it will be shown, so that known and unknown
        // names cost the same.
        var account = await KnownAccountAsync(typedUsername);
        await RecordCappedAsync(account, AuditActions.LoginFailure, "sign-in", "");
        foreach (var block in blocks)
        {
            // An address is blocked for failures against any number of accounts,
            // so that event names none; the address is in its own column.
            var ofAccount = block.Kind == LoginBlock.Account;
            await RecordCappedAsync(ofAccount ? account : "", AuditActions.LoginBlocked, block.Kind,
                $"for {block.Duration.TotalMinutes:0} minutes, after too many failed sign-ins");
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
                count == 1 ? "1 session" : $"{count} sessions");
        }
    }

    private Task RecordAsync(string username, string action, string target, string detail = "") =>
        _audit.RecordAsync(new UserContext(username, username, IsSiteAdmin: false), action, target, detail);

    private async Task RecordCappedAsync(string username, string action, string target, string detail)
    {
        switch (Spend(action))
        {
            case Allowance.Record:
                await RecordAsync(username, action, target, detail);
                break;
            case Allowance.RecordLast:
                _logger.LogWarning(
                    "More than {Max} {Action} events within an hour; the rest of this hour's are not written to the audit log",
                    MaxPerHour, action);
                await RecordAsync("", action, "more than the log records",
                    $"over {MaxPerHour} within an hour; the rest of this hour's are not recorded");
                break;
        }
    }

    private Allowance Spend(string action)
    {
        var now = _time.GetUtcNow();
        lock (_budgets)
        {
            if (!_budgets.TryGetValue(action, out var budget) || now - budget.WindowStart >= CapWindow)
            {
                _budgets[action] = budget = new Budget { WindowStart = now };
            }
            if (budget.Count > MaxPerHour)
            {
                return Allowance.Skip;
            }
            budget.Count++;
            return budget.Count > MaxPerHour ? Allowance.RecordLast : Allowance.Record;
        }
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
