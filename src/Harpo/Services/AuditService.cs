using Harpo.Data;
using Harpo.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

public class AuditOptions
{
    /// <summary>Whether THIS site records audit events. Replicated events from other sites are always stored and shown.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Hard-delete events older than this. 0 keeps them forever.</summary>
    public int RetentionDays { get; set; } = 365;

    /// <summary>Whether this site also records sign-ins, sign-outs and refused attempts (see <see cref="SignInAudit"/>). Needs <see cref="Enabled"/>.</summary>
    public bool SignIns { get; set; } = true;
}

/// <summary>
/// Records and serves the audit trail. Recording is deliberately fail-open: an
/// audit-write failure is logged loudly but never blocks the user's operation.
/// </summary>
public class AuditService
{
    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly AuditOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<AuditService> _logger;
    private readonly SessionService _sessions;
    private readonly IHttpContextAccessor? _httpContextAccessor;

    public AuditService(
        IDbContextFactory<HarpoDbContext> dbFactory,
        IOptions<AuditOptions> options,
        TimeProvider time,
        ILogger<AuditService> logger,
        SessionService sessions,
        IHttpContextAccessor? httpContextAccessor = null)
    {
        _dbFactory = dbFactory;
        _options = options.Value;
        _time = time;
        _logger = logger;
        _sessions = sessions;
        _httpContextAccessor = httpContextAccessor;
    }

    public bool Enabled => _options.Enabled;
    public int RetentionDays => _options.RetentionDays;

    /// <param name="occurredAtUtc">When it happened, if that was not just now.</param>
    public async Task RecordAsync(
        UserContext user, string action, string target,
        string detail = "", Guid? groupId = null, Guid? entryId = null, DateTime? occurredAtUtc = null)
    {
        if (!_options.Enabled)
        {
            return;
        }
        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            Add(db, user, action, target, detail, groupId, entryId, occurredAtUtc);
            await db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to record audit event {Action} for {User}", action, user.Username);
        }
    }

    /// <summary>As <see cref="RecordAsync"/>, for the caller to save together with something else.</summary>
    internal void Add(
        HarpoDbContext db, UserContext user, string action, string target,
        string detail = "", Guid? groupId = null, Guid? entryId = null, DateTime? occurredAtUtc = null)
    {
        if (!_options.Enabled)
        {
            return;
        }
        db.AuditEvents.Add(new AuditEvent
        {
            Id = Guid.NewGuid(),
            OccurredAtUtc = occurredAtUtc ?? _time.GetUtcNow().UtcDateTime,
            Username = user.Username,
            Action = action,
            GroupId = groupId,
            EntryId = entryId,
            Target = target,
            Detail = detail,
            ClientAddress = LoginThrottle.NormalizeAddress(
                _httpContextAccessor?.HttpContext?.Connection.RemoteIpAddress) ?? "",
        });
    }

    /// <summary>Newest-first page of the trail; site admins only.</summary>
    public async Task<List<AuditEvent>> GetEventsAsync(
        UserContext user, AuditCursor? before = null, int take = 100,
        AuditCategory category = AuditCategory.All, CancellationToken ct = default)
    {
        RequireSiteAdmin(user);
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var query = db.AuditEvents.AsNoTracking();
        if (before is { } cursor)
        {
            // The cursor spans the whole sort order (timestamp, then id): events
            // sharing a timestamp across a page boundary must not be skipped.
            var (at, id) = (cursor.OccurredAtUtc, cursor.Id);
            query = query.Where(e => e.OccurredAtUtc < at || (e.OccurredAtUtc == at && e.Id.CompareTo(id) < 0));
        }
        // Filtered in the query, not after paging, so "older events" pages
        // through the chosen category instead of through everything.
        return await InCategory(query, category)
            .OrderByDescending(e => e.OccurredAtUtc)
            .ThenByDescending(e => e.Id)
            .Take(Math.Clamp(take, 1, 500))
            .ToListAsync(ct);
    }

    /// <summary>
    /// One numbered page of the trail, newest first, of one category and
    /// matching <paramref name="search"/> (in the user, action, target, detail
    /// or address; case-insensitive for ASCII letters, as SQLite's LIKE is). Both filters run
    /// in the query, so the pages and the total cover every event, not only
    /// those already on screen. A page past the end gives the last page.
    /// </summary>
    public async Task<AuditPage> GetEventPageAsync(
        UserContext user, AuditCategory category = AuditCategory.All, string? search = null,
        int page = 1, int pageSize = 50, CancellationToken ct = default)
    {
        RequireSiteAdmin(user);
        await _sessions.RequireLiveAsync(user, ct);
        pageSize = Math.Clamp(pageSize, 1, 500);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var query = InCategory(db.AuditEvents.AsNoTracking(), category);
        var term = search?.Trim() ?? "";
        if (term.Length > 0)
        {
            var pattern = "%" + term.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_") + "%";
            query = query.Where(e =>
                EF.Functions.Like(e.Username, pattern, @"\")
                || EF.Functions.Like(e.Action, pattern, @"\")
                || EF.Functions.Like(e.Target, pattern, @"\")
                || EF.Functions.Like(e.Detail, pattern, @"\")
                || EF.Functions.Like(e.ClientAddress, pattern, @"\"));
        }
        var total = await query.CountAsync(ct);
        var pageCount = Math.Max(1, (total + pageSize - 1) / pageSize);
        page = Math.Clamp(page, 1, pageCount);
        var items = await query
            .OrderByDescending(e => e.OccurredAtUtc)
            .ThenByDescending(e => e.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
        return new AuditPage(items, page, pageCount, total);
    }

    private static IQueryable<AuditEvent> InCategory(IQueryable<AuditEvent> query, AuditCategory category)
    {
        string[] named =
            [.. AuditActions.Reveals, .. AuditActions.Deletions, .. AuditActions.Background, .. AuditActions.SignIns];
        return category switch
        {
            AuditCategory.Reveals => query.Where(e => AuditActions.Reveals.Contains(e.Action)),
            AuditCategory.Deletions => query.Where(e => AuditActions.Deletions.Contains(e.Action)),
            AuditCategory.Background => query.Where(e => AuditActions.Background.Contains(e.Action)),
            AuditCategory.SignIns => query.Where(e => AuditActions.SignIns.Contains(e.Action)),
            AuditCategory.Changes => query.Where(e => !named.Contains(e.Action)),
            _ => query,
        };
    }

    public async Task<int> CountAsync(UserContext user, CancellationToken ct = default)
    {
        RequireSiteAdmin(user);
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.AuditEvents.CountAsync(ct);
    }

    /// <summary>Applies the retention policy. Returns the number of purged events.</summary>
    public async Task<int> PurgeExpiredAsync(CancellationToken ct = default)
    {
        if (_options.RetentionDays <= 0)
        {
            return 0;
        }
        var cutoff = _time.GetUtcNow().UtcDateTime.AddDays(-_options.RetentionDays);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var purged = await db.AuditEvents.Where(e => e.OccurredAtUtc < cutoff).ExecuteDeleteAsync(ct);
        if (purged > 0)
        {
            _logger.LogInformation("Audit retention purged {Count} events older than {Days} days", purged, _options.RetentionDays);
        }
        return purged;
    }

    private static void RequireSiteAdmin(UserContext user)
    {
        if (!user.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can read the audit log.");
        }
    }
}

/// <summary>Applies audit retention shortly after startup and then once a day.</summary>
public class AuditRetentionService : BackgroundService
{
    private readonly AuditService _audit;
    private readonly ILogger<AuditRetentionService> _logger;

    public AuditRetentionService(AuditService audit, ILogger<AuditRetentionService> logger)
    {
        _audit = audit;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
            using var timer = new PeriodicTimer(TimeSpan.FromHours(24));
            do
            {
                try
                {
                    await _audit.PurgeExpiredAsync(stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "Audit retention sweep failed");
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
        {
        }
    }
}

/// <summary>One page of <see cref="AuditService.GetEventPageAsync"/>; <see cref="Total"/> counts every matching event.</summary>
public sealed record AuditPage(List<AuditEvent> Items, int Page, int PageCount, int Total);

/// <summary>Position in the newest-first audit order; pass the last row of a page to fetch the next.</summary>
public readonly record struct AuditCursor(DateTime OccurredAtUtc, Guid Id)
{
    public static AuditCursor Of(AuditEvent e) => new(e.OccurredAtUtc, e.Id);
}
