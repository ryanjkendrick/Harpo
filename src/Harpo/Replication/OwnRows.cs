using System.Globalization;
using System.Text.RegularExpressions;
using Harpo.Data;
using Microsoft.EntityFrameworkCore;
using Group = Harpo.Data.Group;

namespace Harpo.Replication;

/// <summary>
/// Notices that this site was restored from a backup, and keeps its changes apart from
/// those it no longer knows of.
/// <para>
/// Rows are numbered by the site that wrote them, and a site only asks for higher numbers
/// than it has. A restored site numbers its changes above all it gave out before (see
/// <see cref="SiteCounter.Take"/>). But a site that takes those never asks for a lower one it
/// had missed, and if the clock was set back, numbers may be used a second time, which others
/// take for rows they have: they would differ for good. So every site gets its own rows back once from each peer
/// (that is what the marks here count). If there is one it does not know, it was restored.
/// From then on it writes under a new name, such as <c>hq~20261224061500</c>, whose numbers
/// nobody has seen, and everything in doubt is sent again under that name. Its old name
/// becomes one like any other site's.
/// </para>
/// </summary>
public static partial class OwnRows
{
    private const string NamesId = "own-names", MarkPrefix = "own-mark:", BasePrefix = "own-mark-base:";

    /// <summary>The streams of tables with marks of their own: the first tables, the accounts, and those that came later.</summary>
    internal static readonly string[] Streams = ["", "accounts", .. ReplicatedTables.Streams.Keys];

    [GeneratedRegex(@"~\d{14}\z")]
    private static partial Regex Suffix();

    /// <summary>The site behind a name rows are written under: what people know it by.</summary>
    public static string SiteOf(string origin) => Suffix().Replace(origin, "");

    /// <summary>The names this site has written under, the current one last.</summary>
    internal static async Task<List<string>> NamesAsync(HarpoDbContext db, CancellationToken ct)
    {
        var stored = db.SiteSettings.Local.FirstOrDefault(s => s.Id == NamesId)
            ?? await db.SiteSettings.SingleOrDefaultAsync(s => s.Id == NamesId, ct);
        var names = stored?.Value.Split('\n').ToList();
        return names is not null && names.Contains(db.SiteId) ? names : [db.SiteId]; // not if the site was given another id
    }

    /// <summary>
    /// Takes over names in a response that this site has written under and does not know:
    /// it was restored to before it took them. Returns whether there were any.
    /// </summary>
    internal static async Task<bool> RecallNamesAsync(HarpoDbContext db, PullResponse response, CancellationToken ct)
    {
        var names = await NamesAsync(db, ct);
        var recalled = Streams.SelectMany(s => Received(response, s)).Select(r => r.OriginSiteId).Distinct()
            .Where(o => o != db.SiteId && SiteOf(o) == db.SiteId && !names.Contains(o)).Order(StringComparer.Ordinal).ToList();
        if (recalled.Count == 0)
        {
            return false;
        }
        await SetAsync(db, NamesId, string.Join('\n', names[..^1].Concat(recalled).Append(names[^1])), ct);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Continues under a new name.</summary>
    internal static async Task<string> RenameAsync(HarpoDbContext db, DateTime now, CancellationToken ct)
    {
        var names = await NamesAsync(db, ct);
        string name;
        do
        {
            // Later names sort after earlier ones: of two equally old versions of a row, the last name's wins.
            name = $"{db.SiteId}~{now.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)}";
            now = now.AddSeconds(1);
        } while (string.CompareOrdinal(name, names.Max(StringComparer.Ordinal)) <= 0);
        await SetAsync(db, NamesId, string.Join('\n', names.Append(name)), ct);
        return name;
    }

    /// <summary>Up to which number a peer is known to agree with this site about its own rows.</summary>
    internal static async Task<long> MarkAsync(HarpoDbContext db, string stream, string name, string peer, CancellationToken ct) =>
        await GetAsync(db, MarkId(stream, name, peer), ct)
        ?? (name == db.SiteId ? await GetAsync(db, BasePrefix + stream, ct) : null)
        ?? 0;

    internal static Task SetMarkAsync(HarpoDbContext db, string stream, string name, string peer, long mark, CancellationToken ct) =>
        SetAsync(db, MarkId(stream, name, peer), mark.ToString(CultureInfo.InvariantCulture), ct);

    /// <summary>
    /// Where the marks start, noted at the first start with this version and before
    /// anything is written. A database from an earlier version starts at what it has, or
    /// its peers would send back everything the site ever wrote.
    /// </summary>
    public static async Task PrepareAsync(IDbContextFactory<HarpoDbContext> factory, CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        if (await db.SiteSettings.AnyAsync(s => s.Id == BasePrefix, ct))
        {
            return;
        }
        var highest = (await db.SiteCounters.SingleOrDefaultAsync(ct))?.NextSeq - 1 ?? 0;
        foreach (var stream in Streams)
        {
            await SetAsync(db, BasePrefix + stream, highest.ToString(CultureInfo.InvariantCulture), ct);
        }
        await db.SaveChangesAsync(ct);
    }

    private static string MarkId(string stream, string name, string peer) => $"{MarkPrefix}{stream}:{name}:{peer}";

    private static async Task<long?> GetAsync(HarpoDbContext db, string id, CancellationToken ct) =>
        await db.SiteSettings.AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct) is { } setting
            ? long.Parse(setting.Value, CultureInfo.InvariantCulture) : null;

    private static async Task SetAsync(HarpoDbContext db, string id, string value, CancellationToken ct)
    {
        var setting = await db.SiteSettings.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (setting is null)
        {
            db.SiteSettings.Add(setting = new SiteSetting { Id = id });
        }
        setting.Value = value;
    }

    /// <summary>
    /// Whether a peer has a row this site wrote and does not know, or knows under that
    /// number as something else. <paramref name="received"/>: the peer's rows of one stream
    /// with one of this site's names, before they are merged.
    /// </summary>
    internal static async Task<bool> AnyForgottenAsync(
        HarpoDbContext db, string stream, string name, long since, List<IReplicatedRow> received, CancellationToken ct)
    {
        var written = (await WrittenAsync(db, stream, name, since, received.Max(r => r.OriginSeq), ct)).ToDictionary(r => r.OriginSeq);
        foreach (var row in received)
        {
            if (written.TryGetValue(row.OriginSeq, out var same))
            {
                if (KeyOf(same) != KeyOf(row) || same.UpdatedAtUtc != row.UpdatedAtUtc)
                {
                    return true;
                }
                continue;
            }
            var local = await LocalAsync(db, row, ct);
            if (local is null ? await IsMissedAsync(db, row, ct) : ReplicationEngine.IncomingWins(row, local))
            {
                return true;
            }
        }
        return false;

        static (Type, Guid) KeyOf(IReplicatedRow row) => (row.GetType(), (Guid)row.GetType().GetProperty("Id")!.GetValue(row)!);
    }

    /// <summary>Whether a row that is not here should be: some are deleted for good, and that is not forgetting.</summary>
    private static async Task<bool> IsMissedAsync(HarpoDbContext db, IReplicatedRow row, CancellationToken ct) => row switch
    {
        // The history of a purged entry.
        PasswordRevision x => !await db.PasswordEntries.AnyAsync(e => e.Id == x.EntryId && e.IsPurged, ct),
        // Audit events past their time: then there is no older one here either.
        AuditEvent x => await db.AuditEvents.AnyAsync(e => e.OccurredAtUtc < x.OccurredAtUtc, ct),
        _ => true,
    };

    /// <summary>Gives rows new numbers under this site's current name, so that every site gets them. Their times stay.</summary>
    internal static async Task<int> SendAgainAsync(HarpoDbContext db, string stream, string name, long since, DateTime now, CancellationToken ct)
    {
        var rows = await WrittenAsync(db, stream, name, since, long.MaxValue, ct);
        if (rows.Count == 0)
        {
            return 0;
        }
        var current = (await NamesAsync(db, ct))[^1];
        var counter = await db.SiteCounters.SingleAsync(ct);
        foreach (var row in rows)
        {
            (row.OriginSiteId, row.OriginSeq) = (current, counter.Take(now));
        }
        return rows.Count;
    }

    private static async Task<List<IReplicatedRow>> WrittenAsync(
        HarpoDbContext db, string stream, string name, long since, long upTo, CancellationToken ct)
    {
        var rows = new List<IReplicatedRow>();
        if (stream.Length == 0)
        {
            await AddAsync(db.Groups);
            await AddAsync(db.GroupMembers);
            await AddAsync(db.PasswordEntries);
            await AddAsync(db.PasswordRevisions);
            await AddAsync(db.AuditEvents);
            await AddAsync(db.CustomIcons);
        }
        foreach (var table in TablesOf(stream))
        {
            rows.AddRange(await table.WrittenAsync(db, name, since, upTo, ct));
        }
        return rows.OrderBy(r => r.OriginSeq).ToList();

        async Task AddAsync<T>(IQueryable<T> table) where T : class, IReplicatedRow => rows.AddRange(
            await table.Where(x => x.OriginSiteId == name && x.OriginSeq > since && x.OriginSeq <= upTo).ToListAsync(ct));
    }

    private static async Task<IReplicatedRow?> LocalAsync(HarpoDbContext db, IReplicatedRow row, CancellationToken ct) => row switch
    {
        Group x => await db.Groups.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        GroupMember x => await db.GroupMembers.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        PasswordEntry x => await db.PasswordEntries.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        PasswordRevision x => await db.PasswordRevisions.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        AuditEvent x => await db.AuditEvents.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        CustomIcon x => await db.CustomIcons.SingleOrDefaultAsync(l => l.Id == x.Id, ct),
        _ => await ReplicatedTables.All.Select(t => t.LocalAsync(db, row, ct)).First(found => found is not null)!,
    };

    private static ReplicatedTable[] TablesOf(string stream) =>
        stream.Length == 0 ? [] : stream == "accounts" ? ReplicatedTables.Accounts : ReplicatedTables.Streams[stream];

    /// <summary>A stream's rows in a response.</summary>
    internal static IEnumerable<IReplicatedRow> Received(PullResponse response, string stream) => stream.Length > 0
        ? TablesOf(stream).SelectMany(t => t.Received(response))
        : response.Groups.Cast<IReplicatedRow>().Concat(response.Members).Concat(response.Entries)
            .Concat(response.Revisions).Concat(response.Audits).Concat(response.Icons);
}
