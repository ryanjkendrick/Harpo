using Harpo.Data;
using Harpo.Replication;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Services;

/// <summary>How someone came to know a password that is still in use.</summary>
[Flags]
public enum KnownHow
{
    /// <summary>No record of it, but they are or were a member of the group.</summary>
    None = 0,
    SetIt = 1,
    SawIt = 2,
    ExportedIt = 4,
    OfflineCopy = 8,
    /// <summary>They know it from another entry with the same password.</summary>
    SamePassword = 16,
}

/// <summary>An entry whose current password someone knows, or could have seen.</summary>
/// <param name="LastUtc">The latest time there is a record of; null when there is none.</param>
/// <param name="SameAs">For <see cref="KnownHow.SamePassword"/>: the other entry's name, or null if it is outside the caller's scope.</param>
/// <param name="TotpToo">They hold the entry's 2FA secret as well, and it has not been changed since.</param>
/// <param name="IsMember">Whether they are a member of the entry's group today.</param>
public sealed record KnownPassword(
    Guid EntryId, string Name, string Icon, Guid GroupId, string GroupName,
    KnownHow How, DateTime? LastUtc, string? SameAs, bool TotpToo, bool IsMember);

/// <param name="Former">Has been a member of a group in the caller's scope, and is not one of any now.</param>
public sealed record RotationPerson(string Username, string DisplayName, bool Former);

/// <param name="Known">There is a record of them knowing these.</param>
/// <param name="Possible">No record, but the password was in use while they were a member.</param>
/// <param name="EventsSinceUtc">The oldest audit event there is: nothing seen before it can show. Null when there are none.</param>
/// <param name="Recording">Whether this site records audit events.</param>
public sealed record RotationReport(
    RotationPerson Person, List<KnownPassword> Known, List<KnownPassword> Possible,
    DateTime? EventsSinceUtc, bool Recording);

/// <summary>
/// "Passwords to rotate": the shared passwords one person knows that are still in
/// use, worked out from the password history and the audit trail each time it is
/// opened. Nothing is stored for it. Rotating a password takes it off the list.
///
/// Each piece of evidence points at the revision that was current at that moment;
/// an entry is listed when its current password is one of those, compared by
/// fingerprint. That needs no decryption and also catches a password that was
/// changed back, and one used again on an entry the person never opened.
///
/// When in doubt an entry is listed: too long a list costs a few extra rotations,
/// too short a one leaves a former colleague with access. It never claims that a
/// password is safe, because the trail can have gaps.
///
/// Scope as in <see cref="HealthService"/>: site admins see every shared group,
/// group admins the groups they administer. Personal vaults never appear and are
/// not used as evidence either.
/// </summary>
public sealed class RotationService
{
    /// <summary>How far two sites' clocks are assumed to differ at most.</summary>
    private static readonly TimeSpan ClockMargin = TimeSpan.FromMinutes(5);

    private static readonly string[] Reveals = [AuditActions.PasswordReveal, AuditActions.PasswordCopy];
    private static readonly string[] HistoryReveals = [AuditActions.RevisionReveal, AuditActions.RevisionCopy];
    private static readonly string[] Evidence =
        [.. Reveals, .. HistoryReveals, AuditActions.VaultExport, AuditActions.SiteExport, AuditActions.OfflineSync];

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly HealthService _health;
    private readonly AuditService _audit;
    private readonly SessionService _sessions;

    public RotationService(
        IDbContextFactory<HarpoDbContext> dbFactory, HealthService health, AuditService audit, SessionService sessions)
    {
        _dbFactory = dbFactory;
        _health = health;
        _audit = audit;
        _sessions = sessions;
    }

    public bool Enabled => _health.Enabled;

    /// <summary>
    /// Everyone the report can be opened for: members and former members of the
    /// caller's groups, and anyone who has set, seen or exported a password in
    /// them. Null when the caller administers nothing.
    /// </summary>
    public async Task<List<RotationPerson>?> GetPeopleAsync(UserContext user, CancellationToken ct = default)
    {
        RequireEnabled();
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var scope = await ScopeAsync(db, user, ct);
        return scope is null ? null : await PeopleAsync(db, user, scope, ct);
    }

    /// <summary>The report for one of <see cref="GetPeopleAsync"/>; audited. Null when the caller administers nothing.</summary>
    public async Task<RotationReport?> GetReportAsync(UserContext user, string username, CancellationToken ct = default)
    {
        RequireEnabled();
        username = username.Trim().ToLowerInvariant();
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var scope = await ScopeAsync(db, user, ct);
        if (scope is null)
        {
            return null;
        }
        var person = (await PeopleAsync(db, user, scope, ct)).SingleOrDefault(p => p.Username == username)
            ?? throw new VaultNotFoundException($"Harpo has no record of '{username}' in your groups.");

        var report = await BuildAsync(db, person, scope, ct);
        await _audit.RecordAsync(user, AuditActions.ExposureReport, "passwords to rotate",
            detail: $"{username}: {report.Known.Count} known, {report.Possible.Count} more possible");
        return report;
    }

    private void RequireEnabled()
    {
        if (!Enabled)
        {
            throw new InvalidOperationException("The vault health report is disabled on this site.");
        }
    }

    /// <summary>The live shared groups the caller answers for, by id; null when there is nothing they administer.</summary>
    private static async Task<Dictionary<Guid, string>?> ScopeAsync(HarpoDbContext db, UserContext user, CancellationToken ct)
    {
        var groups = await db.Groups.AsNoTracking()
            .Where(g => !g.IsDeleted && g.OwnerUsername == "")
            .Select(g => new { g.Id, g.Name })
            .ToListAsync(ct);
        if (!user.IsSiteAdmin)
        {
            var administered = await db.GroupMembers
                .Where(m => !m.IsDeleted && m.Username == user.Username && m.Role == GroupRole.Admin)
                .Select(m => m.GroupId)
                .ToListAsync(ct);
            groups = groups.Where(g => administered.Contains(g.Id)).ToList();
            if (groups.Count == 0)
            {
                return null;
            }
        }
        return groups.ToDictionary(g => g.Id, g => g.Name);
    }

    private static async Task<List<RotationPerson>> PeopleAsync(
        HarpoDbContext db, UserContext user, Dictionary<Guid, string> scope, CancellationToken ct)
    {
        var members = (await db.GroupMembers.AsNoTracking()
                .Select(m => new { m.GroupId, m.Username, m.DisplayName, m.IsDeleted, m.UpdatedAtUtc })
                .ToListAsync(ct))
            .Where(m => scope.ContainsKey(m.GroupId))
            .GroupBy(m => m.Username, StringComparer.Ordinal)
            .ToDictionary(
                g => g.Key,
                g => new RotationPerson(g.Key,
                    g.OrderByDescending(m => m.UpdatedAtUtc).Select(m => m.DisplayName).FirstOrDefault(n => n.Length > 0) ?? g.Key,
                    Former: g.All(m => m.IsDeleted)),
                StringComparer.Ordinal);

        // Site admins open groups they were never added to, so also anyone who left a trace.
        var authors = await db.PasswordRevisions
            .Join(db.PasswordEntries, r => r.EntryId, e => e.Id, (r, e) => new { r.CreatedBy, e.GroupId })
            .Distinct().ToListAsync(ct);
        var readers = await db.AuditEvents
            .Where(e => e.GroupId != null && Evidence.Contains(e.Action))
            .Select(e => new { e.Username, GroupId = e.GroupId!.Value })
            .Distinct().ToListAsync(ct);
        var traces = authors.Where(a => scope.ContainsKey(a.GroupId)).Select(a => a.CreatedBy)
            .Concat(readers.Where(r => scope.ContainsKey(r.GroupId)).Select(r => r.Username));
        if (user.IsSiteAdmin)
        {
            // Everyone who has opened Harpo owns a personal vault.
            traces = traces.Concat(await db.Groups.Where(g => g.OwnerUsername != "").Select(g => g.OwnerUsername).ToListAsync(ct));
        }
        foreach (var username in traces.Where(u => u.Length > 0))
        {
            members.TryAdd(username, new RotationPerson(username, username, Former: false));
        }
        return members.Values.OrderBy(p => p.Username, StringComparer.Ordinal).ToList();
    }

    private sealed record Revision(Guid Id, Guid EntryId, DateTime CreatedAtUtc, string CreatedBy, string OriginSiteId, long OriginSeq)
    {
        public string? Fingerprint { get; set; }
    }

    private sealed record Knowledge(KnownHow How, DateTime LastUtc);

    private async Task<RotationReport> BuildAsync(
        HarpoDbContext db, RotationPerson person, Dictionary<Guid, string> scope, CancellationToken ct)
    {
        var name = person.Username;

        // Every shared group counts as evidence, also a deleted one or one outside
        // the caller's scope: a password known from there may be in use here.
        var shared = (await db.Groups.Where(g => g.OwnerUsername == "").Select(g => g.Id).ToListAsync(ct)).ToHashSet();
        var entries = (await db.PasswordEntries.AsNoTracking()
                .Where(e => !e.IsPurged)
                .Select(e => new
                {
                    e.Id, e.GroupId, e.Name, e.Icon, e.IsDeleted, e.CreatedBy, HasTotp = e.EncryptedTotpSecret != null,
                })
                .ToListAsync(ct))
            .Where(e => shared.Contains(e.GroupId))
            .ToList();
        var revisionsByEntry = (await db.PasswordRevisions.AsNoTracking()
                .Select(r => new Revision(r.Id, r.EntryId, r.CreatedAtUtc, r.CreatedBy, r.OriginSiteId, r.OriginSeq) { Fingerprint = r.Fingerprint })
                .ToListAsync(ct))
            .GroupBy(r => r.EntryId)
            .ToDictionary(
                g => g.Key,
                // Oldest first; the last is the current one (ordered as everywhere else).
                g => g.OrderBy(r => r.CreatedAtUtc)
                      .ThenBy(r => r.OriginSiteId, StringComparer.Ordinal)
                      .ThenBy(r => r.OriginSeq)
                      .ToList());
        var memberships = await db.GroupMembers.AsNoTracking()
            .Where(m => m.Username == name)
            .Select(m => new { m.GroupId, m.IsDeleted, m.UpdatedAtUtc })
            .ToDictionaryAsync(m => m.GroupId, ct);
        var events = await db.AuditEvents.AsNoTracking()
            .Where(e => (e.Username == name && Evidence.Contains(e.Action))
                        || e.Action == AuditActions.TotpChange || e.Action == AuditActions.PersonalTakeover)
            .Select(e => new { e.Action, e.Username, e.EntryId, e.GroupId, e.OccurredAtUtc, e.OriginSiteId, e.Detail })
            .ToListAsync(ct);
        var eventsSince = await db.AuditEvents.MinAsync(e => (DateTime?)e.OccurredAtUtc, ct);

        // A personal vault taken over is a shared group from then on, not before.
        var sharedSince = events.Where(e => e.Action == AuditActions.PersonalTakeover && e.GroupId != null)
            .GroupBy(e => e.GroupId!.Value).ToDictionary(g => g.Key, g => g.Max(e => e.OccurredAtUtc));
        var totpChanges = events.Where(e => e.Action == AuditActions.TotpChange && e.EntryId != null)
            .GroupBy(e => e.EntryId!.Value).ToDictionary(g => g.Key, g => g.MaxBy(e => e.OccurredAtUtc)!);
        var reveals = events.Where(e => Reveals.Contains(e.Action) && e.EntryId != null)
            .GroupBy(e => e.EntryId!.Value).ToDictionary(g => g.Key, g => new Times(g.Select(e => (OwnRows.SiteOf(e.OriginSiteId), e.OccurredAtUtc))));
        var historyReveals = events.Where(e => HistoryReveals.Contains(e.Action) && e.EntryId != null).ToLookup(e => e.EntryId!.Value);
        var vaultExports = events.Where(e => e.Action == AuditActions.VaultExport && e.GroupId != null)
            .GroupBy(e => e.GroupId!.Value).ToDictionary(g => g.Key, g => new Times(g.Select(e => (OwnRows.SiteOf(e.OriginSiteId), e.OccurredAtUtc))));
        var siteExports = new Times(events.Where(e => e.Action == AuditActions.SiteExport).Select(e => (OwnRows.SiteOf(e.OriginSiteId), e.OccurredAtUtc)));
        var syncs = new Times(events.Where(e => e.Action == AuditActions.OfflineSync).Select(e => (OwnRows.SiteOf(e.OriginSiteId), e.OccurredAtUtc)));

        var known = new Dictionary<Guid, Knowledge>(); // by revision
        var possible = new HashSet<Guid>();            // revisions in use while they were a member
        var bulk = new Dictionary<Guid, DateTime>();   // by entry: the last export or offline copy that held it

        foreach (var entry in entries)
        {
            if (!revisionsByEntry.TryGetValue(entry.Id, out var revisions))
            {
                continue; // still replicating; no password yet
            }
            var membership = memberships.GetValueOrDefault(entry.GroupId);
            // An offline copy holds the groups they were in. The event does not say
            // which, and joining again overwrites when they first joined, so any sync
            // before they were last removed counts.
            var memberUntil = membership is null ? DateTime.MinValue
                : membership.IsDeleted ? membership.UpdatedAtUtc + ClockMargin : DateTime.MaxValue;
            var notBefore = sharedSince.GetValueOrDefault(entry.GroupId, DateTime.MinValue);
            var exports = vaultExports.GetValueOrDefault(entry.GroupId);
            var seen = reveals.GetValueOrDefault(entry.Id);

            void Note(Revision revision, KnownHow how, DateTime? at)
            {
                if (at is { } time)
                {
                    known[revision.Id] = known.TryGetValue(revision.Id, out var so)
                        ? new Knowledge(so.How | how, time > so.LastUtc ? time : so.LastUtc)
                        : new Knowledge(how, time);
                }
            }

            for (var i = 0; i < revisions.Count; i++)
            {
                var revision = revisions[i];
                var next = i + 1 < revisions.Count ? revisions[i + 1] : null;
                DateTime? During(Times? times, DateTime from, DateTime to) => times?.LastWithin(revision, next, from, to);

                if (revision.CreatedBy == name)
                {
                    Note(revision, KnownHow.SetIt, revision.CreatedAtUtc);
                }
                // A reveal showed something, so one from before the first revision
                // (whose time an import on two sites can move) showed that one.
                var seenAt = During(seen, DateTime.MinValue, DateTime.MaxValue) ?? (i == 0 ? seen?.LastBefore(revision.CreatedAtUtc) : null);
                Note(revision, KnownHow.SawIt, seenAt);

                var exported = Later(During(exports, DateTime.MinValue, DateTime.MaxValue), During(siteExports, notBefore, DateTime.MaxValue));
                Note(revision, KnownHow.ExportedIt, exported);
                var synced = membership is null ? null : During(syncs, DateTime.MinValue, memberUntil);
                Note(revision, KnownHow.OfflineCopy, synced);
                if (Later(exported, synced) is { } copied && copied > bulk.GetValueOrDefault(entry.Id))
                {
                    bulk[entry.Id] = copied;
                }

                if (membership is not null && revision.CreatedAtUtc <= (membership.IsDeleted ? memberUntil : DateTime.MaxValue))
                {
                    possible.Add(revision.Id);
                }
            }
            foreach (var e in historyReveals[entry.Id])
            {
                // The event describes the old value by when it was set and by whom.
                var shown = revisions.LastOrDefault(r => e.Detail == VaultService.DescribeHistoricalValue(r.CreatedAtUtc, r.CreatedBy))
                    ?? revisions.LastOrDefault(r => r.CreatedAtUtc <= e.OccurredAtUtc + ClockMargin) ?? revisions[0];
                Note(shown, KnownHow.SawIt, e.OccurredAtUtc);
            }
        }

        var entriesById = entries.ToDictionary(e => e.Id);
        var current = entries.Where(e => !e.IsDeleted && scope.ContainsKey(e.GroupId) && revisionsByEntry.ContainsKey(e.Id))
            .Select(e => (Entry: e, Revision: revisionsByEntry[e.Id][^1]))
            .ToList();
        var relevant = revisionsByEntry.Values.SelectMany(r => r).Where(r => known.ContainsKey(r.Id) || possible.Contains(r.Id));
        await FillFingerprintsAsync(db, relevant.Concat(current.Select(c => c.Revision)).Distinct().Where(r => r.Fingerprint is null).ToList(), ct);

        var knownPrints = revisionsByEntry.Values.SelectMany(r => r)
            .Where(r => r.Fingerprint is not null && known.ContainsKey(r.Id))
            .ToLookup(r => r.Fingerprint!, StringComparer.Ordinal);

        var listed = new List<KnownPassword>();
        var unrecorded = new List<KnownPassword>();
        foreach (var (entry, now) in current)
        {
            var isMember = memberships.GetValueOrDefault(entry.GroupId) is { IsDeleted: false };
            KnownPassword Row(KnownHow how, DateTime? last, string? sameAs, bool totpToo) =>
                new(entry.Id, entry.Name, entry.Icon, entry.GroupId, scope[entry.GroupId], how, last, sameAs, totpToo, isMember);

            var same = now.Fingerprint is null ? [] : knownPrints[now.Fingerprint].ToList();
            // This entry's own revisions: the current one, and older ones with the same password.
            var own = same.Where(r => r.EntryId == entry.Id).Select(r => known[r.Id]).ToList();
            if (own.Count == 0 && known.TryGetValue(now.Id, out var direct))
            {
                own.Add(direct); // no fingerprint to go by
            }
            if (own.Count > 0)
            {
                listed.Add(Row(own.Aggregate(KnownHow.None, (how, k) => how | k.How), own.Max(k => k.LastUtc), null, TotpToo()));
            }
            else if (same.Count > 0)
            {
                // Named only if the caller could see that entry anyway.
                var visible = same.Select(r => entriesById[r.EntryId]).FirstOrDefault(e => !e.IsDeleted && scope.ContainsKey(e.GroupId));
                listed.Add(Row(KnownHow.SamePassword, same.Max(r => known[r.Id].LastUtc), visible?.Name, TotpToo()));
            }
            else if (revisionsByEntry[entry.Id].Any(r => possible.Contains(r.Id)
                         && (r.Id == now.Id || (r.Fingerprint is not null && r.Fingerprint == now.Fingerprint))))
            {
                unrecorded.Add(Row(KnownHow.None, null, null, TotpToo()));
            }

            // Exports and offline copies hold the 2FA secret itself, and whoever set
            // it had it in hand; seeing a six-digit code does not count.
            bool TotpToo()
            {
                if (!entry.HasTotp)
                {
                    return false;
                }
                var change = totpChanges.GetValueOrDefault(entry.Id);
                return (change?.Username ?? entry.CreatedBy) == name
                    || (bulk.TryGetValue(entry.Id, out var copied) && (change is null || copied + ClockMargin >= change.OccurredAtUtc));
            }
        }

        static List<KnownPassword> Sorted(List<KnownPassword> rows) =>
            [.. rows.OrderBy(r => r.GroupName, StringComparer.CurrentCultureIgnoreCase).ThenBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase)];
        return new RotationReport(person, Sorted(listed), Sorted(unrecorded), eventsSince, _audit.Enabled);
    }

    private static DateTime? Later(DateTime? a, DateTime? b) => a is null ? b : b is null || a > b ? a : b;

    /// <summary>Passwords from before fingerprints existed get one now, once, as in the health report.</summary>
    private async Task FillFingerprintsAsync(HarpoDbContext db, List<Revision> missing, CancellationToken ct)
    {
        foreach (var some in missing.Chunk(500))
        {
            var ids = some.Select(r => r.Id).ToList();
            var rows = await db.PasswordRevisions.AsNoTracking().Where(r => ids.Contains(r.Id)).ToListAsync(ct);
            await _health.HealMissingAnalysisAsync(rows, ct);
            var prints = rows.ToDictionary(r => r.Id, r => r.Fingerprint);
            foreach (var revision in some)
            {
                revision.Fingerprint = prints.GetValueOrDefault(revision.Id);
            }
        }
    }

    /// <summary>
    /// When something happened, by the site whose clock says so. Kept sorted: a
    /// device can sync its offline copy thousands of times, and every revision asks.
    /// </summary>
    private sealed class Times(IEnumerable<(string Site, DateTime At)> events)
    {
        private readonly List<(string Site, DateTime[] At)> _bySite =
            [.. events.GroupBy(e => e.Site).Select(g => (g.Key, g.Select(e => e.At).Order().ToArray()))];

        /// <summary>
        /// The last time while <paramref name="revision"/> was the current one, and
        /// within the bounds. Clocks of different sites get <see cref="ClockMargin"/> either way.
        /// </summary>
        public DateTime? LastWithin(Revision revision, Revision? next, DateTime from, DateTime to)
        {
            DateTime? last = null;
            foreach (var (site, at) in _bySite)
            {
                var start = site == OwnRows.SiteOf(revision.OriginSiteId) ? revision.CreatedAtUtc : revision.CreatedAtUtc - ClockMargin;
                var end = next is null ? DateTime.MaxValue
                    : site == OwnRows.SiteOf(next.OriginSiteId) ? next.CreatedAtUtc : next.CreatedAtUtc + ClockMargin;
                last = Later(last, Last(at, start > from ? start : from, end < to ? end : to));
            }
            return last;
        }

        public DateTime? LastBefore(DateTime end)
        {
            DateTime? last = null;
            foreach (var (_, at) in _bySite)
            {
                last = Later(last, Last(at, DateTime.MinValue, end));
            }
            return last;
        }

        private static DateTime? Last(DateTime[] sorted, DateTime start, DateTime end)
        {
            var index = Array.BinarySearch(sorted, end);
            index = index < 0 ? ~index : index;
            while (index > 0 && sorted[index - 1] >= end)
            {
                index--; // several at exactly the end
            }
            return index > 0 && sorted[index - 1] >= start ? sorted[index - 1] : null;
        }
    }
}
