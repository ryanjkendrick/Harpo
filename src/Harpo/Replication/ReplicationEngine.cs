using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Replication;

/// <summary>
/// Core replication logic, used by both sides of a sync:
///  - <see cref="BuildResponseAsync"/> answers a peer's pull (server side);
///  - <see cref="ApplyAsync"/> merges a peer's response into the local store (client side).
///
/// Rows are state-based: each carries (OriginSiteId, OriginSeq, UpdatedAtUtc). Conflicts
/// resolve last-writer-wins on UpdatedAtUtc with a deterministic tie-break, so any two
/// sites that have seen the same set of writes converge to identical data. Password
/// revisions are append-only and merge as a simple union — concurrent password changes
/// on different sites both survive in history.
/// </summary>
public class ReplicationEngine
{
    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly ReplicationOptions _options;
    private readonly string _siteId;
    private readonly ILogger<ReplicationEngine> _logger;
    private readonly CryptoService _crypto;
    private readonly TimeProvider _time;
    private readonly DatabaseScrubber? _scrubber;

    public ReplicationEngine(
        IDbContextFactory<HarpoDbContext> dbFactory,
        IOptions<ReplicationOptions> options,
        IOptions<SiteOptions> site,
        ILogger<ReplicationEngine> logger,
        CryptoService crypto,
        TimeProvider? time = null,
        DatabaseScrubber? scrubber = null)
    {
        _dbFactory = dbFactory;
        _options = options.Value;
        _siteId = site.Value.SiteId;
        _logger = logger;
        _crypto = crypto;
        _time = time ?? TimeProvider.System;
        _scrubber = scrubber;
    }

    /// <summary>
    /// Set after an <see cref="ApplyAsync"/> that erased anything (a purge arrived):
    /// how many rows it erased or removed. For tests and logs.
    /// </summary>
    public int LastErased { get; private set; }

    /// <summary>
    /// During a master key rotation, rows from not-yet-rotated peers arrive
    /// encrypted under a previous key. Re-encrypt them under the active key on
    /// the way in (stamps are untouched, so this never re-replicates as an
    /// edit) — that way the store converges to active-key-only ciphertext
    /// without waiting for the next restart's sweep. Blobs matching no
    /// configured key are stored as received.
    /// </summary>
    private bool TryHeal(string encrypted, out string healed, out string plaintext)
    {
        healed = encrypted;
        plaintext = "";
        if (!_crypto.HasPreviousKeys)
        {
            return false;
        }
        if (!_crypto.TryDecrypt(encrypted, out plaintext, out var underActiveKey) || underActiveKey)
        {
            return false;
        }
        healed = _crypto.Encrypt(plaintext);
        return true;
    }

    public string SiteId => _siteId;

    /// <summary>The high-watermark vector this site advertises when pulling from peers.</summary>
    public async Task<Dictionary<string, long>> GetVectorAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var vector = await db.PeerCursors.ToDictionaryAsync(c => c.OriginSiteId, c => c.LastSeq, ct);
        var counter = await db.SiteCounters.SingleOrDefaultAsync(ct);
        vector[_siteId] = counter is null ? 0 : counter.NextSeq - 1;
        return vector;
    }

    /// <summary>
    /// The same for the account tables. This site's own mark comes from the rows
    /// themselves and not from the sequence counter, which also moves for every
    /// other kind of row: after a restore from a backup, those may come back from
    /// a peer that has no accounts to send, and the mark must not run ahead.
    /// </summary>
    public async Task<Dictionary<string, long>> GetAccountVectorAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var vector = await db.AccountCursors.ToDictionaryAsync(c => c.OriginSiteId, c => c.LastSeq, ct);
        var own = await db.Accounts.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq)
            .Concat(db.AccountStates.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.AccountPasswords.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.SecondFactors.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.RecoveryCodeSets.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.UsedRecoveryCodes.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.CodeRemovals.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .Concat(db.AccountNotices.Where(x => x.OriginSiteId == _siteId).Select(x => x.OriginSeq))
            .MaxAsync(seq => (long?)seq, ct);
        vector[_siteId] = Math.Max(vector.GetValueOrDefault(_siteId), own ?? 0);
        return vector;
    }

    /// <summary>
    /// Remembers whether a configured peer's version has accounts, so that a restart
    /// or an outage of that peer does not make Harpo forget that it is older.
    /// </summary>
    public async Task RememberPeerAsync(string peer, bool knowsAccounts, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var id = PeerSettingPrefix + peer;
        var setting = await db.SiteSettings.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (setting is null)
        {
            db.SiteSettings.Add(setting = new SiteSetting { Id = id });
        }
        setting.Value = knowsAccounts ? PeerKnowsAccounts : PeerIsOlder;
        await db.SaveChangesAsync(ct);
    }

    internal const string PeerSettingPrefix = "peer-accounts:";
    internal const string PeerKnowsAccounts = "yes";
    internal const string PeerIsOlder = "no";

    /// <summary>What this site asks a peer for.</summary>
    public async Task<PullRequest> BuildRequestAsync(CancellationToken ct = default) => new()
    {
        SiteId = _siteId,
        Vector = await GetVectorAsync(ct),
        AccountVector = await GetAccountVectorAsync(ct),
    };

    public async Task<PullResponse> BuildResponseAsync(PullRequest request, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);

        // Every query below must see the SAME database snapshot. The response is
        // assembled from one read per table; if a write committed between two of
        // those reads, the response could carry a row with a higher sequence
        // (from a table read later) while missing a lower-sequenced sibling (in a
        // table already read). The peer advances its watermark to the highest
        // sequence it receives, so the missing row would never be asked for
        // again — a revoked membership, or an entry whose revision did arrive,
        // lost for good. A deferred transaction pins one WAL snapshot for all
        // the reads without blocking writers.
        await db.Database.OpenConnectionAsync(ct);
        await using var snapshot = ((SqliteConnection)db.Database.GetDbConnection()).BeginTransaction(deferred: true);
        await db.Database.UseTransactionAsync(snapshot, ct);

        var response = new PullResponse { SiteId = _siteId, UtcNow = DateTime.UtcNow, KnowsAccounts = true };
        var limit = Math.Max(100, _options.BatchSize);

        var origins = new HashSet<string>();
        origins.UnionWith(await db.Groups.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.UnionWith(await db.GroupMembers.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.UnionWith(await db.PasswordEntries.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.UnionWith(await db.PasswordRevisions.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.UnionWith(await db.AuditEvents.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.UnionWith(await db.CustomIcons.Select(x => x.OriginSiteId).Distinct().ToListAsync(ct));
        origins.Remove("");

        foreach (var origin in origins.OrderBy(o => o, StringComparer.Ordinal))
        {
            var since = request.Vector.GetValueOrDefault(origin, 0);

            var groups = await db.Groups.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
            var members = await db.GroupMembers.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
            var entries = await db.PasswordEntries.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
            var revisions = await db.PasswordRevisions.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
            var audits = await db.AuditEvents.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
            var icons = await db.CustomIcons.AsNoTracking()
                .Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);

            var merged = groups.Cast<IReplicatedRow>()
                .Concat(members)
                .Concat(entries)
                .Concat(revisions)
                .Concat(audits)
                .Concat(icons)
                .OrderBy(r => r.OriginSeq)
                .ToList();

            if (merged.Count > limit)
            {
                // Truncate at a sequence cutoff so the included window is contiguous:
                // every row of this origin with seq <= cutoff is present in the batch.
                response.HasMore = true;
                var cutoff = merged[limit - 1].OriginSeq;
                merged = merged.Where(r => r.OriginSeq <= cutoff).ToList();
            }

            foreach (var row in merged)
            {
                switch (row)
                {
                    case Group g: response.Groups.Add(g); break;
                    case GroupMember m: response.Members.Add(m); break;
                    case PasswordEntry e: response.Entries.Add(e); break;
                    case PasswordRevision r: response.Revisions.Add(r); break;
                    case AuditEvent a: response.Audits.Add(a); break;
                    case CustomIcon i: response.Icons.Add(i); break;
                }
            }
        }

        if (request.AccountVector is { } accountVector)
        {
            await AddAccountRowsAsync(db, accountVector, limit, response, ct);
        }

        await snapshot.CommitAsync(ct);
        return response;
    }

    /// <summary>The account tables' part of a response: read, cut off and marked on their own, by the same rules.</summary>
    private static async Task AddAccountRowsAsync(
        HarpoDbContext db, Dictionary<string, long> vector, int limit, PullResponse response, CancellationToken ct)
    {
        var origins = await db.Accounts.Select(x => x.OriginSiteId)
            .Union(db.AccountStates.Select(x => x.OriginSiteId))
            .Union(db.AccountPasswords.Select(x => x.OriginSiteId))
            .Union(db.SecondFactors.Select(x => x.OriginSiteId))
            .Union(db.RecoveryCodeSets.Select(x => x.OriginSiteId))
            .Union(db.UsedRecoveryCodes.Select(x => x.OriginSiteId))
            .Union(db.CodeRemovals.Select(x => x.OriginSiteId))
            .Union(db.AccountNotices.Select(x => x.OriginSiteId))
            .ToListAsync(ct);
        foreach (var origin in origins.Where(o => o.Length > 0).Order(StringComparer.Ordinal))
        {
            var since = vector.GetValueOrDefault(origin);
            var rows = new List<IReplicatedRow>();
            rows.AddRange(await NewerAsync(db.Accounts));
            rows.AddRange(await NewerAsync(db.AccountStates));
            rows.AddRange(await NewerAsync(db.AccountPasswords));
            rows.AddRange(await NewerAsync(db.SecondFactors));
            rows.AddRange(await NewerAsync(db.RecoveryCodeSets));
            rows.AddRange(await NewerAsync(db.UsedRecoveryCodes));
            rows.AddRange(await NewerAsync(db.CodeRemovals));
            rows.AddRange(await NewerAsync(db.AccountNotices));
            rows.Sort((a, b) => a.OriginSeq.CompareTo(b.OriginSeq));
            if (rows.Count > limit)
            {
                // Sequence numbers are unique per origin, so this window has no gaps.
                response.HasMore = true;
                rows.RemoveRange(limit, rows.Count - limit);
            }
            response.Accounts.AddRange(rows.OfType<Account>());
            response.AccountStates.AddRange(rows.OfType<AccountState>());
            response.AccountPasswords.AddRange(rows.OfType<AccountPassword>());
            response.SecondFactors.AddRange(rows.OfType<SecondFactor>());
            response.RecoveryCodeSets.AddRange(rows.OfType<RecoveryCodeSet>());
            response.UsedRecoveryCodes.AddRange(rows.OfType<UsedRecoveryCode>());
            response.CodeRemovals.AddRange(rows.OfType<CodeRemoval>());
            response.AccountNotices.AddRange(rows.OfType<AccountNotice>());

            Task<List<T>> NewerAsync<T>(IQueryable<T> table) where T : class, IReplicatedRow =>
                table.AsNoTracking().Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
                    .OrderBy(x => x.OriginSeq).Take(limit + 1).ToListAsync(ct);
        }
    }

    /// <summary>Merges a peer's response into the local store. Returns the number of rows accepted.</summary>
    public async Task<int> ApplyAsync(PullResponse response, CancellationToken ct = default)
    {
        if (response.RowCount == 0)
        {
            return 0;
        }

        // Pre-flight: a replicated row dated absurdly far in the future would win
        // last-writer-wins over every honest edit until the clock caught up — a
        // tampering peer (or one with a broken clock) could pin a membership or an
        // entry that nothing can overwrite. We can't accept just the sane rows:
        // the watermark advances to the highest sequence received, so skipping one
        // row while taking a later one from the same origin would lose it for good
        // (the gap the single-snapshot read on the server side exists to prevent).
        // So reject the whole response and leave the watermark where it is; the
        // peer is retried next cycle. Honest, NTP-synced sites never come close.
        var maxAcceptableUtc = DateTime.UtcNow + _options.MaxFutureSkew;
        var fromTheFuture = AllRows(response).Where(r => r.UpdatedAtUtc > maxAcceptableUtc).ToList();
        if (fromTheFuture.Count > 0)
        {
            throw new InvalidOperationException(
                $"Peer {response.SiteId} sent {fromTheFuture.Count} row(s) dated more than "
                + $"{_options.MaxFutureSkew.TotalMinutes:0} minutes ahead of this site's clock "
                + $"(the furthest is {fromTheFuture.Max(r => r.UpdatedAtUtc):u}); refusing the whole response. "
                + "Check that every site's clock is NTP-synced; raise Replication:MaxFutureSkewSeconds only if "
                + "you understand why a peer is this far ahead.");
        }

        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        db.SuppressReplicationStamping = true;

        // A merge is read-decide-write per row, so it holds the write gate from
        // the first read to the save. Otherwise a local edit could commit after
        // "the incoming row wins" was decided against the OLD local row, and the
        // save would overwrite that newer edit with the older incoming one —
        // last-writer-wins silently broken, the user's change gone on every site.
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        // The merge saves more than once (a purge is settled before revisions are
        // stored); one transaction keeps the batch all-or-nothing as before.
        await using var transaction = await db.Database.BeginTransactionAsync(ct);

        var accepted = 0;
        var highWater = new Dictionary<string, long>(StringComparer.Ordinal);
        // Purge tombstones that must be re-issued under this site's stamps: see Reassert.
        var reassert = new List<(IReplicatedRow Row, DateTime Beat)>();
        // Rows whose content a purge blanked here: their old bytes are in the file until it is scrubbed.
        var blanked = 0;

        foreach (var incoming in response.Groups)
        {
            Track(highWater, incoming);
            var local = await db.Groups.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            var incomingPurged = Purging.IsTombstone(incoming);
            if (local is null)
            {
                if (incomingPurged)
                {
                    Purging.Erase(incoming);
                }
                db.Groups.Add(incoming);
                accepted++;
            }
            else if (local.IsPurged || incomingPurged)
            {
                // A purge is final: it wins over any version that is not purged,
                // whatever the timestamps, and a version that is not purged never
                // replaces it.
                var wasPurged = local.IsPurged;
                if (MergePurge(incoming, local, incomingPurged, wasPurged, reassert))
                {
                    blanked += wasPurged ? 0 : 1;
                    local.CreatedBy = incoming.CreatedBy;
                    local.CreatedAtUtc = incoming.CreatedAtUtc;
                    local.OwnerUsername = incoming.OwnerUsername;
                    Purging.Erase(local);
                    accepted++;
                }
            }
            else if (IncomingWins(incoming, local))
            {
                local.Name = incoming.Name;
                local.Description = incoming.Description;
                local.CreatedBy = incoming.CreatedBy;
                local.CreatedAtUtc = incoming.CreatedAtUtc;
                local.OwnerUsername = incoming.OwnerUsername;
                CopyStamps(incoming, local);
                accepted++;
            }
            else if (SameVersion(incoming, local) && local.OwnerUsername.Length == 0 && incoming.OwnerUsername.Length > 0)
            {
                // The same version of the row, but this site's copy has no owner
                // mark: it was stored by an earlier Harpo that had no column for
                // it (see UpgradeResync). One version of a row has one owner, so
                // the peer's copy is the complete one. No stamps change.
                local.OwnerUsername = incoming.OwnerUsername;
                accepted++;
            }
        }

        foreach (var incoming in response.Members)
        {
            Track(highWater, incoming);
            var local = await db.GroupMembers.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            if (local is null)
            {
                db.GroupMembers.Add(incoming);
                accepted++;
            }
            else if (IncomingWins(incoming, local))
            {
                local.GroupId = incoming.GroupId;
                local.Username = incoming.Username;
                local.DisplayName = incoming.DisplayName;
                local.Role = incoming.Role;
                local.AddedBy = incoming.AddedBy;
                local.CreatedAtUtc = incoming.CreatedAtUtc;
                // A peer older than member verification sends no field, which
                // reads as null ("not known"), and is copied as such.
                local.Verified = incoming.Verified;
                CopyStamps(incoming, local);
                accepted++;
            }
        }

        foreach (var incoming in response.Entries)
        {
            Track(highWater, incoming);
            if (incoming.EncryptedTotpSecret is { } totpBlob && TryHeal(totpBlob, out var healedTotp, out _))
            {
                incoming.EncryptedTotpSecret = healedTotp;
            }
            // Notes arrive as plain text from a peer that predates encrypted notes,
            // or under a previous master key mid-rotation. Either way this site's
            // copy is held encrypted under its active key. Like the heal above,
            // that changes the stored bytes and none of the row's stamps, so it
            // never travels back out as an edit.
            if (ProtectedNotes.TryBringUpToDate(_crypto, incoming.EncryptedNotes, out var notes, out _))
            {
                incoming.EncryptedNotes = notes;
            }
            var local = await db.PasswordEntries.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            var incomingPurged = Purging.IsTombstone(incoming);
            if (local is null)
            {
                if (incomingPurged)
                {
                    // Blank whatever a (faulty or hostile) peer left in a tombstone.
                    Purging.Erase(incoming);
                }
                db.PasswordEntries.Add(incoming);
                accepted++;
            }
            else if (local.IsPurged || incomingPurged)
            {
                var wasPurged = local.IsPurged;
                if (MergePurge(incoming, local, incomingPurged, wasPurged, reassert))
                {
                    blanked += wasPurged ? 0 : 1;
                    local.GroupId = incoming.GroupId;
                    local.CreatedBy = incoming.CreatedBy;
                    local.CreatedAtUtc = incoming.CreatedAtUtc;
                    local.UpdatedBy = incoming.UpdatedBy;
                    Purging.Erase(local);
                    accepted++;
                }
            }
            else if (IncomingWins(incoming, local))
            {
                local.GroupId = incoming.GroupId;
                local.Name = incoming.Name;
                local.Icon = incoming.Icon;
                local.Url = incoming.Url;
                local.Username = incoming.Username;
                local.EncryptedNotes = incoming.EncryptedNotes;
                local.EncryptedTotpSecret = incoming.EncryptedTotpSecret;
                local.CreatedBy = incoming.CreatedBy;
                local.CreatedAtUtc = incoming.CreatedAtUtc;
                local.UpdatedBy = incoming.UpdatedBy;
                CopyStamps(incoming, local);
                accepted++;
            }
        }

        // Settle the purges this batch brought (or that its rows ran into) before
        // any revision is stored: tombstones blanked, the entries of a purged group
        // purged with it, and the history of every purged entry deleted — also a
        // revision an earlier batch stored before its entry's purge arrived.
        await db.SaveChangesAsync(ct);
        var touchedEntries = response.Entries.Select(e => e.Id)
            .Concat(response.Revisions.Select(r => r.EntryId))
            .Distinct().ToList();
        var touchedGroups = response.Groups.Select(g => g.Id)
            .Concat(response.Entries.Select(e => e.GroupId))
            .Distinct().ToList();
        var erased = blanked + await Purging.SettleAsync(db, touchedGroups, touchedEntries, ct);

        // A revision of a purged entry is never stored, whichever order the rows
        // come in: the entry is purged in the database by now if its tombstone is
        // in this batch or an earlier one, and if it comes later, settling then
        // deletes the revision.
        var revisionEntryIds = response.Revisions.Select(r => r.EntryId).Distinct().ToList();
        var purgedEntryIds = revisionEntryIds.Count == 0
            ? []
            : (await db.PasswordEntries
                .Where(e => e.IsPurged && revisionEntryIds.Contains(e.Id))
                .Select(e => e.Id)
                .ToListAsync(ct)).ToHashSet();

        foreach (var incoming in response.Revisions)
        {
            Track(highWater, incoming);
            if (purgedEntryIds.Contains(incoming.EntryId))
            {
                continue;
            }
            // Revisions are immutable: union by Id. The one way two sites make
            // the same Id is importing the same row (see VaultService.ImportedRevisionId):
            // the same password, but each site's own ciphertext, author and time,
            // so those copies settle last-writer-wins like any other row.
            var local = await db.PasswordRevisions.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            if (local is null || IncomingWins(incoming, local))
            {
                if (TryHeal(incoming.EncryptedPassword, out var healedPassword, out var plaintext))
                {
                    incoming.EncryptedPassword = healedPassword;
                    incoming.Fingerprint = _crypto.Fingerprint(plaintext);
                }
                if (local is null)
                {
                    db.PasswordRevisions.Add(incoming);
                }
                else
                {
                    local.EntryId = incoming.EntryId;
                    local.EncryptedPassword = incoming.EncryptedPassword;
                    local.CreatedBy = incoming.CreatedBy;
                    local.CreatedAtUtc = incoming.CreatedAtUtc;
                    local.Fingerprint = incoming.Fingerprint;
                    local.Strength = incoming.Strength;
                    CopyStamps(incoming, local);
                }
                accepted++;
            }
        }

        foreach (var incoming in response.Audits)
        {
            Track(highWater, incoming);
            // Audit events are immutable too: union by Id.
            var exists = await db.AuditEvents.AnyAsync(x => x.Id == incoming.Id, ct);
            if (!exists)
            {
                db.AuditEvents.Add(incoming);
                accepted++;
            }
        }

        foreach (var incoming in response.Icons)
        {
            Track(highWater, incoming);
            var local = await db.CustomIcons.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            if (local is null)
            {
                db.CustomIcons.Add(incoming);
                accepted++;
            }
            else if (IncomingWins(incoming, local))
            {
                local.Name = incoming.Name;
                local.ContentType = incoming.ContentType;
                local.Data = incoming.Data;
                local.MatchUrls = incoming.MatchUrls;
                local.CreatedBy = incoming.CreatedBy;
                local.CreatedAtUtc = incoming.CreatedAtUtc;
                CopyStamps(incoming, local);
                accepted++;
            }
        }

        var accountHighWater = new Dictionary<string, long>(StringComparer.Ordinal);
        accepted += await MergeAccountRowsAsync(db, response, accountHighWater, ct);

        // A site that started with an empty vault planted no master-key canary
        // (see KeyRotation): this is where its key is first proven against real
        // cluster data, or the mismatch is caught before the store fills with
        // ciphertext this site can never read. Throws (halting this sync) on a
        // wrong key; established sites, with a canary already, are untouched.
        await KeyRotation.ValidateFirstSyncAsync(
            db, _crypto,
            response.Revisions.Select(r => r.EncryptedPassword)
                .Concat(response.AccountPasswords.Select(p => p.EncryptedHash))
                .Concat(response.SecondFactors.Select(f => f.EncryptedSecret))
                .Where(blob => blob.Length > 0)
                .ToList(),
            ct);

        // Advance high-watermarks for every origin seen, whether or not each row won
        // its merge — losers must not be re-offered forever.
        var ownSeq = Math.Max(highWater.GetValueOrDefault(_siteId), accountHighWater.GetValueOrDefault(_siteId));
        if (ownSeq > 0)
        {
            // Rows we authored coming back (e.g. after a database restore): make sure
            // the local counter never re-issues sequence numbers already in the mesh.
            var counter = await db.SiteCounters.SingleOrDefaultAsync(ct);
            if (counter is null)
            {
                db.SiteCounters.Add(new SiteCounter { Id = 1, NextSeq = ownSeq + 1 });
            }
            else if (counter.NextSeq <= ownSeq)
            {
                counter.NextSeq = ownSeq + 1;
            }
        }
        foreach (var (origin, seq) in highWater)
        {
            if (origin == _siteId)
            {
                continue;
            }
            var cursor = await db.PeerCursors.SingleOrDefaultAsync(c => c.OriginSiteId == origin, ct);
            if (cursor is null)
            {
                db.PeerCursors.Add(new PeerCursor { OriginSiteId = origin, LastSeq = seq });
            }
            else if (cursor.LastSeq < seq)
            {
                cursor.LastSeq = seq;
            }
        }

        foreach (var (origin, seq) in accountHighWater)
        {
            // Our own rows included: here they have a mark like any other's.
            var cursor = await db.AccountCursors.SingleOrDefaultAsync(c => c.OriginSiteId == origin, ct);
            if (cursor is null)
            {
                db.AccountCursors.Add(new AccountCursor { OriginSiteId = origin, LastSeq = seq });
            }
            else if (cursor.LastSeq < seq)
            {
                cursor.LastSeq = seq;
            }
        }

        // After the counter has caught up with any of our own rows coming back,
        // so a re-issued tombstone never reuses a sequence number.
        await ReassertAsync(db, reassert, ct);
        if (erased > 0)
        {
            await DatabaseScrubber.MarkPendingAsync(db, ct);
        }

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        LastErased = erased;
        if (erased > 0)
        {
            _logger.LogInformation("A purge from {Peer} erased or removed {Erased} rows here", response.SiteId, erased);
            _scrubber?.Request();
        }
        if (accepted > 0)
        {
            _logger.LogInformation("Applied {Accepted} of {Total} replicated rows from {Peer}",
                accepted, response.RowCount, response.SiteId);
        }
        return accepted;
    }

    /// <summary>Merges the account tables: last-writer-wins per row, nothing special. Returns the rows accepted.</summary>
    private async Task<int> MergeAccountRowsAsync(
        HarpoDbContext db, PullResponse response, Dictionary<string, long> highWater, CancellationToken ct)
    {
        foreach (var password in response.AccountPasswords)
        {
            if (TryHeal(password.EncryptedHash, out var healed, out _))
            {
                password.EncryptedHash = healed;
            }
        }
        foreach (var factor in response.SecondFactors)
        {
            if (TryHeal(factor.EncryptedSecret, out var healed, out _))
            {
                factor.EncryptedSecret = healed;
            }
        }
        return await MergeAsync(db.Accounts, response.Accounts, (from, to) =>
            {
                to.Username = from.Username;
                to.DisplayName = from.DisplayName;
                to.IsSiteAdmin = from.IsSiteAdmin;
                to.CreatedBy = from.CreatedBy;
                to.CreatedAtUtc = from.CreatedAtUtc;
            })
            + await MergeAsync(db.AccountStates, response.AccountStates, (from, to) =>
            {
                to.IsDisabled = from.IsDisabled;
                to.ChangedBy = from.ChangedBy;
            })
            + await MergeAsync(db.AccountPasswords, response.AccountPasswords, (from, to) =>
            {
                to.EncryptedHash = from.EncryptedHash;
                to.SetBy = from.SetBy;
                to.SetAtUtc = from.SetAtUtc;
            })
            + await MergeAsync(db.SecondFactors, response.SecondFactors, (from, to) =>
            {
                to.Username = from.Username;
                to.EncryptedSecret = from.EncryptedSecret;
                to.KeyId = from.KeyId;
                to.SetAtUtc = from.SetAtUtc;
            })
            + await MergeAsync(db.RecoveryCodeSets, response.RecoveryCodeSets, (from, to) =>
            {
                to.Username = from.Username;
                to.Hashes = from.Hashes;
            })
            + await MergeAsync(db.UsedRecoveryCodes, response.UsedRecoveryCodes, (from, to) => to.Username = from.Username)
            + await MergeAsync(db.CodeRemovals, response.CodeRemovals, (from, to) =>
            {
                to.Username = from.Username;
                to.RemovedBy = from.RemovedBy;
                to.RemovedAtUtc = from.RemovedAtUtc;
                to.Seen = from.Seen;
            })
            + await MergeAsync(db.AccountNotices, response.AccountNotices, (from, to) =>
            {
                to.AccountId = from.AccountId;
                to.LinkMadeBy = from.LinkMadeBy;
                to.LinkMadeAtUtc = from.LinkMadeAtUtc;
                to.Seen = from.Seen;
            });

        async Task<int> MergeAsync<T>(DbSet<T> table, List<T> rows, Action<T, T> copy) where T : class, IReplicatedRow
        {
            var accepted = 0;
            foreach (var incoming in rows)
            {
                Track(highWater, incoming);
                var local = await table.SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
                if (local is null)
                {
                    table.Add(incoming);
                    accepted++;
                }
                else if (IncomingWins(incoming, local))
                {
                    copy(incoming, local);
                    CopyStamps(incoming, local);
                    accepted++;
                }
            }
            return accepted;
        }
    }

    /// <summary>
    /// The purge side of a merge, for an entry or group row where at least one of
    /// the two versions is a purge tombstone. True when the local row is to take
    /// the incoming version (the caller copies its fields and erases the row).
    /// <para>
    /// A purge wins over every version that is not purged — incoming or local,
    /// newer or older. Between two tombstones, last-writer-wins as usual.
    /// </para>
    /// <para>
    /// Where the purge wins only by that rule (the version it beat is the one
    /// last-writer-wins would have kept: a restore or an edit made on a site that
    /// had not heard of the purge yet), the tombstone is re-issued under this
    /// site's stamps, newer than what it beat (see <see cref="ReassertAsync"/>).
    /// Every site on this version would converge without it; a site still on a
    /// version without purge knows only last-writer-wins, and the newer tombstone
    /// is what blanks its copy of the row again rather than leaving it restored.
    /// It cannot ping-pong: it answers a live version with a tombstone, and two
    /// tombstones merge by last-writer-wins alone.
    /// </para>
    /// </summary>
    private static bool MergePurge(
        IReplicatedRow incoming, IReplicatedRow local, bool incomingPurged, bool localPurged,
        List<(IReplicatedRow Row, DateTime Beat)> reassert)
    {
        if (incomingPurged && localPurged)
        {
            if (!IncomingWins(incoming, local))
            {
                return false;
            }
            CopyStamps(incoming, local);
            return true;
        }
        if (incomingPurged)
        {
            var localWouldHaveWon = !SameVersion(incoming, local) && !IncomingWins(incoming, local);
            var beat = local.UpdatedAtUtc;
            CopyStamps(incoming, local);
            if (localWouldHaveWon)
            {
                reassert.Add((local, beat));
            }
            return true;
        }
        // The local row is purged and the incoming version is not: ignored.
        if (IncomingWins(incoming, local))
        {
            reassert.Add((local, incoming.UpdatedAtUtc));
        }
        return false;
    }

    /// <summary>
    /// Re-issues purge tombstones as fresh writes of this site: the next
    /// sequence numbers, and a timestamp later than the version each one beat
    /// (by a tick, if that version's clock was ahead of ours). See <see cref="MergePurge"/>.
    /// </summary>
    private async Task ReassertAsync(
        HarpoDbContext db, List<(IReplicatedRow Row, DateTime Beat)> reassert, CancellationToken ct)
    {
        if (reassert.Count == 0)
        {
            return;
        }
        var counter = await db.SiteCounters.SingleOrDefaultAsync(ct);
        if (counter is null)
        {
            counter = new SiteCounter { Id = 1, NextSeq = 1 };
            db.SiteCounters.Add(counter);
        }
        var now = _time.GetUtcNow().UtcDateTime;
        // A row is re-issued once per batch, however many versions it beat.
        var rows = reassert.GroupBy(r => r.Row).ToList();
        foreach (var group in rows)
        {
            var row = group.Key;
            var beat = group.Max(r => r.Beat);
            row.OriginSiteId = _siteId;
            row.OriginSeq = counter.NextSeq++;
            row.UpdatedAtUtc = now > beat ? now : beat.AddTicks(1);
        }
        _logger.LogInformation(
            "Re-issued {Count} purge tombstone(s) over versions made without knowledge of the purge", rows.Count);
    }

    public async Task<ReplicationStatusResponse> GetStatusAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var liveGroupIds = db.Groups.Where(g => !g.IsDeleted).Select(g => g.Id);
        return new ReplicationStatusResponse
        {
            SiteId = _siteId,
            Vector = await GetVectorAsync(ct),
            Groups = await db.Groups.CountAsync(g => !g.IsDeleted, ct),
            // Entries inside tombstoned groups linger in the database by design;
            // don't count them as live passwords.
            Entries = await db.PasswordEntries.CountAsync(
                e => !e.IsDeleted && liveGroupIds.Contains(e.GroupId), ct),
            UtcNow = DateTime.UtcNow,
        };
    }

    private static IEnumerable<IReplicatedRow> AllRows(PullResponse r) =>
        r.Groups.Cast<IReplicatedRow>()
            .Concat(r.Members)
            .Concat(r.Entries)
            .Concat(r.Revisions)
            .Concat(r.Audits)
            .Concat(r.Icons)
            .Concat(r.Accounts)
            .Concat(r.AccountStates)
            .Concat(r.AccountPasswords)
            .Concat(r.SecondFactors)
            .Concat(r.RecoveryCodeSets)
            .Concat(r.UsedRecoveryCodes)
            .Concat(r.CodeRemovals)
            .Concat(r.AccountNotices);

    private static void Track(Dictionary<string, long> highWater, IReplicatedRow row)
    {
        if (!highWater.TryGetValue(row.OriginSiteId, out var seq) || seq < row.OriginSeq)
        {
            highWater[row.OriginSiteId] = row.OriginSeq;
        }
    }

    private static bool SameVersion(IReplicatedRow incoming, IReplicatedRow local) =>
        incoming.OriginSiteId == local.OriginSiteId && incoming.OriginSeq == local.OriginSeq;

    /// <summary>Last-writer-wins with a total order: timestamp, then origin site, then sequence.</summary>
    internal static bool IncomingWins(IReplicatedRow incoming, IReplicatedRow local)
    {
        if (SameVersion(incoming, local))
        {
            return false; // identical version
        }
        var byTime = incoming.UpdatedAtUtc.CompareTo(local.UpdatedAtUtc);
        if (byTime != 0)
        {
            return byTime > 0;
        }
        var bySite = string.CompareOrdinal(incoming.OriginSiteId, local.OriginSiteId);
        if (bySite != 0)
        {
            return bySite > 0;
        }
        return incoming.OriginSeq > local.OriginSeq;
    }

    private static void CopyStamps(IReplicatedRow incoming, IReplicatedRow local)
    {
        local.OriginSiteId = incoming.OriginSiteId;
        local.OriginSeq = incoming.OriginSeq;
        local.UpdatedAtUtc = incoming.UpdatedAtUtc;
        local.IsDeleted = incoming.IsDeleted;
    }
}
