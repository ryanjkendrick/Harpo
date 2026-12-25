using Harpo.Data;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Replication;

/// <summary>
/// A table whose rows merge by <see cref="ReplicationEngine.IncomingWins"/> and nothing else, with all that
/// replication does to it. Tables with rules of their own (groups, entries and their
/// history, the audit trail) are written out in <see cref="ReplicationEngine"/>.
/// </summary>
internal abstract class ReplicatedTable
{
    public abstract Task<List<string>> OriginsAsync(HarpoDbContext db, CancellationToken ct);

    /// <summary>The highest sequence number of the rows a site wrote; null if there are none.</summary>
    public abstract Task<long?> HighestAsync(HarpoDbContext db, string origin, CancellationToken ct);

    public abstract Task<IEnumerable<IReplicatedRow>> NewerAsync(HarpoDbContext db, string origin, long since, int limit, CancellationToken ct);

    /// <summary>The rows a site wrote with numbers in a range, tracked.</summary>
    public abstract Task<IEnumerable<IReplicatedRow>> WrittenAsync(HarpoDbContext db, string origin, long since, long upTo, CancellationToken ct);

    /// <summary>The local version of a row; null, without a task, if it belongs to another table.</summary>
    public abstract Task<IReplicatedRow?>? LocalAsync(HarpoDbContext db, IReplicatedRow row, CancellationToken ct);

    /// <summary>Adds the rows that belong to this table to a response.</summary>
    public abstract void Put(PullResponse response, IEnumerable<IReplicatedRow> rows);

    public abstract IReadOnlyCollection<IReplicatedRow> Received(PullResponse response);

    /// <summary>Merges what a response has for this table. Returns the rows accepted.</summary>
    public abstract Task<int> MergeAsync(HarpoDbContext db, PullResponse response, CancellationToken ct);
}

/// <param name="copy">Copies everything but the id and the stamps, from the first to the second.</param>
internal sealed class ReplicatedTable<T>(Func<HarpoDbContext, DbSet<T>> table, Func<PullResponse, List<T>> list, Action<T, T> copy)
    : ReplicatedTable where T : class, IReplicatedRow
{
    public override Task<List<string>> OriginsAsync(HarpoDbContext db, CancellationToken ct) =>
        table(db).Select(x => x.OriginSiteId).Distinct().ToListAsync(ct);

    public override Task<long?> HighestAsync(HarpoDbContext db, string origin, CancellationToken ct) =>
        table(db).Where(x => x.OriginSiteId == origin).MaxAsync(x => (long?)x.OriginSeq, ct);

    public override async Task<IEnumerable<IReplicatedRow>> NewerAsync(
        HarpoDbContext db, string origin, long since, int limit, CancellationToken ct) =>
        await table(db).AsNoTracking().Where(x => x.OriginSiteId == origin && x.OriginSeq > since)
            .OrderBy(x => x.OriginSeq).Take(limit).ToListAsync(ct);

    public override async Task<IEnumerable<IReplicatedRow>> WrittenAsync(
        HarpoDbContext db, string origin, long since, long upTo, CancellationToken ct) =>
        await table(db).Where(x => x.OriginSiteId == origin && x.OriginSeq > since && x.OriginSeq <= upTo).ToListAsync(ct);

    public override Task<IReplicatedRow?>? LocalAsync(HarpoDbContext db, IReplicatedRow row, CancellationToken ct) =>
        row is T mine ? FindAsync(db, mine.Id, ct) : null;

    private async Task<IReplicatedRow?> FindAsync(HarpoDbContext db, Guid id, CancellationToken ct) =>
        await table(db).SingleOrDefaultAsync(x => x.Id == id, ct);

    public override void Put(PullResponse response, IEnumerable<IReplicatedRow> rows) => list(response).AddRange(rows.OfType<T>());

    public override IReadOnlyCollection<IReplicatedRow> Received(PullResponse response) => list(response);

    public override async Task<int> MergeAsync(HarpoDbContext db, PullResponse response, CancellationToken ct)
    {
        var accepted = 0;
        foreach (var incoming in list(response))
        {
            var local = await table(db).SingleOrDefaultAsync(x => x.Id == incoming.Id, ct);
            if (local is null)
            {
                table(db).Add(incoming);
                accepted++;
            }
            else if (ReplicationEngine.IncomingWins(incoming, local))
            {
                copy(incoming, local);
                ReplicationEngine.CopyStamps(incoming, local);
                accepted++;
            }
        }
        return accepted;
    }
}

/// <summary>
/// The tables above, by the version of Harpo that brought them. A site on an older
/// version drops the rows it does not know but counts them as received, so each group
/// of tables keeps marks of its own, and is only sent to a site that asks for it.
/// <para>
/// To add tables after a release: a new stream, never one of these. A site that knows a
/// stream counts all of its rows as received. Columns encrypted with the master key need
/// more than this: see where the engine re-encrypts what arrives, and <see cref="KeyRotation"/>.
/// </para>
/// </summary>
internal static class ReplicatedTables
{
    /// <summary>Since 0.10. Their marks are <see cref="AccountCursor"/> and <see cref="PullRequest.AccountVector"/>.</summary>
    public static readonly ReplicatedTable[] Accounts =
    [
        new ReplicatedTable<Account>(db => db.Accounts, r => r.Accounts, (from, to) =>
        {
            to.Username = from.Username;
            to.DisplayName = from.DisplayName;
            to.IsSiteAdmin = from.IsSiteAdmin;
            to.CreatedBy = from.CreatedBy;
            to.CreatedAtUtc = from.CreatedAtUtc;
        }),
        new ReplicatedTable<AccountState>(db => db.AccountStates, r => r.AccountStates, (from, to) =>
        {
            to.IsDisabled = from.IsDisabled;
            to.ChangedBy = from.ChangedBy;
        }),
        new ReplicatedTable<AccountPassword>(db => db.AccountPasswords, r => r.AccountPasswords, (from, to) =>
        {
            to.EncryptedHash = from.EncryptedHash;
            to.SetBy = from.SetBy;
            to.SetAtUtc = from.SetAtUtc;
        }),
        new ReplicatedTable<SecondFactor>(db => db.SecondFactors, r => r.SecondFactors, (from, to) =>
        {
            to.Username = from.Username;
            to.EncryptedSecret = from.EncryptedSecret;
            to.KeyId = from.KeyId;
            to.SetAtUtc = from.SetAtUtc;
        }),
        new ReplicatedTable<RecoveryCodeSet>(db => db.RecoveryCodeSets, r => r.RecoveryCodeSets, (from, to) =>
        {
            to.Username = from.Username;
            to.Hashes = from.Hashes;
        }),
        new ReplicatedTable<UsedRecoveryCode>(db => db.UsedRecoveryCodes, r => r.UsedRecoveryCodes, (from, to) => to.Username = from.Username),
        new ReplicatedTable<CodeRemoval>(db => db.CodeRemovals, r => r.CodeRemovals, (from, to) =>
        {
            to.Username = from.Username;
            to.RemovedBy = from.RemovedBy;
            to.RemovedAtUtc = from.RemovedAtUtc;
            to.Seen = from.Seen;
        }),
        new ReplicatedTable<AccountNotice>(db => db.AccountNotices, r => r.AccountNotices, (from, to) =>
        {
            to.AccountId = from.AccountId;
            to.LinkMadeBy = from.LinkMadeBy;
            to.LinkMadeAtUtc = from.LinkMadeAtUtc;
            to.Seen = from.Seen;
        }),
    ];

    /// <summary>The name of the stream with the links to a provider's people, since 0.11.</summary>
    public const string Links = "links";

    /// <summary>Everything after the account tables, by name. Marks: <see cref="StreamCursor"/> and <see cref="PullRequest.Streams"/>.</summary>
    public static readonly IReadOnlyDictionary<string, ReplicatedTable[]> Streams = new Dictionary<string, ReplicatedTable[]>
    {
        [Links] =
        [
            // Two versions of one link differ in nothing else: the rest is what its id is made of.
            new ReplicatedTable<SignInLink>(db => db.SignInLinks, r => r.SignInLinks, (from, to) => to.LinkedAtUtc = from.LinkedAtUtc),
            new ReplicatedTable<SignInLinkState>(db => db.SignInLinkStates, r => r.SignInLinkStates, (from, to) =>
            {
                to.IsRemoved = from.IsRemoved;
                to.Settled = from.Settled;
                to.DecidedBy = from.DecidedBy;
                to.DecidedAtUtc = from.DecidedAtUtc;
                to.RemovedAtUtc = from.RemovedAtUtc;
            }),
            // Never changed, only deleted.
            new ReplicatedTable<LinkedAccount>(db => db.LinkedAccounts, r => r.LinkedAccounts, (from, to) =>
            {
                to.LinkId = from.LinkId;
                to.Username = from.Username;
                to.DirectoryId = from.DirectoryId;
                to.FoundAtUtc = from.FoundAtUtc;
            }),
            new ReplicatedTable<SignInProfile>(db => db.SignInProfiles, r => r.SignInProfiles, (from, to) =>
            {
                to.DisplayName = from.DisplayName;
                to.LastSignInUtc = from.LastSignInUtc;
            }),
            new ReplicatedTable<LinkNotice>(db => db.LinkNotices, r => r.LinkNotices, (from, to) =>
            {
                to.Username = from.Username;
                to.Person = from.Person;
                to.LinkedBy = from.LinkedBy;
                to.LinkedAtUtc = from.LinkedAtUtc;
                to.Seen = from.Seen;
            }),
        ],
    };

    public static IEnumerable<ReplicatedTable> All => Accounts.Concat(Streams.Values.SelectMany(tables => tables));
}
