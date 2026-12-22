namespace Harpo.Data;

// Local accounts, for sites that sign people in without a directory. See
// docs/local-accounts-design.md.
//
// One account is spread over several rows because the newest version of a row
// wins when sites sync. Were everything in one row, a password changed at one
// site, or an admin right taken away there, could undo a disable made at another
// shortly before. Whatever must not undo something else has a row of its own.

/// <summary>
/// A local account. <see cref="Id"/> is random, not derived from the username:
/// two sites that create the same name before they sync may mean two different
/// people, and random ids keep both rows, so the clash can be seen and settled
/// instead of one silently replacing the other.
/// </summary>
public class Account : IReplicatedRow
{
    public Guid Id { get; set; }
    /// <summary>Normalized (lower-case), as in <see cref="GroupMember.Username"/>. Never changes.</summary>
    public string Username { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public bool IsSiteAdmin { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>Whether an account is disabled. <see cref="Id"/> is the account's; no row means enabled.</summary>
public class AccountState : IReplicatedRow
{
    public Guid Id { get; set; }
    public bool IsDisabled { get; set; }
    public string ChangedBy { get; set; } = "";

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>An account's password. <see cref="Id"/> is the account's; no row means none has been chosen yet.</summary>
public class AccountPassword : IReplicatedRow
{
    public Guid Id { get; set; }
    /// <summary>
    /// The password's hash, encrypted with the master key like every other
    /// secret, so a stolen database alone gives nothing to guess against.
    /// Blank once the account has been removed.
    /// </summary>
    public string EncryptedHash { get; set; } = "";
    public string SetBy { get; set; } = "";
    public DateTime SetAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// The one-time code set up for a person, whichever way they sign in — which is
/// why it belongs to a username and not to a local account.
/// </summary>
public class SecondFactor : IReplicatedRow
{
    /// <summary>Derived from the username (<see cref="DeterministicGuid"/>): one person, one row, on every site.</summary>
    public Guid Id { get; set; }
    public string Username { get; set; } = "";
    /// <summary>The shared secret, encrypted with the master key. Blank once removed.</summary>
    public string EncryptedSecret { get; set; } = "";
    /// <summary>
    /// Hashes of the recovery codes, one per line, used ones included: using one is
    /// a <see cref="SecondFactorMark"/>. Were it a change of this row, it could bring
    /// back, on every site, the key that was replaced on another shortly before.
    /// </summary>
    public string RecoveryCodeHashes { get; set; } = "";
    public DateTime SetAtUtc { get; set; }
    /// <summary>The site admin who removed the codes, until the person sets them up again; "" if it was themselves.</summary>
    public string RemovedBy { get; set; } = "";
    public DateTime? RemovedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// Something that happened once to a person's one-time codes and is never undone:
/// a recovery code was used, or the notice that an admin removed the codes was read.
/// <see cref="Id"/> is derived from what it is about, so finding the row is all there
/// is to know. Rows are only ever added, so nothing at one site undoes them at another.
/// </summary>
public class SecondFactorMark : IReplicatedRow
{
    public Guid Id { get; set; }
    public string Username { get; set; } = "";

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// That a site admin made a reset link for an account that already had a
/// password. With such a link the admin could sign in as that person, so the
/// person is told. One row for each link: reading about one on this site must not
/// hide another made on a different site in the meantime.
/// </summary>
public class AccountNotice : IReplicatedRow
{
    public Guid Id { get; set; }
    public Guid AccountId { get; set; }
    public string LinkMadeBy { get; set; } = "";
    public DateTime LinkMadeAtUtc { get; set; }
    /// <summary>Set once someone signed in as the person says they have read it. Their account page goes on listing it.</summary>
    public bool Seen { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// A one-time link for choosing a password. Site-local and never replicated:
/// two sites holding the same link could each accept it once.
/// </summary>
public class AccountLink
{
    /// <summary>Hash of the link's secret; the secret itself is not stored.</summary>
    public string Id { get; set; } = "";
    public Guid AccountId { get; set; }
    /// <summary>
    /// Which versions of the account and of its maker's account the link was made
    /// for (AccountService.IssuedFor). Compared, not re-judged: once either has
    /// changed, on whichever site, the link is void, and stays so if the change is undone.
    /// </summary>
    public string IssuedFor { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAtUtc { get; set; }
    public DateTime ExpiresAtUtc { get; set; }
}

/// <summary>
/// As <see cref="PeerCursor"/>, for the account tables only. They have their own
/// because a site on a version without them counts the rows it does receive as
/// everything up to that point, and passes that gap on to the sites that sync
/// through it. With a mark of their own, account rows still missing are asked
/// for as soon as there is a peer that has them.
/// </summary>
public class AccountCursor
{
    public string OriginSiteId { get; set; } = "";
    public long LastSeq { get; set; }
}
