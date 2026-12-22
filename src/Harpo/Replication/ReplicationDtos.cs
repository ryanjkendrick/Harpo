using Harpo.Data;

namespace Harpo.Replication;

/// <summary>
/// "Send me everything newer than this." The vector maps origin site id → highest
/// sequence number the caller has already received from that origin — the same
/// high-watermark scheme Active Directory replication uses with USNs.
/// </summary>
public sealed class PullRequest
{
    public string SiteId { get; set; } = "";
    public Dictionary<string, long> Vector { get; set; } = new();
    /// <summary>
    /// The same for the account tables, which keep their own marks (see
    /// <see cref="AccountCursor"/>). Null from a site on a version without
    /// accounts: it is sent none, as it could not store them.
    /// </summary>
    public Dictionary<string, long>? AccountVector { get; set; }
}

public sealed class PullResponse
{
    public string SiteId { get; set; } = "";
    public List<Group> Groups { get; set; } = new();
    public List<GroupMember> Members { get; set; } = new();
    public List<PasswordEntry> Entries { get; set; } = new();
    public List<PasswordRevision> Revisions { get; set; } = new();
    public List<AuditEvent> Audits { get; set; } = new();
    public List<CustomIcon> Icons { get; set; } = new();
    public List<Account> Accounts { get; set; } = new();
    public List<AccountState> AccountStates { get; set; } = new();
    public List<AccountPassword> AccountPasswords { get; set; } = new();
    public List<SecondFactor> SecondFactors { get; set; } = new();
    public List<RecoveryCodeSet> RecoveryCodeSets { get; set; } = new();
    public List<UsedRecoveryCode> UsedRecoveryCodes { get; set; } = new();
    public List<CodeRemoval> CodeRemovals { get; set; } = new();
    public List<AccountNotice> AccountNotices { get; set; } = new();
    /// <summary>False from a site on a version without accounts, which does not send the field.</summary>
    public bool KnowsAccounts { get; set; }
    /// <summary>True when at least one origin was truncated at the batch limit — pull again.</summary>
    public bool HasMore { get; set; }
    /// <summary>The responding site's clock, for skew detection (last-writer-wins needs synced clocks).</summary>
    public DateTime UtcNow { get; set; }

    public int RowCount => Groups.Count + Members.Count + Entries.Count + Revisions.Count + Audits.Count + Icons.Count
        + AccountRowCount;

    private int AccountRowCount => Accounts.Count + AccountStates.Count + AccountPasswords.Count + SecondFactors.Count
        + RecoveryCodeSets.Count + UsedRecoveryCodes.Count + CodeRemovals.Count + AccountNotices.Count;
}

public sealed class ReplicationStatusResponse
{
    public string SiteId { get; set; } = "";
    public Dictionary<string, long> Vector { get; set; } = new();
    public int Groups { get; set; }
    public int Entries { get; set; }
    public DateTime UtcNow { get; set; }
}
