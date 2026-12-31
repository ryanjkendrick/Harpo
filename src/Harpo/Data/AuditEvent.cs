namespace Harpo.Data;

/// <summary>
/// Append-only audit trail. Rows replicate between sites like password revisions
/// (union by Id, never updated), so every site eventually sees the whole
/// organisation's trail; <see cref="IReplicatedRow.OriginSiteId"/> records where
/// an event happened. Retention hard-deletes old rows — safe under replication
/// because peers never re-offer rows below the high-watermark vector.
/// </summary>
public class AuditEvent : IReplicatedRow
{
    public Guid Id { get; set; }
    public DateTime OccurredAtUtc { get; set; }
    /// <summary>Who did it (normalized account name).</summary>
    public string Username { get; set; } = "";
    /// <summary>One of the <see cref="AuditActions"/> constants.</summary>
    public string Action { get; set; } = "";
    public Guid? GroupId { get; set; }
    public Guid? EntryId { get; set; }
    /// <summary>Human-readable object, denormalized so the trail outlives renames and deletions.</summary>
    public string Target { get; set; } = "";
    public string Detail { get; set; } = "";
    /// <summary>Best-effort client address (empty when unknown).</summary>
    public string ClientAddress { get; set; } = "";

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

public static class AuditActions
{
    public const string PasswordReveal = "password.reveal";
    public const string PasswordCopy = "password.copy";
    public const string RevisionReveal = "revision.reveal";
    public const string RevisionCopy = "revision.copy";
    public const string OfflineSync = "offline.sync";
    public const string EntryDelete = "entry.delete";
    public const string EntryRestore = "entry.restore";
    public const string GroupDelete = "group.delete";
    public const string GroupRestore = "group.restore";
    /// <summary>A deleted entry was erased for good, on every site (see <see cref="Services.PurgeService"/>).</summary>
    public const string EntryPurge = "entry.purge";
    /// <summary>Every deleted entry of a vault was purged at once ("Empty recycle bin"); the detail has the count.</summary>
    public const string BinEmpty = "bin.empty";
    /// <summary>A deleted group was erased for good, with every entry in it; the detail has the count.</summary>
    public const string GroupPurge = "group.purge";
    public const string MemberAdd = "member.add";
    public const string MemberRemove = "member.remove";
    public const string MemberRole = "member.role";
    public const string HealthReport = "health.report";
    /// <summary>Someone looked up which passwords a person knows; the detail names the person.</summary>
    public const string ExposureReport = "exposure.report";
    public const string TotpReveal = "totp.reveal";
    public const string TotpChange = "totp.change";
    public const string IconAdd = "icon.add";
    public const string IconUpdate = "icon.update";
    public const string IconDelete = "icon.delete";
    public const string KeyRotate = "key.rotate";
    public const string PersonalTakeover = "personal.takeover";
    /// <summary>A local account was made; the detail says how, and what it took over if the name was in use.</summary>
    public const string AccountCreate = "account.create";
    public const string AccountDisable = "account.disable";
    public const string AccountEnable = "account.enable";
    /// <summary>Admin rights were given or taken away; the detail says which.</summary>
    public const string AccountAdmin = "account.admin";
    /// <summary>A one-time link was made for choosing a password. Whoever holds it can sign in as that person.</summary>
    public const string AccountLink = "account.link";
    /// <summary>A password was set; the detail says whether with a link or by the person changing it.</summary>
    public const string AccountPassword = "account.password";
    /// <summary>One of two accounts of the same name was removed.</summary>
    public const string AccountRemove = "account.remove";
    /// <summary>Access was restored from the server with Auth:RecoverAdmin.</summary>
    public const string AccountRecover = "account.recover";
    /// <summary>Someone's one-time codes were set up, replaced, renewed or removed; the detail says which.</summary>
    public const string SecondFactor = "account.codes";
    /// <summary>Someone from an OpenID Connect provider got a username here; the detail says how.</summary>
    public const string SignInLinkMake = "sso.link";
    /// <summary>A site admin settled that a username belongs to someone from a provider, with all there is under it.</summary>
    public const string SignInLinkKeep = "sso.keep";
    public const string SignInLinkRemove = "sso.unlink";
    public const string SignInLinkFree = "sso.free";
    /// <summary>A provider vouched for somebody who gets no username here; the detail says why.</summary>
    public const string SignInLinkRefuse = "sso.refuse";
    /// <summary>A whole vault was downloaded as a plain-text file (a bulk decrypt).</summary>
    public const string VaultExport = "vault.export";
    /// <summary>Entries were created in a vault from an imported file.</summary>
    public const string VaultImport = "vault.import";
    /// <summary>A site admin downloaded every shared group as one archive (the largest bulk decrypt).</summary>
    public const string SiteExport = "site.export";
    /// <summary>A site admin had a backup made. The nightly ones are not recorded.</summary>
    public const string BackupMake = "backup.make";
    /// <summary>A backup failed, whoever wanted it; the detail says why. Harpo's own further tries are not recorded.</summary>
    public const string BackupFailure = "backup.failure";
    /// <summary>The database was replaced with a backup, on the server; the detail says how far back it goes.</summary>
    public const string BackupRestore = "backup.restore";
    /// <summary>Someone connected the browser extension; what it copies and fills in is <see cref="PasswordCopy"/> and <see cref="TotpReveal"/>, with the detail saying so.</summary>
    public const string ExtensionConnect = "extension.connect";
    public const string ExtensionDisconnect = "extension.disconnect";
    /// <summary>Someone signed in (see <see cref="Services.SignInAudit"/> for this and the next four).</summary>
    public const string LoginSuccess = "login.success";
    /// <summary>The directory refused a name and password. Names an account only if Harpo knows it.</summary>
    public const string LoginFailure = "login.failure";
    /// <summary>An account or a client address reached its limit of failed sign-ins (once per block).</summary>
    public const string LoginBlocked = "login.blocked";
    public const string Logout = "logout";
    /// <summary>Harpo ended someone's sessions by itself; the target says why. Ordinary expiry is not recorded.</summary>
    public const string SessionEnded = "session.ended";

    /// <summary>A secret left the vault: shown on screen, put on a clipboard, or written to an export file.</summary>
    public static readonly string[] Reveals =
        [PasswordReveal, PasswordCopy, RevisionReveal, RevisionCopy, TotpReveal, VaultExport, SiteExport];

    public static readonly string[] Deletions =
        [EntryDelete, GroupDelete, MemberRemove, IconDelete, EntryPurge, BinEmpty, GroupPurge, AccountRemove];

    /// <summary>
    /// Recorded for completeness but routine and frequent: a device syncing its
    /// offline copy, someone opening the health report. They would otherwise
    /// bury the events an auditor is looking for.
    /// </summary>
    public static readonly string[] Background = [OfflineSync, HealthReport, ExposureReport];

    public static readonly string[] SignIns = [LoginSuccess, LoginFailure, LoginBlocked, Logout, SessionEnded];

    /// <summary>Shown dimmed among other events: the background ones, and people simply coming and going.</summary>
    public static bool IsRoutine(string action) => Background.Contains(action) || action is LoginSuccess or Logout;

    public static AuditCategory CategoryOf(string action) =>
        Reveals.Contains(action) ? AuditCategory.Reveals
        : Deletions.Contains(action) ? AuditCategory.Deletions
        : Background.Contains(action) ? AuditCategory.Background
        : SignIns.Contains(action) ? AuditCategory.SignIns
        : AuditCategory.Changes;
}

/// <summary>Coarse grouping of audit actions. "Changes" is everything not named in another category.</summary>
public enum AuditCategory
{
    All,
    Reveals,
    Changes,
    Deletions,
    SignIns,
    Background,
}
