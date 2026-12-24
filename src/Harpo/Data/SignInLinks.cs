namespace Harpo.Data;

// People who sign in through an OpenID Connect provider. See docs/oidc-design.md.

/// <summary>
/// Joins someone at a provider to a Harpo username. <see cref="Id"/> is derived from
/// the provider and their permanent id there, so the same person signing in for the
/// first time at two sites gets one row. Two people linked to one name at two sites
/// keep a row each: the clash can be seen, and blocks both until it is settled.
/// </summary>
public class SignInLink : IReplicatedRow
{
    public Guid Id { get; set; }
    /// <summary>The provider's issuer address, exactly as it gives it.</summary>
    public string Provider { get; set; } = "";
    /// <summary>The permanent id there. Compared exactly: upper and lower case may be two people.</summary>
    public string Subject { get; set; } = "";
    /// <summary>Normalized (lower-case), as in <see cref="GroupMember.Username"/>.</summary>
    public string Username { get; set; } = "";
    /// <summary>The site admin who linked them, or empty: made at their own sign-in.</summary>
    public string LinkedBy { get; set; } = "";
    public DateTime LinkedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }

    public static Guid IdFor(string provider, string subject) => DeterministicGuid.For("sign-in-link", provider, subject);
}

/// <summary>
/// What the provider called someone at their last sign-in. <see cref="Id"/> is the
/// link's. A row of its own, as it changes by itself: a new name arriving at one site
/// must not bring back a link that was removed at another shortly before.
/// </summary>
public class SignInProfile : IReplicatedRow
{
    public Guid Id { get; set; }
    public string DisplayName { get; set; } = "";

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// As <see cref="AccountCursor"/>, for the tables that came after the account tables.
/// Those are grouped into streams (see <see cref="Replication.ReplicatedTables"/>), each
/// with its own marks, so that tables added later need no table like this one again.
/// </summary>
public class StreamCursor
{
    public string Stream { get; set; } = "";
    public string OriginSiteId { get; set; } = "";
    public long LastSeq { get; set; }
}
