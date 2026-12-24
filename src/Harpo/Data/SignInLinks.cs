namespace Harpo.Data;

// People who sign in through an OpenID Connect provider. See docs/oidc-design.md.

/// <summary>
/// Joins someone at a provider to a Harpo username. Made at their own first sign-in,
/// and never changed after that. <see cref="Id"/> is derived from the provider, their
/// permanent id there and the username, so whatever sites do before they sync stays
/// visible: the same person getting the same name at two sites is one row, but two
/// people with one name, or one person with two names, are two rows, and a clash. Of two
/// versions of one row the earlier stays.
/// <para>
/// A removed link stays: its name goes to nobody else by itself, as what belonged to
/// that person may still be here. See <see cref="SignInLinkState"/>.
/// </para>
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
    public DateTime LinkedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }

    public static Guid IdFor(string provider, string subject, string username) =>
        DeterministicGuid.For("sign-in-link", provider, subject, username);
}

/// <summary>
/// What a site admin decided about a link; <see cref="Id"/> is the link's. No row means
/// that nobody has: the link is as good as the name is free (see
/// <see cref="Services.SignInLinkService"/>). A row of its own, so that someone signing in
/// at a site that has not heard of the decision cannot undo it.
/// </summary>
public class SignInLinkState : IReplicatedRow
{
    public Guid Id { get; set; }
    /// <summary>True: the person no longer has the username. False: it is theirs, with all that belongs to it.</summary>
    public bool IsRemoved { get; set; }
    /// <summary>For a link that is kept, the removals of others with the name that the admin's site knew of.</summary>
    public string Settled { get; set; } = "";
    public string DecidedBy { get; set; } = "";
    public DateTime DecidedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// What the provider called someone at their last sign-in. <see cref="Id"/> is the
/// link's. A row of its own, as it changes by itself.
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
