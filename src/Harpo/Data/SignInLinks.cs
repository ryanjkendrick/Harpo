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
/// A removed link stays: its name goes to nobody else from the provider by itself, as what
/// belonged to that person may still be here. Beside a directory it goes to whoever proves to be
/// the account they had there. See <see cref="SignInLinkState"/>.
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
    /// <summary>When it was last removed, if ever, also if it was given back since: see <see cref="LinkedAccount.FoundAtUtc"/>.</summary>
    public DateTime? RemovedAtUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// An account in Active Directory was found to be the person's with a link: they gave its password, or a
/// site admin was shown who has the name there. A site with a directory takes no link unless the account that
/// has the username there now is one of them, as a username can go to somebody else. More than one if sites have
/// different directories, or an account was deleted and made again.
/// <para>
/// Once the link is removed they give the person nothing, but still no other account gets the name with its
/// vault and groups, until a site admin links it or frees the name, which deletes the rows
/// (<see cref="Services.SignInLinkService.FreeAsync"/>). A row for each time, never changed otherwise: so
/// whatever another site decides before it has heard of one can neither undo nor lose it.
/// </para>
/// </summary>
public class LinkedAccount : IReplicatedRow
{
    public Guid Id { get; set; }
    public Guid LinkId { get; set; }
    /// <summary>The link's.</summary>
    public string Username { get; set; } = "";
    /// <summary><see cref="Security.DirectoryAccount.Id"/>.</summary>
    public string DirectoryId { get; set; } = "";
    /// <summary>
    /// If that was before the link was last removed, it says no more who the person is. Or a site without a
    /// directory could give the name back to somebody whom the link was a mistake for.
    /// </summary>
    public DateTime FoundAtUtc { get; set; }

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
    /// <summary>
    /// When they last signed in, at whichever site, within a day: written again only once it is a
    /// day old, as every write goes to every site. Null if a site admin made the link and they have yet to.
    /// </summary>
    public DateTime? LastSignInUtc { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// A site admin gave a username that already meant something to someone from a provider. Shown
/// to whoever signs in with it, as an admin could give a vault to themselves this way.
/// </summary>
public class LinkNotice : IReplicatedRow
{
    public Guid Id { get; set; }
    public string Username { get; set; } = "";
    /// <summary>Who got it, as the provider knows them: their id there and its address.</summary>
    public string Person { get; set; } = "";
    public string LinkedBy { get; set; } = "";
    public DateTime LinkedAtUtc { get; set; }
    /// <summary>Whether somebody signed in with the username has said they have read it.</summary>
    public bool Seen { get; set; }

    public string OriginSiteId { get; set; } = "";
    public long OriginSeq { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public bool IsDeleted { get; set; }
}

/// <summary>
/// Someone a provider vouched for who got no username here, so that a site admin can link them
/// (<see cref="Services.SignInLinkService.LinkAsync"/>). One row for each person, on this site
/// only, and not for long.
/// </summary>
public class RefusedSignIn
{
    /// <summary>Derived from the provider and the permanent id there.</summary>
    public Guid Id { get; set; }
    public string Provider { get; set; } = "";
    public string Subject { get; set; } = "";
    /// <summary>What the provider calls them, which may be no username Harpo takes; "" if it does not say.</summary>
    public string Username { get; set; } = "";
    public string DisplayName { get; set; } = "";
    /// <summary>For a site admin to read.</summary>
    public string Reason { get; set; } = "";
    public DateTime LastAtUtc { get; set; }

    public static Guid IdFor(string provider, string subject) => DeterministicGuid.For("refused-sign-in", provider, subject);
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
