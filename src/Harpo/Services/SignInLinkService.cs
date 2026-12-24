using System.Text.RegularExpressions;
using Harpo.Data;
using Harpo.Replication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

/// <summary>Someone the provider has just vouched for.</summary>
/// <param name="Provider">The issuer address in the token.</param>
/// <param name="Subject">Their permanent id at the provider.</param>
/// <param name="Username">What the provider calls them, in full. Only looked at the first time.</param>
public sealed record ProviderPerson(string Provider, string Subject, string Username, string DisplayName);

/// <summary>Why someone the provider vouched for gets no username here.</summary>
public enum LinkRefusal
{
    None,

    /// <summary>The name has characters Harpo does not take in a username.</summary>
    BadName,

    /// <summary>It is their first time here, and the name belongs to somebody.</summary>
    NameInUse,

    /// <summary>They are linked, but the name may be somebody else's, or they have two. A site admin has to settle it.</summary>
    Clash,

    /// <summary>It is their first time here, and a site Harpo syncs with could not take the link yet.</summary>
    OlderSite,
}

/// <param name="Username">Their username, or the one they were refused. As the provider gave it for <see cref="LinkRefusal.BadName"/>.</param>
/// <param name="Sites">For <see cref="LinkRefusal.OlderSite"/>, which ones.</param>
/// <param name="LinkId">The link that gives them the username; empty if they were refused.</param>
public sealed record LinkOutcome(
    string Username, LinkRefusal Refusal = LinkRefusal.None, bool IsNew = false, IReadOnlyList<BlockingSite>? Sites = null, Guid LinkId = default);

/// <summary>How a link stands at the moment.</summary>
public enum LinkState
{
    Good,

    /// <summary>A site admin took the username away from the person.</summary>
    Removed,

    /// <summary>See <see cref="LinkRefusal.Clash"/>.</summary>
    Blocked,
}

/// <summary>
/// Who is who for people from an OpenID Connect provider: a link joins their permanent
/// id there to a username here. Their name counts only the first time, and only if it
/// belongs to nobody. See docs/oidc-design.md.
/// <para>
/// This site may not have heard yet that the name belongs to somebody. So that is asked
/// again at every sign-in, not only at the first: a link is good while nothing here
/// points to another person, or once a site admin has said whose the name is
/// (<see cref="KeepAsync"/>).
/// </para>
/// </summary>
public sealed partial class SignInLinkService
{
    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly ReplicationStatusTracker _tracker;
    private readonly ReplicationOptions _replication;
    private readonly TimeProvider _time;

    public SignInLinkService(
        IDbContextFactory<HarpoDbContext> dbFactory, SessionService sessions, AuditService audit,
        ReplicationStatusTracker tracker, IOptions<ReplicationOptions> replication, TimeProvider time)
    {
        _dbFactory = dbFactory;
        _sessions = sessions;
        _audit = audit;
        _tracker = tracker;
        _replication = replication.Value;
        _time = time;
    }

    // Plain letters only, so that no name can be made to look like another. As long as an e-mail address can be.
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-@+]{0,253}\z")]
    private static partial Regex ValidUsername();

    /// <summary>
    /// The username of someone who has just signed in at the provider. The first time,
    /// this makes the link. Whoever calls it has checked the token.
    /// </summary>
    public async Task<LinkOutcome> ResolveAsync(ProviderPerson person, CancellationToken ct = default)
    {
        if (person.Provider.Length == 0 || person.Subject.Length == 0)
        {
            throw new ArgumentException("Somebody without a provider or a permanent id cannot be told from others.", nameof(person));
        }
        var displayName = person.DisplayName.Trim();
        if (displayName.Length > 100)
        {
            displayName = displayName[..(char.IsHighSurrogate(displayName[99]) ? 99 : 100)]; // not half a character
        }
        LinkOutcome outcome;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var link = await db.LiveSignInLinks.Where(l => l.Provider == person.Provider && l.Subject == person.Subject)
                .OrderBy(l => l.LinkedAtUtc).ThenBy(l => l.Id).FirstOrDefaultAsync(ct);
            outcome = link is not null
                ? new LinkOutcome(link.Username, await IsGoodAsync(db, link, ct) ? LinkRefusal.None : LinkRefusal.Clash)
                : await FirstTimeAsync(db, person, ct);
            if (outcome.Refusal != LinkRefusal.None)
            {
                return outcome;
            }
            if (link is null)
            {
                db.SignInLinks.Add(link = new SignInLink
                {
                    Id = SignInLink.IdFor(person.Provider, person.Subject, outcome.Username),
                    Provider = person.Provider, Subject = person.Subject, Username = outcome.Username, LinkedAtUtc = Now,
                });
            }
            await SetDisplayNameAsync(db, link.Id, displayName, ct);
            await db.SaveChangesAsync(ct);
            outcome = outcome with { LinkId = link.Id };
        }
        if (outcome.IsNew)
        {
            await _audit.RecordAsync(
                new UserContext(outcome.Username, displayName.Length > 0 ? displayName : outcome.Username, false),
                AuditActions.SignInLinkMake, outcome.Username, $"at a sign-in through {person.Provider}");
        }
        return outcome;
    }

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    private async Task<LinkOutcome> FirstTimeAsync(HarpoDbContext db, ProviderPerson person, CancellationToken ct)
    {
        // Before it is made lower-case, which turns some unusual letters into plain ones.
        if (!ValidUsername().IsMatch(person.Username))
        {
            return new LinkOutcome(person.Username, LinkRefusal.BadName);
        }
        var username = person.Username.ToLowerInvariant();
        var id = SignInLink.IdFor(person.Provider, person.Subject, username);
        if (await PointsToSomeoneElseAsync(db, username, null, ct)
            || await db.SignInLinkStates.AnyAsync(s => s.Id == id, ct)) // removed, and the link itself has yet to arrive
        {
            return new LinkOutcome(username, LinkRefusal.NameInUse);
        }
        var sites = await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Links, ct);
        return sites.Count > 0
            ? new LinkOutcome(username, LinkRefusal.OlderSite, Sites: sites)
            : new LinkOutcome(username, IsNew: true);
    }

    /// <summary>Whether a link still gives its person the username: asked as a session opens, and for as long as it lasts.</summary>
    internal static async Task<LinkState> StateAsync(HarpoDbContext db, Guid linkId, CancellationToken ct) =>
        await db.LiveSignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == linkId, ct) is not { } link ? LinkState.Removed
            : await IsGoodAsync(db, link, ct) ? LinkState.Good
            : LinkState.Blocked;

    /// <summary>Whether a link that was not removed gives its person the username.</summary>
    private static async Task<bool> IsGoodAsync(HarpoDbContext db, SignInLink link, CancellationToken ct)
    {
        // Two people with one name, or one person with two names, from two sites that had not
        // synced. No side is taken for the right one, not even one a site admin has confirmed:
        // the other may have stored things under the name since.
        if (await db.LiveSignInLinks.AnyAsync(l => l.Id != link.Id
                && (l.Username == link.Username || (l.Provider == link.Provider && l.Subject == link.Subject)), ct)
            || await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == link.Username, ct))
        {
            return false;
        }
        var kept = await db.SignInLinkStates.AsNoTracking().SingleOrDefaultAsync(s => s.Id == link.Id, ct);
        return kept is not null
            ? (await RemovalsAsync(db, link, ct)).All(kept.Settled.Split(' ').Contains)
            : !await PointsToSomeoneElseAsync(db, link.Username, link, ct);
    }

    /// <summary>
    /// Every removal of somebody else with the username of <paramref name="link"/>, another link
    /// or an account: who, and when. A site admin's decision lists those it settles. One that
    /// is not on the list opens the question again, whatever the times say: the admin did not
    /// know of that person, or they have had the name again since.
    /// </summary>
    private static async Task<List<string>> RemovalsAsync(HarpoDbContext db, SignInLink link, CancellationToken ct)
    {
        var links = await db.SignInLinkStates.AsNoTracking()
            .Where(s => s.IsRemoved && s.Id != link.Id && db.SignInLinks.Any(l => l.Id == s.Id && l.Username == link.Username))
            .Select(s => new { s.Id, At = s.DecidedAtUtc }).ToListAsync(ct);
        var accounts = await db.Accounts.Where(a => a.IsDeleted && a.Username == link.Username)
            .Select(a => new { a.Id, At = a.UpdatedAtUtc }).ToListAsync(ct);
        return links.Concat(accounts).Select(r => Removal(r.Id, r.At)).ToList();
    }

    private static string Removal(Guid id, DateTime at) => $"{id:N}:{at.Ticks}";

    /// <summary>
    /// Whether anything shows that the name is, or was, a person other than the one with
    /// <paramref name="link"/> (null: other than somebody new). A membership somebody only
    /// typed in does not: that is how people are added in advance.
    /// </summary>
    private static async Task<bool> PointsToSomeoneElseAsync(HarpoDbContext db, string username, SignInLink? link, CancellationToken ct)
    {
        var linkId = link?.Id ?? Guid.Empty;
        var since = link?.LinkedAtUtc ?? DateTime.MaxValue;
        // Removed links and accounts too: what belonged to that person may still be here.
        if (await db.SignInLinks.AnyAsync(l => l.Username == username && l.Id != linkId, ct)
            || await db.Accounts.AnyAsync(a => a.Username == username, ct)
            // Codes are for passwords: nobody from a provider sets them up.
            || await db.SecondFactors.AnyAsync(f => !f.IsDeleted && f.EncryptedSecret != "" && f.Username == username, ct))
        {
            return true;
        }
        // Whoever has signed in and looked at their passwords has a vault, if only an empty one. The
        // vault of somebody without a link shows by its id that they were here, even once a site
        // admin has taken it over, so that it has no owner any more, or it has been purged.
        var own = link is null ? [] : await GroupService.VaultIdsOfLinkAsync(db, link.Id, ct);
        var withoutLink = await GroupService.VaultIdsOfNameAsync(db, username, ct);
        return withoutLink.Count > 0
            || await db.Groups.AnyAsync(g => !g.IsPurged && g.OwnerUsername == username && !own.Contains(g.Id), ct)
            // Checked before there was a link, so it was somebody else who was checked. Not what the person
            // made: with a clock that is behind at the second site they use, it seems older than their link.
            || await db.GroupMembers.AnyAsync(m => !m.IsDeleted && m.Verified != false && m.Username == username
                && (link == null || (m.CreatedAtUtc < since && m.AddedBy != username))
                && !db.Groups.Any(g => g.Id == m.GroupId && g.IsPurged), ct);
    }

    /// <summary>Writes only if it changed: every write goes to every site.</summary>
    private static async Task SetDisplayNameAsync(HarpoDbContext db, Guid linkId, string displayName, CancellationToken ct)
    {
        var profile = await db.SignInProfiles.SingleOrDefaultAsync(p => p.Id == linkId, ct);
        if (profile is null)
        {
            db.SignInProfiles.Add(profile = new SignInProfile { Id = linkId });
        }
        (profile.DisplayName, profile.IsDeleted) = (displayName, false);
    }

    /// <summary>
    /// Settles that a username belongs to this person, with everything there is under it:
    /// where a link clashes, and to give a removed one back. Other links to the name go,
    /// and so do other names of the same person.
    /// </summary>
    public async Task KeepAsync(UserContext admin, Guid linkId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        SignInLink link;
        List<SignInLink> others;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            link = await db.SignInLinks.SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            if (await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == link.Username, ct))
            {
                throw new VaultValidationException($"There is also a local account named '{link.Username}'. Remove one of the two first.");
            }
            others = await db.LiveSignInLinks.Where(l => l.Id != link.Id
                && (l.Username == link.Username || (l.Provider == link.Provider && l.Subject == link.Subject))).ToListAsync(ct);
            var now = Now;
            var settled = (await RemovalsAsync(db, link, ct))
                .Concat(others.Where(l => l.Username == link.Username).Select(l => Removal(l.Id, now)));
            await DecideAsync(db, others, removed: true, admin.Username, now, ct);
            await DecideAsync(db, [link], removed: false, admin.Username, now, ct, string.Join(' ', settled));
            await db.SaveChangesAsync(ct);
        }
        foreach (var username in others.Select(l => l.Username).Append(link.Username).Distinct())
        {
            await _sessions.EndAllForUserAsync(username, ct);
        }
        await _audit.RecordAsync(admin, AuditActions.SignInLinkKeep, link.Username, $"for {About(link)}"
            + string.Concat(others.Select(l => $"; removed '{l.Username}' for {About(l)}")));
    }

    /// <summary>
    /// Takes the username away from someone from the provider. What belongs to the name
    /// stays with it, and nobody from the provider gets the name by signing in, that
    /// person included: a site admin has to give it to them (<see cref="KeepAsync"/>).
    /// </summary>
    public async Task RemoveAsync(UserContext admin, Guid linkId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        SignInLink link;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            link = await db.LiveSignInLinks.SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            await DecideAsync(db, [link], removed: true, admin.Username, Now, ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(link.Username, ct);
        await _audit.RecordAsync(admin, AuditActions.SignInLinkRemove, link.Username, $"from {About(link)}");
    }

    /// <summary>Which person, for the audit trail: with a clash, the username is just what does not say.</summary>
    private static string About(SignInLink link) =>
        $"{link.Subject} at {link.Provider}, first signed in on {link.LinkedAtUtc:yyyy-MM-dd HH:mm} UTC";

    private async Task RequireAdminAsync(UserContext admin, CancellationToken ct)
    {
        if (!admin.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can manage accounts.");
        }
        await _sessions.RequireLiveAsync(admin, ct);
    }

    /// <summary>Removes every link to a username; the caller saves. Returns how many there were.</summary>
    internal static async Task<int> RemoveAllAsync(HarpoDbContext db, string username, string by, DateTime now, CancellationToken ct)
    {
        var links = await db.LiveSignInLinks.Where(l => l.Username == username).ToListAsync(ct);
        await DecideAsync(db, links, removed: true, by, now, ct);
        return links.Count;
    }

    private static async Task DecideAsync(
        HarpoDbContext db, List<SignInLink> links, bool removed, string by, DateTime now, CancellationToken ct, string settled = "")
    {
        foreach (var link in links)
        {
            var state = await db.SignInLinkStates.SingleOrDefaultAsync(s => s.Id == link.Id, ct);
            if (state is null)
            {
                db.SignInLinkStates.Add(state = new SignInLinkState { Id = link.Id });
            }
            (state.IsRemoved, state.DecidedBy, state.DecidedAtUtc, state.Settled) = (removed, by, now, settled);
        }
    }
}
