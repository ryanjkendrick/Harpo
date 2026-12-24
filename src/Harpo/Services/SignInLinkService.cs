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
                ? new LinkOutcome(link.Username, (await Evidence.LoadAsync(db, [link.Username], [link], ct)).IsGood(link) ? LinkRefusal.None : LinkRefusal.Clash)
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
        if ((await Evidence.LoadAsync(db, [username], [], ct)).PointsToSomeoneElse(username, null)
            || await db.SignInLinkStates.AnyAsync(s => s.Id == id, ct)) // removed, and the link itself has yet to arrive
        {
            return new LinkOutcome(username, LinkRefusal.NameInUse);
        }
        var sites = await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Links, ct);
        return sites.Count > 0
            ? new LinkOutcome(username, LinkRefusal.OlderSite, Sites: sites)
            : new LinkOutcome(username, IsNew: true);
    }

    /// <summary>
    /// Whether links still give their people the username: asked as a session opens, and for all
    /// that are open every 30 seconds, so with a few queries for many of them, not a few for each.
    /// </summary>
    internal static async Task<Dictionary<Guid, LinkState>> StatesAsync(HarpoDbContext db, IEnumerable<Guid> linkIds, CancellationToken ct)
    {
        var states = new Dictionary<Guid, LinkState>();
        foreach (var ids in linkIds.Distinct().Chunk(500))
        {
            var links = await db.LiveSignInLinks.AsNoTracking().Where(l => ids.Contains(l.Id)).ToDictionaryAsync(l => l.Id, ct);
            var known = await Evidence.LoadAsync(db, links.Values.Select(l => l.Username), links.Values, ct);
            foreach (var id in ids)
            {
                states[id] = !links.TryGetValue(id, out var link) ? LinkState.Removed : known.IsGood(link) ? LinkState.Good : LinkState.Blocked;
            }
        }
        return states;
    }

    private static string Removal(Guid id, DateTime at) => $"{id:N}:{at.Ticks}";

    /// <summary>Everything stored that says whose some usernames are, read once, and what follows from it.</summary>
    private sealed class Evidence
    {
        private ILookup<string, SignInLink> _byName = null!;
        private ILookup<(string, string), SignInLink> _byPerson = null!;
        private Dictionary<Guid, SignInLinkState> _states = [];
        private ILookup<string, (Guid Id, bool IsDeleted, DateTime UpdatedAtUtc)> _accounts = null!;
        private ILookup<string, (DateTime CreatedAtUtc, string AddedBy)> _memberships = null!;
        private ILookup<string, Guid> _vaults = null!;
        private HashSet<string> _withCodes = [];
        private HashSet<string> _withVaultWithoutLink = [];
        private Dictionary<Guid, List<Guid>> _vaultsOfLink = [];

        /// <param name="of">Links to ask about, whose people may have other usernames, too.</param>
        public static async Task<Evidence> LoadAsync(HarpoDbContext db, IEnumerable<string> usernames, IReadOnlyCollection<SignInLink> of, CancellationToken ct)
        {
            var names = usernames.Distinct().ToList();
            var subjects = of.Select(l => l.Subject).Distinct().ToList();
            // Removed links and accounts too: what belonged to that person may still be here.
            var links = await db.SignInLinks.AsNoTracking().Where(l => names.Contains(l.Username) || subjects.Contains(l.Subject)).ToListAsync(ct);
            var ids = links.Select(l => l.Id).ToList();
            var vaultsOfLink = await GroupService.VaultIdsOfLinksAsync(db, of.Select(l => l.Id).ToList(), ct);
            return new Evidence
            {
                _byName = links.ToLookup(l => l.Username),
                _byPerson = links.ToLookup(l => (l.Provider, l.Subject)),
                _states = await db.SignInLinkStates.AsNoTracking().Where(s => ids.Contains(s.Id)).ToDictionaryAsync(s => s.Id, ct),
                _accounts = (await db.Accounts.Where(a => names.Contains(a.Username))
                    .Select(a => new { a.Username, a.Id, a.IsDeleted, a.UpdatedAtUtc }).ToListAsync(ct)).ToLookup(a => a.Username, a => (a.Id, a.IsDeleted, a.UpdatedAtUtc)),
                // Codes are for passwords: nobody from a provider sets them up.
                _withCodes = (await db.SecondFactors.Where(f => !f.IsDeleted && f.EncryptedSecret != "" && names.Contains(f.Username))
                    .Select(f => f.Username).ToListAsync(ct)).ToHashSet(),
                _vaultsOfLink = vaultsOfLink,
                // Whoever has signed in and looked at their passwords has a vault, if only an empty one. The
                // vault of somebody without a link shows by its id that they were here, even once a site
                // admin has taken it over, so that it has no owner any more, or it has been purged.
                _withVaultWithoutLink = await GroupService.NamesWithVaultAsync(db, names, ct),
                _vaults = (await db.Groups.Where(g => !g.IsPurged && g.OwnerUsername != null && names.Contains(g.OwnerUsername))
                    .Select(g => new { g.Id, g.OwnerUsername }).ToListAsync(ct)).ToLookup(g => g.OwnerUsername!, g => g.Id),
                _memberships = (await db.GroupMembers.Where(m => !m.IsDeleted && m.Verified != false && names.Contains(m.Username)
                        && !db.Groups.Any(g => g.Id == m.GroupId && g.IsPurged))
                    .Select(m => new { m.Username, m.CreatedAtUtc, m.AddedBy }).ToListAsync(ct)).ToLookup(m => m.Username, m => (m.CreatedAtUtc, m.AddedBy)),
            };
        }

        private bool IsRemoved(SignInLink link) => _states.TryGetValue(link.Id, out var state) && state.IsRemoved;

        /// <summary>Whether a link that was not removed gives its person the username.</summary>
        public bool IsGood(SignInLink link)
        {
            // Two people with one name, or one person with two names, from two sites that had not
            // synced. No side is taken for the right one, not even one a site admin has confirmed:
            // the other may have stored things under the name since.
            if (_byName[link.Username].Concat(_byPerson[(link.Provider, link.Subject)]).Any(l => l.Id != link.Id && !IsRemoved(l))
                || _accounts[link.Username].Any(a => !a.IsDeleted))
            {
                return false;
            }
            return _states.TryGetValue(link.Id, out var kept)
                ? Removals(link).All(kept.Settled.Split(' ').Contains)
                : !PointsToSomeoneElse(link.Username, link);
        }

        /// <summary>
        /// Every removal of somebody else with the username of <paramref name="link"/>, another link
        /// or an account: who, and when. A site admin's decision lists those it settles. One that
        /// is not on the list opens the question again, whatever the times say: the admin did not
        /// know of that person, or they have had the name again since.
        /// </summary>
        public IEnumerable<string> Removals(SignInLink link) =>
            _byName[link.Username].Where(l => l.Id != link.Id && IsRemoved(l)).Select(l => Removal(l.Id, _states[l.Id].DecidedAtUtc))
                .Concat(_accounts[link.Username].Where(a => a.IsDeleted).Select(a => Removal(a.Id, a.UpdatedAtUtc)));

        /// <summary>
        /// Whether anything shows that the name is, or was, a person other than the one with
        /// <paramref name="link"/> (null: other than somebody new). A membership somebody only
        /// typed in does not: that is how people are added in advance.
        /// </summary>
        public bool PointsToSomeoneElse(string username, SignInLink? link) =>
            _byName[username].Any(l => l.Id != link?.Id)
            || _accounts[username].Any()
            || _withCodes.Contains(username)
            || _withVaultWithoutLink.Contains(username)
            || _vaults[username].Any(id => link is null || !_vaultsOfLink[link.Id].Contains(id))
            // Checked before there was a link, so it was somebody else who was checked. Not what the person
            // made: with a clock that is behind at the second site they use, it seems older than their link.
            || _memberships[username].Any(m => link is null || (m.CreatedAtUtc < link.LinkedAtUtc && m.AddedBy != username));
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
            var settled = (await Evidence.LoadAsync(db, [link.Username], [link], ct)).Removals(link)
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
