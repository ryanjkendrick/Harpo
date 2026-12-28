using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

/// <summary>What linking somebody would do. Thrown until a site admin says yes to it, with <paramref name="answer"/>.</summary>
/// <param name="answer">Stands for these points and for the accounts, vaults and passwords behind them.</param>
public sealed class LinkQuestionException(IReadOnlyList<string> points, string answer) : NameInUseException(string.Join('\n', points))
{
    public IReadOnlyList<string> Points => points;
    public string Answer => answer;
}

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

    /// <summary>This site has a directory, and nobody has said yet who they are in it.</summary>
    NotInDirectory,
}

/// <param name="Username">Their username, or the one they were refused. As the provider gave it for <see cref="LinkRefusal.BadName"/>.</param>
/// <param name="Sites">For <see cref="LinkRefusal.OlderSite"/>, which ones.</param>
/// <param name="LinkId">The link that gives them the username; empty if they were refused.</param>
/// <param name="DirectoryIds">Beside a directory, the accounts there that are this person's, separated by spaces.</param>
public sealed record LinkOutcome(
    string Username, LinkRefusal Refusal = LinkRefusal.None, bool IsNew = false, IReadOnlyList<BlockingSite>? Sites = null, Guid LinkId = default,
    string DirectoryIds = "")
{
    /// <summary>Whether an account in the directory was found to be this person's.</summary>
    public bool IsAccount(string directoryId) => directoryId.Length > 0 && DirectoryIds.Split(' ').Contains(directoryId);
}

/// <summary>How a link stands at the moment.</summary>
public enum LinkState
{
    Good,

    /// <summary>A site admin took the username away from the person.</summary>
    Removed,

    /// <summary>See <see cref="LinkRefusal.Clash"/>.</summary>
    Blocked,

    /// <summary>In order, but made where there is no directory: see <see cref="LinkRefusal.NotInDirectory"/>.</summary>
    Unproven,
}

/// <summary>Someone with a link to a username, as others see them.</summary>
public sealed record LinkedPerson(Guid LinkId, string Username, string DisplayName, LinkState State);

/// <summary>A link as the Administration page lists it.</summary>
/// <param name="LinkedBy">The site admin or, with their old password, the person who said whose the name is; "" if it was made at a first sign-in.</param>
/// <param name="LastSignInUtc">Within a day; null if they have yet to sign in.</param>
/// <param name="HoldsName">It is known which account in the directory is theirs, or was: no other gets the name by itself.</param>
/// <param name="WasAnothers">The same goes for somebody else who had the name, as another account: without the link, not even this person gets it.</param>
public sealed record LinkSummary(
    Guid Id, string Username, string DisplayName, string Provider, string Subject, LinkState State,
    string LinkedBy, DateTime LinkedAtUtc, DateTime? LastSignInUtc, bool HoldsName = false, bool WasAnothers = false);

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
    private readonly OidcOptions _provider;
    private readonly IDirectory? _directory;
    private readonly IAccountStatus? _accounts;

    public SignInLinkService(
        IDbContextFactory<HarpoDbContext> dbFactory, SessionService sessions, AuditService audit,
        ReplicationStatusTracker tracker, IOptions<ReplicationOptions> replication, TimeProvider time,
        OidcOptions? provider = null, IDirectory? directory = null, IAccountStatus? accounts = null)
    {
        _dbFactory = dbFactory;
        _sessions = sessions;
        _audit = audit;
        _tracker = tracker;
        _replication = replication.Value;
        _time = time;
        _provider = provider ?? new OidcOptions();
        _directory = directory;
        _accounts = accounts;
    }

    // Plain letters only, so that no name can be made to look like another. As long as an e-mail address can be.
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-@+]{0,253}\z")]
    private static partial Regex ValidUsername();

    /// <summary>
    /// The username of someone who has just signed in at the provider. The first time,
    /// this makes the link. Whoever calls it has checked the token. Where there is a directory, that has to
    /// be asked next who has the username now (<see cref="LinkOutcome.IsAccount"/>), and then <see cref="SeenAsync"/>.
    /// </summary>
    /// <param name="make">False: somebody new is only told of (<see cref="LinkOutcome.IsNew"/>), and gets no link yet.</param>
    public async Task<LinkOutcome> ResolveAsync(ProviderPerson person, bool make = true, CancellationToken ct = default)
    {
        if (person.Provider.Length == 0 || person.Subject.Length == 0)
        {
            throw new ArgumentException("Somebody without a provider or a permanent id cannot be told from others.", nameof(person));
        }
        var displayName = Shorten(person.DisplayName);
        LinkOutcome outcome;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var link = await db.LiveSignInLinks.Where(l => l.Provider == person.Provider && l.Subject == person.Subject)
                .OrderBy(l => l.LinkedAtUtc).ThenBy(l => l.Id).FirstOrDefaultAsync(ct);
            outcome = link is not null ? new LinkOutcome(link.Username, (await Evidence.LoadAsync(db, [link.Username], [link], ct)).StateOf(link, _provider.WithDirectory) switch
                {
                    LinkState.Good => LinkRefusal.None,
                    LinkState.Unproven => LinkRefusal.NotInDirectory,
                    _ => LinkRefusal.Clash,
                })
                : _provider.WithDirectory ? new LinkOutcome("", LinkRefusal.NotInDirectory) // whatever the provider calls them
                : await FirstTimeAsync(db, person, ct);
            if (outcome.Refusal != LinkRefusal.None || (outcome.IsNew && !make))
            {
                return outcome;
            }
            if (_provider.WithDirectory)
            {
                return outcome with { LinkId = link!.Id, DirectoryIds = string.Join(' ', (await AccountsOfAsync(db, [link.Id], ct))[link.Id]) };
            }
            if (link is null)
            {
                db.SignInLinks.Add(link = new SignInLink
                {
                    Id = SignInLink.IdFor(person.Provider, person.Subject, outcome.Username),
                    Provider = person.Provider, Subject = person.Subject, Username = outcome.Username, LinkedAtUtc = Now,
                });
            }
            await SetProfileAsync(db, link.Id, displayName, Now, ct);
            await ForgetRefusalAsync(db, person.Provider, person.Subject, ct);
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

    /// <summary>They have signed in, as the directory has said that they may.</summary>
    public async Task SeenAsync(ProviderPerson person, Guid linkId, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        await SetProfileAsync(db, linkId, Shorten(person.DisplayName), Now, ct);
        await ForgetRefusalAsync(db, person.Provider, person.Subject, ct);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>The accounts in the directory that say who somebody is, of links that are there.</summary>
    private static IQueryable<LinkedAccount> Confirmed(HarpoDbContext db) => db.LinkedAccounts.AsNoTracking()
        .Where(a => !a.IsDeleted && !db.SignInLinkStates.Any(s => s.Id == a.LinkId && (s.IsRemoved || s.RemovedAtUtc >= a.FoundAtUtc)));

    /// <summary>For each of the links that is still there, which accounts in the directory are the person's.</summary>
    internal static async Task<ILookup<Guid, string>> AccountsOfAsync(HarpoDbContext db, IReadOnlyCollection<Guid> linkIds, CancellationToken ct) =>
        (await Confirmed(db).Where(a => linkIds.Contains(a.LinkId)).Select(a => new { a.LinkId, a.DirectoryId }).Distinct().OrderBy(a => a.DirectoryId).ToListAsync(ct))
            .ToLookup(a => a.LinkId, a => a.DirectoryId);

    /// <summary>
    /// For each of the usernames, whose it is or was through a link: the accounts that person had in the directory.
    /// What is stored under it is another person's for whoever is none of these, for any of the links.
    /// </summary>
    internal static async Task<ILookup<string, (Guid LinkId, HashSet<string> Accounts)>> HoldersAsync(HarpoDbContext db, IReadOnlyCollection<string> usernames, CancellationToken ct) =>
        (await db.LinkedAccounts.AsNoTracking().Where(a => !a.IsDeleted && usernames.Contains(a.Username)).ToListAsync(ct))
            .GroupBy(a => (a.Username, a.LinkId)).ToLookup(g => g.Key.Username, g => (g.Key.LinkId, g.Select(a => a.DirectoryId).ToHashSet()));

    /// <summary>
    /// Whether somebody else had the username through a link, as another account in the directory than this
    /// one. Then what is stored under it may be another person's.
    /// </summary>
    /// <param name="ownLinkId">The person's own link to the name, if it is there. What was settled with it does not count.</param>
    internal static async Task<bool> WasAnotherAccountsAsync(HarpoDbContext db, string username, string directoryId, Guid? ownLinkId, CancellationToken ct)
    {
        var others = (await HoldersAsync(db, [username], ct))[username]
            .Where(h => h.LinkId != ownLinkId && !h.Accounts.Contains(directoryId)).Select(h => h.LinkId).ToList();
        if (others.Count == 0)
        {
            return false;
        }
        var settled = (await db.SignInLinkStates.Where(s => s.Id == ownLinkId).Select(s => s.Settled).SingleOrDefaultAsync(ct) ?? "").Split(' ');
        var removals = await db.SignInLinkStates.Where(s => others.Contains(s.Id)).ToDictionaryAsync(s => s.Id, s => Removal(s.Id, s.DecidedAtUtc), ct);
        return others.Any(id => !settled.Contains(removals.GetValueOrDefault(id)));
    }

    private static string Shorten(string displayName)
    {
        displayName = displayName.Trim();
        return displayName.Length <= 100 ? displayName : displayName[..(char.IsHighSurrogate(displayName[99]) ? 99 : 100)]; // not half a character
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
    /// <param name="withDirectory">This site has a directory, so a link has to say who somebody is in it.</param>
    internal static async Task<Dictionary<Guid, LinkState>> StatesAsync(HarpoDbContext db, IEnumerable<Guid> linkIds, bool withDirectory, CancellationToken ct)
    {
        var states = new Dictionary<Guid, LinkState>();
        foreach (var ids in linkIds.Distinct().Chunk(500))
        {
            var links = await db.LiveSignInLinks.AsNoTracking().Where(l => ids.Contains(l.Id)).ToDictionaryAsync(l => l.Id, ct);
            var known = await Evidence.LoadAsync(db, links.Values.Select(l => l.Username), links.Values, ct);
            foreach (var id in ids)
            {
                states[id] = links.TryGetValue(id, out var link) ? known.StateOf(link, withDirectory) : LinkState.Removed;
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
        private ILookup<string, (DateTime CreatedAtUtc, string AddedBy, Guid? LinkId)> _memberships = null!;
        private ILookup<string, Guid> _vaults = null!;
        private HashSet<string> _withCodes = [];
        private HashSet<string> _withVaultWithoutLink = [];
        private Dictionary<Guid, List<Guid>> _vaultsOfLink = [];
        private ILookup<Guid, string> _directoryAccounts = null!;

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
                _directoryAccounts = await AccountsOfAsync(db, of.Select(l => l.Id).ToList(), ct),
                // Whoever has signed in and looked at their passwords has a vault, if only an empty one. The
                // vault of somebody without a link shows by its id that they were here, even once a site
                // admin has taken it over, so that it has no owner any more, or it has been purged.
                _withVaultWithoutLink = await GroupService.NamesWithVaultAsync(db, names, ct),
                _vaults = (await db.Groups.Where(g => !g.IsPurged && g.OwnerUsername != null && names.Contains(g.OwnerUsername))
                    .Select(g => new { g.Id, g.OwnerUsername }).ToListAsync(ct)).ToLookup(g => g.OwnerUsername!, g => g.Id),
                _memberships = (await db.GroupMembers.Where(m => !m.IsDeleted && m.Verified != false && names.Contains(m.Username)
                        && !db.Groups.Any(g => g.Id == m.GroupId && g.IsPurged))
                    .Select(m => new { m.Username, m.CreatedAtUtc, m.AddedBy, m.LinkId }).ToListAsync(ct))
                    .ToLookup(m => m.Username, m => (m.CreatedAtUtc, m.AddedBy, m.LinkId)),
            };
        }

        private bool IsRemoved(SignInLink link) => _states.TryGetValue(link.Id, out var state) && state.IsRemoved;

        /// <param name="link">One that was not removed.</param>
        public LinkState StateOf(SignInLink link, bool withDirectory) => !IsGood(link) ? LinkState.Blocked
            : withDirectory && !_directoryAccounts[link.Id].Any() ? LinkState.Unproven
            : LinkState.Good;

        /// <summary>Whether a link that was not removed gives its person the username.</summary>
        private bool IsGood(SignInLink link)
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

        /// <summary>Whether somebody without a link has used the name: with an account, or with a directory password.</summary>
        public bool HadAnotherWayIn(string username) =>
            _withVaultWithoutLink.Contains(username) || _memberships[username].Any(m => m.LinkId is null && m.AddedBy != username);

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
            // It says which link was meant. If it does not, and it was checked before there was a link, it was
            // somebody else who was checked. Not what the person made: with a clock that is behind at the
            // second site they use, it seems older than their link.
            || _memberships[username].Any(m => link is null
                || (m.LinkId is { } meant ? meant != link.Id : m.CreatedAtUtc < link.LinkedAtUtc && m.AddedBy != username));
    }

    /// <summary>Writes only if something changed: every write goes to every site.</summary>
    /// <param name="signedInAt">Null if they have not just signed in.</param>
    private static async Task SetProfileAsync(HarpoDbContext db, Guid linkId, string displayName, DateTime? signedInAt, CancellationToken ct)
    {
        var profile = await db.SignInProfiles.SingleOrDefaultAsync(p => p.Id == linkId, ct);
        if (profile is null)
        {
            db.SignInProfiles.Add(profile = new SignInProfile { Id = linkId });
        }
        (profile.DisplayName, profile.IsDeleted) = (displayName, false);
        if (signedInAt is { } at && !(at - profile.LastSignInUtc < TimeSpan.FromDays(1)))
        {
            profile.LastSignInUtc = at;
        }
    }

    // ---- who gets a name that means something already: a site admin says, or the old password does ----

    /// <summary>
    /// Settles that a username belongs to this person, with everything there is under it:
    /// where a link clashes, and to give a removed one back. Other links to the name go, and
    /// so do other names of the same person and a local account of the name.
    /// </summary>
    /// <param name="confirmed">
    /// The question the admin has said yes to: the <see cref="LinkQuestionException.Answer"/> that came with it.
    /// If something else would happen by now, it is thrown again with what that is.
    /// </param>
    public async Task KeepAsync(UserContext admin, Guid linkId, string? confirmed = null, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await GiveAsync(admin, async db =>
        {
            var link = await db.SignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            var profile = await db.SignInProfiles.AsNoTracking().SingleOrDefaultAsync(p => p.Id == linkId, ct);
            return (new ProviderPerson(link.Provider, link.Subject, link.Username, profile?.DisplayName ?? ""), link.Username);
        }, keeps: true, confirmed, ct);
    }

    /// <summary>Gives a username to someone who was refused here, whatever the provider calls them.</summary>
    /// <param name="refusedId">Of the <see cref="RefusedSignIn"/>.</param>
    public async Task LinkAsync(UserContext admin, Guid refusedId, string username, string? confirmed = null, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await GiveAsync(admin, async db =>
        {
            var refused = await db.RefusedSignIns.AsNoTracking().SingleOrDefaultAsync(r => r.Id == refusedId, ct)
                ?? throw new VaultNotFoundException("That sign-in is no longer listed. Ask the person to sign in once more.");
            return (new ProviderPerson(refused.Provider, refused.Subject, refused.Username, refused.DisplayName), username);
        }, keeps: false, confirmed, ct);
    }

    /// <summary>
    /// Gives someone who has a username here another one: they said they were new, and have used Harpo
    /// before. What they stored under the first name stays there.
    /// </summary>
    public async Task MoveAsync(UserContext admin, Guid linkId, string username, string? confirmed = null, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await GiveAsync(admin, async db =>
        {
            var link = await db.LiveSignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            var profile = await db.SignInProfiles.AsNoTracking().SingleOrDefaultAsync(p => p.Id == linkId, ct);
            return (new ProviderPerson(link.Provider, link.Subject, link.Username, profile?.DisplayName ?? ""), username);
        }, keeps: false, confirmed, ct);
    }

    private async Task GiveAsync(
        UserContext admin, Func<HarpoDbContext, Task<(ProviderPerson Person, string Username)>> find, bool keeps, string? confirmed, CancellationToken ct)
    {
        ProviderPerson person;
        string username, belongs;
        Given given;
        InDirectory? there = null;
        if (_provider.WithDirectory)
        {
            await using var db = await _dbFactory.CreateDbContextAsync(ct);
            var wanted = (await find(db)).Username.Trim().ToLowerInvariant();
            RequireNoAccount(wanted, await LocalAuthenticator.LoadAsync(db, [wanted], ct)); // or that would be who is found
            there = await FindInDirectoryAsync(wanted, ct); // may take a while, so not under the write gate
        }
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            await RequireStillInAsync(db, admin, ct);
            (person, username) = await find(db);
            username = there?.Username ?? username.Trim(); // a directory may take one letter for another, and has names Harpo gives nobody
            if (there is null && !ValidUsername().IsMatch(username)) // before it is made lower-case, as at a first sign-in
            {
                throw new VaultValidationException("Use letters, digits and . - _ @ + for the username, starting with a letter or digit.", "username");
            }
            username = username.ToLowerInvariant();
            var losing = await OthersAsync(db, person, username, ct);
            // Only where two people have the name at the moment does a site admin choose between them.
            if (losing.FirstOrDefault(l => l.Username == username) is { } holder
                && !(keeps && await db.LiveSignInLinks.AnyAsync(l => l.Username == username && l.Provider == person.Provider && l.Subject == person.Subject, ct)))
            {
                throw new VaultValidationException(
                    $"'{username}' is somebody else who signs in with single sign-on: {await DescribeAsync(db, holder, ct)}. If the name is not theirs, remove that link first.", "username");
            }
            if (!keeps)
            {
                await RequireNoOlderSiteAsync(db, ct);
            }
            var accounts = await LocalAuthenticator.LoadAsync(db, [username], ct);
            if (there is not null)
            {
                RequireNoAccount(username, accounts);
            }
            if (username == admin.Username && admin.LinkId is null)
            {
                if (there is not null && losing.FirstOrDefault(l => l.Username != username) is { } earlier)
                {
                    throw new VaultValidationException(
                        $"That is the username you are signed in with. If this is you, first remove '{earlier.Username}' from single sign-on in the list below. Then sign out, sign in with single sign-on and give your password when Harpo asks for it.", "username");
                }
                throw new VaultValidationException(accounts.Count > 0 || there is not null
                    ? "That is the account you are signed in with. To keep it, sign out, sign in with single sign-on and give your password when Harpo asks for it."
                    : "That is the username you are signed in with, and you could not sign in with it any more. Another site administrator can link it.", "username");
            }
            if (admin.LinkId is { } own && losing.FirstOrDefault(l => l.Id == own) is { } mine && IsAdminByName(mine.Username) && !IsAdminByName(username))
            {
                throw new VaultValidationException(
                    $"You are a site administrator as '{mine.Username}', by the setting Auth:Oidc:AdminUsers, which does not name '{username}'. Add '{username}' to it first.", "username");
            }
            if (there is { IsSiteAdmin: false } && losing.Any(l => l.Id == admin.LinkId))
            {
                throw new VaultValidationException($"You would not be a site administrator any more: '{username}' is not one in Active Directory.", "username");
            }
            belongs = await AccountService.WhatBelongsToAsync(db, username, ct, codes: false);
            var question = await QuestionAsync(db, person, username, belongs, accounts, losing, there, ct);
            if (question is not null && question.Answer != confirmed)
            {
                throw question;
            }
            given = await WriteAsync(db, person, username, accounts, admin.Username, signedInAt: null, there?.Id ?? "", ct);
            if (question is not null)
            {
                db.LinkNotices.Add(new LinkNotice { Id = Guid.NewGuid(), Username = username, Person = About(person), LinkedBy = admin.Username, LinkedAtUtc = Now });
            }
            await db.SaveChangesAsync(ct);
            await given.Transaction.CommitAsync(ct);
            await given.Transaction.DisposeAsync();
        }
        await AfterAsync(given, username, ct);
        await _audit.RecordAsync(admin, keeps ? AuditActions.SignInLinkKeep : AuditActions.SignInLinkMake, username,
            $"for {(keeps ? About(given.Link) : About(person))}" + (belongs.Length > 0 ? $", with {belongs}" : "") + given.Removed);
    }

    private sealed record InDirectory(string Id, string Username, string DisplayName, bool IsSiteAdmin);

    private static void RequireNoAccount(string username, List<LocalAccount> accounts)
    {
        if (accounts.Count > 0)
        {
            throw new VaultValidationException(
                $"'{username}' is an account kept in Harpo, which goes on with its own password. If the name is to be somebody from Active Directory, remove that account first.", "username");
        }
    }

    /// <summary>Who has the username in the directory, for the site admin to see; throws if that is nobody who can sign in, or cannot be told.</summary>
    private async Task<InDirectory> FindInDirectoryAsync(string username, CancellationToken ct)
    {
        var found = await _directory!.LookupAccountAsync(username, ct);
        var status = found is { Status: DirectoryLookupStatus.Found, Account: { Disabled: false } account }
            ? await _accounts!.RevalidateAsync(account.Username, ct) : RevalidationResult.Unknown;
        return (found.Status, status.Status) switch
        {
            (DirectoryLookupStatus.Found, DirectoryAccountStatus.Active) when status.DirectoryId.Length == 0 => throw new VaultValidationException(NoId, "username"),
            (DirectoryLookupStatus.Found, DirectoryAccountStatus.Active) when status.DirectoryId == found.Account!.Id =>
                new InDirectory(status.DirectoryId, found.Account.Username, found.Account.DisplayName, status.IsSiteAdmin),
            (DirectoryLookupStatus.NotFound, _) => throw new VaultValidationException($"There is no '{username}' in Active Directory.", "username"),
            (DirectoryLookupStatus.Ambiguous, _) => throw new VaultValidationException(
                $"More than one account in Active Directory is named '{username}'. Narrow Auth:Ldap:SearchBase.", "username"),
            (DirectoryLookupStatus.Found, DirectoryAccountStatus.Disabled) => throw Disabled(),
            (DirectoryLookupStatus.Found, _) when found.Account!.Disabled => throw Disabled(),
            _ => throw new VaultValidationException($"Active Directory cannot be asked at the moment who '{username}' is. Try again later.", "username"),
        };

        VaultValidationException Disabled() => new($"'{username}' is disabled in Active Directory, or has expired.", "username");
    }

    /// <summary>
    /// All that happens when the name is given to the person, for a site admin to say yes to; null if
    /// nobody loses anything and nothing comes with it. "They" are the person, whom the dialog
    /// names. What it leaves out would happen unasked.
    /// </summary>
    private async Task<LinkQuestionException?> QuestionAsync(
        HarpoDbContext db, ProviderPerson person, string username, string belongs, List<LocalAccount> accounts, List<SignInLink> losing, InDirectory? there, CancellationToken ct)
    {
        var says = new List<string>();
        if (there is not null)
        {
            says.Add($"In Active Directory, '{username}' is {there.DisplayName}{(there.IsSiteAdmin ? ", a site administrator" : "")}. The Active Directory password alone no longer opens Harpo, at any site.");
        }
        if (there is not null)
        {
            var others = (await HoldersAsync(db, [username], ct))[username].Where(h => !h.Accounts.Contains(there.Id)).Select(h => h.LinkId).ToList();
            foreach (var link in await db.SignInLinks.AsNoTracking().Where(l => others.Contains(l.Id)).OrderBy(l => l.LinkedAtUtc).ThenBy(l => l.Id).ToListAsync(ct))
            {
                says.Add($"It was another account in Active Directory that '{username}' was for {await DescribeAsync(db, link, ct)}. This one may be another person's.");
            }
        }
        var id = SignInLink.IdFor(person.Provider, person.Subject, username);
        var decided = await db.SignInLinkStates.AsNoTracking().SingleOrDefaultAsync(s => s.Id == id, ct);
        if (decided is { IsRemoved: true })
        {
            says.Add($"{decided.DecidedBy} took this username away from them on {decided.DecidedAtUtc:yyyy-MM-dd}.");
        }
        if (belongs.Length > 0)
        {
            says.Add($"'{username}' has {belongs}. All of that is theirs from then on.");
        }
        var hasCodes = await SecondFactorService.FindAsync(db, username, ct) is not null;
        var codesGo = hasCodes && await CodesGoAsync(db, username, accounts, ct);
        if (there is null && accounts.Count == 0 && ((hasCodes && !codesGo) || (await Evidence.LoadAsync(db, [username], [], ct)).HadAnotherWayIn(username)))
        {
            // This site does not know who is in the directory of another.
            says.Add($"If somebody signs in as '{username}' with a directory password, they no longer can, at any site.");
        }
        foreach (var account in accounts)
        {
            // If only the clash this settles keeps them out, they are an admin all the same.
            var works = (account with { Clashes = false }).CanSignIn;
            var isLast = account.Account.IsSiteAdmin && works && !(await LocalAuthenticator.LoadAsync(db, null, ct))
                .Any(a => a.Account.Username != username && a.Account.IsSiteAdmin && a.CanSignIn);
            says.Add($"The local account '{username}' is removed, and its password{(codesGo ? " and one-time codes stop" : " stops")} working."
                + (isLast ? " It is the only local site administrator." : account.Account.IsSiteAdmin ? " It is a site administrator." : ""));
        }
        foreach (var link in losing)
        {
            var own = link.Username == username ? "" : await AccountService.WhatBelongsToAsync(db, link.Username, ct, codes: false);
            says.Add(link.Username == username ? $"{await DescribeAsync(db, link, ct)} has the username now, and loses it."
                : $"They lose the username '{link.Username}'" + (own.Length > 0 ? $", which has {own}." : "."));
            if (link.Username != username && IsAdminByName(link.Username) && !IsAdminByName(username))
            {
                says.Add($"As '{link.Username}' they are a site administrator at this site, by the setting Auth:Oidc:AdminUsers, which does not name '{username}'.");
            }
        }
        if (IsAdminByName(username) && !losing.Any(l => l.Username != username && IsAdminByName(l.Username)))
        {
            says.Add($"Whoever signs in as '{username}' is a site administrator at this site, by the setting Auth:Oidc:AdminUsers.");
        }
        if (says.Count == 0)
        {
            return null;
        }
        // The words count things; the answer is to these very ones, and to the last decision about the person.
        var behind = losing.Select(l => l.Id).ToList();
        foreach (var name in losing.Select(l => l.Username).Append(username).Distinct())
        {
            behind.AddRange(await AccountService.IdsBehindAsync(db, name, ct));
        }
        var all = string.Join('\n', says.Append($"{decided?.IsRemoved} {decided?.DecidedAtUtc:O} {there?.Id}").Concat(behind.Select(id => id.ToString()).Order(StringComparer.Ordinal)));
        return new LinkQuestionException(says, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(all))));
    }

    private bool IsAdminByName(string username) => _provider.AdminList.Contains(username);

    /// <summary>The links that go when the person gets the name: other people's to it, and theirs to other names.</summary>
    private static Task<List<SignInLink>> OthersAsync(HarpoDbContext db, ProviderPerson person, string username, CancellationToken ct) =>
        db.LiveSignInLinks.Where(l => l.Username == username ? l.Provider != person.Provider || l.Subject != person.Subject
            : l.Provider == person.Provider && l.Subject == person.Subject).OrderBy(l => l.Username).ThenBy(l => l.Id).ToListAsync(ct);

    private static async Task<string> DescribeAsync(HarpoDbContext db, SignInLink link, CancellationToken ct)
    {
        var name = await db.SignInProfiles.Where(p => p.Id == link.Id).Select(p => p.DisplayName).SingleOrDefaultAsync(ct);
        return About(new ProviderPerson(link.Provider, link.Subject, link.Username, name ?? ""));
    }

    /// <summary>
    /// Links someone to the username whose password they have just given, which is then of no more use.
    /// The caller has checked it, and any one-time code.
    /// </summary>
    /// <param name="proven">What the password check gave. Where there is a directory, it has to be that one's.</param>
    /// <param name="staysAdmin">Whether they are a site admin by what the provider says of them.</param>
    /// <param name="withoutCode">They were asked for no one-time code, as they had none: then there may be none now either.</param>
    public async Task<LinkOutcome> ProveAsync(
        ProviderPerson person, AuthResult proven, bool staysAdmin, bool withoutCode = false, CancellationToken ct = default)
    {
        var username = proven.Username;
        Given given;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            var accounts = await LocalAuthenticator.LoadAsync(db, [username], ct);
            // Asked again, under the write gate: it may have been disabled, removed or linked while they typed the code.
            if ((proven.CredentialStamp.Length > 0 ? accounts is not [{ CanSignIn: true } account] || account.Stamp != proven.CredentialStamp : accounts.Count > 0)
                || (withoutCode && await SecondFactorService.FindAsync(db, username, ct) is not null))
            {
                throw new VaultValidationException("That account was changed just now. Sign in again.");
            }
            if (_provider.WithDirectory)
            {
                if (await WhyNotInDirectoryAsync(db, person, proven, ct) is { } problem)
                {
                    throw new VaultValidationException(problem);
                }
            }
            else if (await db.LiveSignInLinks.AnyAsync(l => l.Username == username || (l.Provider == person.Provider && l.Subject == person.Subject), ct))
            {
                throw new VaultValidationException("Single sign-on was set up for you or for that username just now. Sign in again.");
            }
            await RequireNoOlderSiteAsync(db, ct);
            if (proven.IsSiteAdmin && !staysAdmin && !(await LocalAuthenticator.LoadAsync(db, null, ct))
                    .Any(a => a.Account.Username != username && a.Account.IsSiteAdmin && a.CanSignIn))
            {
                throw new VaultValidationException(
                    "That account is the only local site administrator, and single sign-on would not make you one. First give somebody else such an account, or have yourself made a site administrator at the provider.");
            }
            given = await WriteAsync(db, person, username, accounts, username, Now, _provider.WithDirectory ? proven.DirectoryId : "", ct);
            await given.Transaction.CommitAsync(ct);
            await given.Transaction.DisposeAsync();
        }
        await AfterAsync(given, username, ct);
        await _audit.RecordAsync(
            new UserContext(username, proven.DisplayName, false), AuditActions.SignInLinkMake, username,
            $"with their {(_provider.WithDirectory ? "Active Directory" : "old")} password, for {About(person)}{given.Removed}");
        return new LinkOutcome(username, LinkId: given.Link.Id);
    }

    private const string NoId = "Harpo cannot read which account that is in Active Directory (objectGUID), so it could not tell if the name goes to somebody else later.";

    /// <summary>Why somebody whose directory password was right does not get its username; null if they do.</summary>
    public async Task<string?> WhyNotInDirectoryAsync(ProviderPerson person, AuthResult proven, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await WhyNotInDirectoryAsync(db, person, proven, ct);
    }

    private static async Task<string?> WhyNotInDirectoryAsync(HarpoDbContext db, ProviderPerson person, AuthResult proven, CancellationToken ct)
    {
        var username = proven.Username;
        if (proven.CredentialStamp.Length > 0)
        {
            return $"'{username}' is an account kept in Harpo, which goes on with its own password. Give your Active Directory username and password.";
        }
        if (proven.DirectoryId.Length == 0)
        {
            return NoId + " Tell a site administrator.";
        }
        var links = await db.LiveSignInLinks.AsNoTracking()
            .Where(l => l.Username == username || (l.Provider == person.Provider && l.Subject == person.Subject)).ToListAsync(ct);
        // A link they have already is what they are confirming: it was made at a site without a directory
        // or with another one, or the account was deleted and made again.
        return links.FirstOrDefault(l => l.Username != username) is { } other
            ? $"You already use Harpo as '{other.Username}'. Ask a site administrator to link you to '{username}', or to remove '{other.Username}' from single sign-on, so that you can give this name here."
            : links.Any(l => l.Provider != person.Provider || l.Subject != person.Subject) || await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == username, ct)
                ? "That username may be another person's. Ask a site administrator to link you."
            : await WasAnotherAccountsAsync(db, username, proven.DirectoryId, links.SingleOrDefault()?.Id, ct)
                ? "Another account had that username before, and what is stored under it may be another person's. Ask a site administrator to link you."
                : null;
    }

    /// <param name="Removed">For the audit trail, what else was changed; "" or starting with "; ".</param>
    private sealed record Given(SignInLink Link, IReadOnlyList<string> OtherNames, string Removed, Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction Transaction);

    /// <summary>
    /// The one place where a name with something under it changes hands. In a transaction the caller
    /// commits: the decision lists the removals it settles with their times, which the rows get when
    /// they are saved, and nobody may see the one without the other.
    /// </summary>
    private async Task<Given> WriteAsync(
        HarpoDbContext db, ProviderPerson person, string username, List<LocalAccount> accounts, string by, DateTime? signedInAt, string directoryId, CancellationToken ct)
    {
        var transaction = await db.Database.BeginTransactionAsync(ct);
        var now = Now;
        var id = SignInLink.IdFor(person.Provider, person.Subject, username);
        var link = await db.SignInLinks.SingleOrDefaultAsync(l => l.Id == id, ct);
        if (link is null)
        {
            db.SignInLinks.Add(link = new SignInLink { Id = id, Provider = person.Provider, Subject = person.Subject, Username = username, LinkedAtUtc = now });
        }
        if (signedInAt is not null || !await db.SignInProfiles.AnyAsync(p => p.Id == id, ct))
        {
            await SetProfileAsync(db, id, Shorten(person.DisplayName), signedInAt, ct);
        }
        foreach (var account in accounts)
        {
            await AccountService.MarkRemovedAsync(db, account, ct);
        }
        if (await CodesGoAsync(db, username, accounts, ct))
        {
            await SecondFactorService.ClearAsync(db, username, "", now, ct);
        }
        var others = await OthersAsync(db, person, username, ct);
        await DecideAsync(db, others, removed: true, by, now, ct);
        await ForgetRefusalAsync(db, person.Provider, person.Subject, ct);
        await db.SaveChangesAsync(ct);

        var settled = (await Evidence.LoadAsync(db, [username], [link], ct)).Removals(link);
        await DecideAsync(db, [link], removed: false, by, now, ct, string.Join(' ', settled), directoryId);
        await db.SaveChangesAsync(ct);
        return new Given(link, others.Select(l => l.Username).Where(n => n != username).Distinct().ToList(),
            (accounts.Count > 0 ? "; removed the local account" : "") + string.Concat(others.Select(l => $"; removed '{l.Username}' for {About(l)}")), transaction);
    }

    /// <summary>
    /// One-time codes go with the password of the account, also one that was removed before. Not those set
    /// up since by somebody from a directory, who would sign in without them if the link is ever removed.
    /// </summary>
    private static async Task<bool> CodesGoAsync(HarpoDbContext db, string username, List<LocalAccount> accounts, CancellationToken ct) =>
        accounts.Count > 0 || (await SecondFactorService.FindAsync(db, username, ct) is { } codes
            && await db.Accounts.AnyAsync(a => a.IsDeleted && a.Username == username && a.UpdatedAtUtc >= codes.SetAtUtc, ct));

    private async Task AfterAsync(Given given, string username, CancellationToken ct)
    {
        foreach (var name in given.OtherNames.Append(username))
        {
            await _sessions.EndAllForUserAsync(name, ct);
        }
    }

    private async Task RequireNoOlderSiteAsync(HarpoDbContext db, CancellationToken ct)
    {
        if (await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Links, ct) is { Count: > 0 } sites)
        {
            throw new VaultValidationException(
                $"Nobody can be linked until these sites run Harpo 0.11 or later and have synced with this one: {string.Join(", ", sites.Select(s => s.Name))}.");
        }
    }

    /// <summary>
    /// Takes the username away from someone from the provider. What belongs to the name
    /// stays with it, and nobody from the provider gets the name by signing in, that
    /// person included: a site admin has to give it to them (<see cref="KeepAsync"/>). Beside a
    /// directory, the password of the account they had there does it, too.
    /// </summary>
    public async Task RemoveAsync(UserContext admin, Guid linkId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        SignInLink link;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            await RequireStillInAsync(db, admin, ct);
            link = await db.LiveSignInLinks.SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            if (link.Id == admin.LinkId)
            {
                throw new VaultValidationException("You cannot remove your own link. Another site administrator can.");
            }
            await DecideAsync(db, [link], removed: true, admin.Username, Now, ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(link.Username, ct);
        await _audit.RecordAsync(admin, AuditActions.SignInLinkRemove, link.Username, $"from {About(link)}");
    }

    /// <summary>
    /// Lets whoever has the username in the directory now have it, with all that is stored under it, though
    /// it was another account's before. Sites where nobody can be linked have no other way to say so. One-time
    /// codes do not go with it: they are on the phone of whoever had the name, and would keep the other out.
    /// </summary>
    /// <param name="linkId">A link to the username that was removed.</param>
    public async Task FreeAsync(UserContext admin, Guid linkId, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        SignInLink link;
        List<SignInLink> had;
        string belongs;
        bool removedCodes;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            await RequireStillInAsync(db, admin, ct);
            link = await db.SignInLinks.AsNoTracking().SingleOrDefaultAsync(l => l.Id == linkId, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            if (await db.LiveSignInLinks.AnyAsync(l => l.Username == link.Username, ct))
            {
                throw new VaultValidationException($"Somebody uses '{link.Username}' with single sign-on. Remove that link first.");
            }
            var past = await db.LinkedAccounts.Where(a => !a.IsDeleted && a.Username == link.Username).ToListAsync(ct);
            if (past.Count == 0)
            {
                throw new VaultValidationException($"'{link.Username}' is free already.");
            }
            past.ForEach(a => a.IsDeleted = true); // and not when the links were removed: that would open settled questions again
            belongs = await AccountService.WhatBelongsToAsync(db, link.Username, ct, codes: false);
            removedCodes = !await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == link.Username, ct) // whose codes they would be
                && await SecondFactorService.ClearAsync(db, link.Username, admin.Username, Now, ct);
            var linkIds = past.Select(a => a.LinkId).ToHashSet();
            had = await db.SignInLinks.AsNoTracking().Where(l => linkIds.Contains(l.Id)).OrderBy(l => l.LinkedAtUtc).ThenBy(l => l.Id).ToListAsync(ct);
            await db.SaveChangesAsync(ct);
        }
        await _audit.RecordAsync(admin, AuditActions.SignInLinkFree, link.Username,
            $"for whoever has it in Active Directory{(belongs.Length > 0 ? $", with {belongs}" : "")}{(removedCodes ? "; removed its one-time codes" : "")}; was {string.Join("; was ", had.Select(About))}");
    }

    // ---- lists ----

    /// <summary>Everybody with a link, the removed ones too: they can be given back.</summary>
    public async Task<List<LinkSummary>> GetLinksAsync(UserContext admin, CancellationToken ct = default)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var links = await db.SignInLinks.AsNoTracking().OrderBy(l => l.Username).ThenBy(l => l.LinkedAtUtc).ThenBy(l => l.Id).ToListAsync(ct);
        var states = await StatesAsync(db, links.Select(l => l.Id), _provider.WithDirectory, ct);
        var decisions = await db.SignInLinkStates.AsNoTracking().ToDictionaryAsync(s => s.Id, ct);
        var profiles = await db.SignInProfiles.AsNoTracking().ToDictionaryAsync(p => p.Id, ct);
        var holders = await HoldersAsync(db, links.Select(l => l.Username).Distinct().ToList(), ct);
        return links.Select(l => new LinkSummary(
            l.Id, l.Username, profiles.GetValueOrDefault(l.Id) is { DisplayName.Length: > 0 } p ? p.DisplayName : l.Username, l.Provider, l.Subject,
            states[l.Id], decisions.GetValueOrDefault(l.Id)?.DecidedBy ?? "", l.LinkedAtUtc, profiles.GetValueOrDefault(l.Id)?.LastSignInUtc,
            holders[l.Username].Any(h => h.LinkId == l.Id),
            holders[l.Username].Where(h => h.LinkId == l.Id).SelectMany(h => h.Accounts).ToHashSet() is var own
                && holders[l.Username].Any(h => h.LinkId != l.Id && !h.Accounts.Overlaps(own)))).ToList();
    }

    /// <summary>How many people cannot sign in here, as they have a link and this site has no provider (any more).</summary>
    public async Task<int> CountCutOffAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return _provider.IsSet ? 0 : await db.LiveSignInLinks.Select(l => l.Username).Distinct().CountAsync(ct);
    }

    /// <summary>Whether anybody has a link, here or at a site this one has synced with.</summary>
    public async Task<bool> AnyAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.SignInLinks.AnyAsync(ct);
    }

    /// <summary>The sites that keep somebody new from getting in.</summary>
    public async Task<IReadOnlyList<BlockingSite>> GetBlockingSitesAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Links, ct);
    }

    public Task<string> WhatGoesWithAsync(UserContext admin, string username, bool codes = true, CancellationToken ct = default) => WithAdminAsync(admin,
        db => AccountService.WhatBelongsToAsync(db, username, ct, codes), ct);

    /// <summary>Those refused here lately, latest first.</summary>
    public Task<List<RefusedSignIn>> GetRefusedAsync(UserContext admin, CancellationToken ct = default) => WithAdminAsync(admin, db =>
    {
        var since = Now - RefusalsKept;
        // Whoever has a username by now, maybe from another site, is in the list of people.
        return db.RefusedSignIns.AsNoTracking()
            .Where(r => r.LastAtUtc > since && !db.LiveSignInLinks.Any(l => l.Provider == r.Provider && l.Subject == r.Subject))
            .OrderByDescending(r => r.LastAtUtc).ToListAsync(ct);
    }, ct);

    private async Task<T> WithAdminAsync<T>(UserContext admin, Func<HarpoDbContext, Task<T>> read, CancellationToken ct)
    {
        await RequireAdminAsync(admin, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await read(db);
    }

    public static readonly TimeSpan RefusalsKept = TimeSpan.FromDays(14);
    public const int MaxRefusals = 100;

    /// <summary>Lists someone who got no username here, so that a site admin can link them.</summary>
    public async Task NoteRefusedAsync(ProviderPerson person, string reason, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        using var gate = await db.BeginExclusiveWriteAsync(ct);
        var id = RefusedSignIn.IdFor(person.Provider, person.Subject);
        var row = await db.RefusedSignIns.SingleOrDefaultAsync(r => r.Id == id, ct);
        if (row is null)
        {
            db.RefusedSignIns.Add(row = new RefusedSignIn { Id = id, Provider = person.Provider, Subject = person.Subject });
        }
        (row.Username, row.DisplayName, row.Reason, row.LastAtUtc) = (Shorten(person.Username), Shorten(person.DisplayName), reason, Now);
        await db.SaveChangesAsync(ct);
        var since = Now - RefusalsKept;
        var kept = db.RefusedSignIns.Where(r => r.LastAtUtc > since).OrderByDescending(r => r.LastAtUtc).ThenBy(r => r.Id).Take(MaxRefusals).Select(r => r.Id);
        await db.RefusedSignIns.Where(r => !kept.Contains(r.Id)).ExecuteDeleteAsync(ct);
    }

    private static async Task ForgetRefusalAsync(HarpoDbContext db, string provider, string subject, CancellationToken ct)
    {
        var id = RefusedSignIn.IdFor(provider, subject);
        if (await db.RefusedSignIns.SingleOrDefaultAsync(r => r.Id == id, ct) is { } row)
        {
            db.RefusedSignIns.Remove(row);
        }
    }

    // ---- what the person themselves is told ----

    /// <summary>Each time a site admin gave the caller's username to someone, latest first.</summary>
    public async Task<List<LinkNotice>> GetNoticesAsync(UserContext user, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.LinkNotices.AsNoTracking().Where(n => n.Username == user.Username && !n.IsDeleted)
            .OrderByDescending(n => n.LinkedAtUtc).ToListAsync(ct);
    }

    /// <summary>Marks as read the notices the person was shown, and no others.</summary>
    public async Task DismissNoticesAsync(UserContext user, IReadOnlyCollection<Guid> shown, CancellationToken ct = default)
    {
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        foreach (var notice in await db.LinkNotices.Where(n => n.Username == user.Username && !n.Seen && shown.Contains(n.Id)).ToListAsync(ct))
        {
            notice.Seen = true;
        }
        await db.SaveChangesAsync(ct);
    }

    // ---- for adding group members ----

    /// <summary>The person with a link to the username; null if nobody has one.</summary>
    internal static async Task<LinkedPerson?> FindAsync(HarpoDbContext db, string username, bool withDirectory, CancellationToken ct) =>
        (await DescribeAsync(db, await db.LiveSignInLinks.AsNoTracking().Where(l => l.Username == username).ToListAsync(ct), withDirectory, ct))
            .OrderBy(p => p.State).ThenBy(p => p.LinkId).FirstOrDefault();

    /// <summary>Those whose username starts with the term, or whose display name contains it, as a directory answers.</summary>
    internal static async Task<List<DirectoryAccount>> SearchAsync(HarpoDbContext db, string term, int limit, bool withDirectory, CancellationToken ct)
    {
        var start = term.ToLowerInvariant();
        var any = $"%{term.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_")}%";
        var links = await db.LiveSignInLinks.AsNoTracking()
            .Where(l => l.Username.StartsWith(start) || db.SignInProfiles.Any(p => p.Id == l.Id && EF.Functions.Like(p.DisplayName, any, "\\")))
            .OrderBy(l => l.Username).Take(limit * 2).ToListAsync(ct); // some may be blocked
        return (await DescribeAsync(db, links, withDirectory, ct)).Where(p => p.State == LinkState.Good)
            .Select(p => new DirectoryAccount(p.Username, p.DisplayName, Disabled: false)).Take(limit).ToList();
    }

    private static async Task<List<LinkedPerson>> DescribeAsync(HarpoDbContext db, List<SignInLink> links, bool withDirectory, CancellationToken ct)
    {
        var ids = links.Select(l => l.Id).ToList();
        var states = await StatesAsync(db, ids, withDirectory, ct);
        var names = await db.SignInProfiles.Where(p => ids.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.DisplayName, ct);
        return links.Select(l => new LinkedPerson(l.Id, l.Username, names.GetValueOrDefault(l.Id) is { Length: > 0 } name ? name : l.Username, states[l.Id])).ToList();
    }

    /// <summary>Which person, for the audit trail: with a clash, the username is just what does not say.</summary>
    private static string About(SignInLink link) =>
        $"{link.Subject} at {link.Provider}, first signed in on {link.LinkedAtUtc:yyyy-MM-dd HH:mm} UTC";

    private static string About(ProviderPerson person) =>
        (person.DisplayName.Length > 0 ? $"{Shorten(person.DisplayName)}, " : "") + $"{person.Subject} at {person.Provider}";

    /// <summary>
    /// Asked under the write gate: another site admin may have taken the name of this one just now,
    /// whose session has not been ended yet. Two who did that to each other would leave nobody.
    /// </summary>
    private static async Task RequireStillInAsync(HarpoDbContext db, UserContext admin, CancellationToken ct)
    {
        if (admin.LinkId is { } own ? !await db.LiveSignInLinks.AnyAsync(l => l.Id == own, ct)
            : await db.LiveSignInLinks.AnyAsync(l => l.Username == admin.Username, ct))
        {
            throw new VaultAccessDeniedException(SessionService.SessionEndedMessage) { SessionEnded = true };
        }
    }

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
        HarpoDbContext db, List<SignInLink> links, bool removed, string by, DateTime now, CancellationToken ct, string settled = "", string directoryId = "")
    {
        foreach (var link in links)
        {
            var state = await db.SignInLinkStates.SingleOrDefaultAsync(s => s.Id == link.Id, ct);
            if (state is null)
            {
                db.SignInLinkStates.Add(state = new SignInLinkState { Id = link.Id });
            }
            var accounts = await db.LinkedAccounts.Where(a => a.LinkId == link.Id && !a.IsDeleted).ToListAsync(ct);
            if (removed)
            {
                state.RemovedAtUtc = accounts.Select(a => a.FoundAtUtc).Append(state.RemovedAtUtc ?? now).Append(now).Max(); // the clock of the site they were found at may be ahead
            }
            else if (directoryId.Length > 0 && !accounts.Any(a => a.DirectoryId == directoryId && !(a.FoundAtUtc <= state.RemovedAtUtc)))
            {
                db.LinkedAccounts.Add(new LinkedAccount
                {
                    Id = Guid.NewGuid(), LinkId = link.Id, Username = link.Username, DirectoryId = directoryId,
                    FoundAtUtc = state.RemovedAtUtc >= now ? state.RemovedAtUtc.Value.AddTicks(1) : now,
                });
            }
            (state.IsRemoved, state.DecidedBy, state.DecidedAtUtc, state.Settled) = (removed, by, now, settled);
        }
    }
}
