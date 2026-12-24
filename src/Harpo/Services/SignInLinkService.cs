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

    /// <summary>They are linked, but someone else has the same username: another link, or a local account.</summary>
    Clash,

    /// <summary>It is their first time here, and a site Harpo syncs with could not take the link yet.</summary>
    OlderSite,
}

/// <param name="Username">Their username, or the one they were refused. As the provider gave it for <see cref="LinkRefusal.BadName"/>.</param>
/// <param name="Sites">For <see cref="LinkRefusal.OlderSite"/>, which ones.</param>
public sealed record LinkOutcome(string Username, LinkRefusal Refusal = LinkRefusal.None, bool IsNew = false, IReadOnlyList<BlockingSite>? Sites = null);

/// <summary>
/// Who is who for people from an OpenID Connect provider: a link joins their permanent
/// id there to a username here. Their name counts only the first time, and only if it
/// belongs to nobody. See docs/oidc-design.md.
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
            var link = await db.SignInLinks.SingleOrDefaultAsync(l => l.Id == SignInLink.IdFor(person.Provider, person.Subject), ct);
            outcome = link is { IsDeleted: false }
                ? new LinkOutcome(link.Username, await IsSharedAsync(db, link, ct) ? LinkRefusal.Clash : LinkRefusal.None)
                : await FirstTimeAsync(db, person.Username, ct);
            if (outcome.Refusal != LinkRefusal.None)
            {
                return outcome;
            }
            if (outcome.IsNew)
            {
                if (link is null)
                {
                    db.SignInLinks.Add(link = new SignInLink { Id = SignInLink.IdFor(person.Provider, person.Subject) });
                }
                (link.Provider, link.Subject, link.Username) = (person.Provider, person.Subject, outcome.Username);
                (link.LinkedBy, link.LinkedAtUtc, link.IsDeleted) = ("", _time.GetUtcNow().UtcDateTime, false);
            }
            await SetDisplayNameAsync(db, link!.Id, displayName, ct);
            await db.SaveChangesAsync(ct);
        }
        if (outcome.IsNew)
        {
            await _audit.RecordAsync(
                new UserContext(outcome.Username, displayName.Length > 0 ? displayName : outcome.Username, false),
                AuditActions.SignInLinkMake, outcome.Username, $"at their first sign-in through {person.Provider}");
        }
        return outcome;
    }

    private async Task<LinkOutcome> FirstTimeAsync(HarpoDbContext db, string name, CancellationToken ct)
    {
        // Before it is made lower-case, which turns some unusual letters into plain ones.
        if (!ValidUsername().IsMatch(name))
        {
            return new LinkOutcome(name, LinkRefusal.BadName);
        }
        var username = name.ToLowerInvariant();
        if (await BelongsToSomeoneAsync(db, username, ct))
        {
            return new LinkOutcome(username, LinkRefusal.NameInUse);
        }
        var sites = await BlockingSites.FindAsync(db, _tracker, _replication, PeerFeature.Links, ct);
        return sites.Count > 0
            ? new LinkOutcome(username, LinkRefusal.OlderSite, Sites: sites)
            : new LinkOutcome(username, IsNew: true);
    }

    /// <summary>
    /// Whether anything shows that the name is a person already. A membership somebody
    /// only typed in does not: that is how people are added in advance.
    /// </summary>
    private static async Task<bool> BelongsToSomeoneAsync(HarpoDbContext db, string username, CancellationToken ct) =>
        await db.SignInLinks.AnyAsync(l => !l.IsDeleted && l.Username == username, ct)
        // Removed ones too: what belonged to that person may still be here.
        || await db.Accounts.AnyAsync(a => a.Username == username, ct)
        // Whoever has signed in and looked at their passwords has a vault, if only an empty one.
        || await db.Groups.AnyAsync(g => !g.IsPurged && g.OwnerUsername == username, ct)
        || await db.SecondFactors.AnyAsync(f => !f.IsDeleted && f.EncryptedSecret != "" && f.Username == username, ct)
        || await db.GroupMembers.AnyAsync(m => !m.IsDeleted && m.Verified != false && m.Username == username
            && !db.Groups.Any(g => g.Id == m.GroupId && g.IsPurged), ct);

    /// <summary>Two people with one name, linked at two sites before those synced. Neither is taken for the right one.</summary>
    private static async Task<bool> IsSharedAsync(HarpoDbContext db, SignInLink link, CancellationToken ct) =>
        await db.SignInLinks.AnyAsync(l => !l.IsDeleted && l.Id != link.Id && l.Username == link.Username, ct)
        || await db.Accounts.AnyAsync(a => !a.IsDeleted && a.Username == link.Username, ct);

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
    /// Takes the username away from someone from the provider. What belongs to the name
    /// stays with it. If nothing does, they get it again at their next sign-in.
    /// </summary>
    public async Task RemoveAsync(UserContext admin, Guid linkId, CancellationToken ct = default)
    {
        if (!admin.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can manage accounts.");
        }
        await _sessions.RequireLiveAsync(admin, ct);
        SignInLink link;
        await using (var db = await _dbFactory.CreateDbContextAsync(ct))
        {
            using var gate = await db.BeginExclusiveWriteAsync(ct);
            link = await db.SignInLinks.SingleOrDefaultAsync(l => l.Id == linkId && !l.IsDeleted, ct)
                ?? throw new VaultNotFoundException("That link no longer exists.");
            await MarkRemovedAsync(db, [link], ct);
            await db.SaveChangesAsync(ct);
        }
        await _sessions.EndAllForUserAsync(link.Username, ct);
        await _audit.RecordAsync(admin, AuditActions.SignInLinkRemove, link.Username, $"to {link.Provider}, made on {link.LinkedAtUtc:yyyy-MM-dd HH:mm} UTC");
    }

    /// <summary>Removes every link to a username; the caller saves. Returns how many there were.</summary>
    internal static async Task<int> RemoveAllAsync(HarpoDbContext db, string username, CancellationToken ct)
    {
        var links = await db.SignInLinks.Where(l => !l.IsDeleted && l.Username == username).ToListAsync(ct);
        await MarkRemovedAsync(db, links, ct);
        return links.Count;
    }

    private static async Task MarkRemovedAsync(HarpoDbContext db, List<SignInLink> links, CancellationToken ct)
    {
        var ids = links.Select(l => l.Id).ToList();
        links.ForEach(l => l.IsDeleted = true);
        foreach (var profile in await db.SignInProfiles.Where(p => ids.Contains(p.Id)).ToListAsync(ct))
        {
            (profile.DisplayName, profile.IsDeleted) = ("", true);
        }
    }
}
