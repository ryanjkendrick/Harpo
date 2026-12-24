using Harpo.Data;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Replication;

/// <summary>What a site on an older version may not have. Rows for it would be lost there.</summary>
public enum PeerFeature
{
    /// <summary>Local accounts, since 0.10.</summary>
    Accounts,

    /// <summary>Links to people at an OpenID Connect provider, since 0.11.</summary>
    Links,
}

/// <summary>A site that keeps something from being added: one on an older version, or one that was never heard from.</summary>
public sealed record BlockingSite(string Name, bool IsOlder);

public static class BlockingSites
{
    /// <summary>
    /// The sites that must be upgraded, or heard from for the first time, before rows
    /// for <paramref name="feature"/> can be added here. A configured peer that is down
    /// counts as it was last seen.
    /// </summary>
    public static async Task<IReadOnlyList<BlockingSite>> FindAsync(
        HarpoDbContext db, ReplicationStatusTracker tracker, ReplicationOptions replication, PeerFeature feature, CancellationToken ct)
    {
        var sites = tracker.Sites.Where(s => !s.Knows(feature)).Select(s => new BlockingSite(s.SiteId, IsOlder: true)).ToList();
        var silent = !replication.Enabled ? []
            : replication.Peers.Select(p => p.Name)
                .Where(name => !tracker.All.Any(p => p.Name == name && p.LastSuccessUtc is not null)).ToList();
        if (silent.Count > 0)
        {
            var prefix = ReplicationEngine.PeerSettingPrefix(feature);
            var remembered = await db.SiteSettings.AsNoTracking()
                .Where(s => s.Id.StartsWith(prefix)).ToDictionaryAsync(s => s.Id, s => s.Value, ct);
            sites.AddRange(silent
                .Select(name => (Name: name, Seen: remembered.GetValueOrDefault(prefix + name)))
                .Where(p => p.Seen != ReplicationEngine.PeerKnows)
                .Select(p => new BlockingSite(p.Name, IsOlder: p.Seen == ReplicationEngine.PeerIsOlder)));
        }
        return sites.DistinctBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }
}
