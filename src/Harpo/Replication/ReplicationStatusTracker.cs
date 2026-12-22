using System.Collections.Concurrent;

namespace Harpo.Replication;

public sealed class PeerSyncStatus
{
    public string Name { get; init; } = "";
    public string Url { get; init; } = "";
    public DateTime? LastAttemptUtc { get; set; }
    public DateTime? LastSuccessUtc { get; set; }
    public string? LastError { get; set; }
    /// <summary>Whether the peer's version has local accounts, as of the last sync.</summary>
    public bool KnowsAccounts { get; set; }
    public int LastPulledRows { get; set; }
    public long TotalPulledRows { get; set; }
    /// <summary>Peer clock minus ours at the last sync (positive = peer ahead). Includes network latency, so treat as coarse.</summary>
    public TimeSpan? ClockSkew { get; set; }
}

/// <summary>What this site last heard from another one, whichever of the two asked.</summary>
public sealed record SeenSite(string SiteId, bool KnowsAccounts, DateTime SeenAtUtc);

/// <summary>In-memory sync health per configured peer, shown on the admin page.</summary>
public class ReplicationStatusTracker
{
    private readonly ConcurrentDictionary<string, PeerSyncStatus> _peers = new();

    private readonly ConcurrentDictionary<string, SeenSite> _sites = new();

    /// <summary>
    /// Every site this one has exchanged data with since it started, with
    /// whether its version has accounts. Includes sites that only pull from here
    /// and are not configured as peers.
    /// </summary>
    public IReadOnlyList<SeenSite> Sites => _sites.Values.OrderBy(s => s.SiteId, StringComparer.Ordinal).ToList();

    public void NoteSite(string siteId, bool knowsAccounts)
    {
        if (siteId.Length > 0)
        {
            _sites[siteId] = new SeenSite(siteId, knowsAccounts, DateTime.UtcNow);
        }
    }

    public PeerSyncStatus GetOrAdd(string name, string url) =>
        _peers.GetOrAdd(name, _ => new PeerSyncStatus { Name = name, Url = url });

    public IReadOnlyList<PeerSyncStatus> All =>
        _peers.Values.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
}
