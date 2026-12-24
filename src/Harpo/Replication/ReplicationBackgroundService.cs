using System.Net.Http.Json;
using Harpo.Services;
using Microsoft.Extensions.Options;

namespace Harpo.Replication;

/// <summary>
/// Pull loops, one per peer: every IntervalSeconds, asks the peer for rows newer
/// than our high-watermark vector and merges them. Pulling (rather than pushing) keeps
/// each site in charge of its own ingest and makes the topology easy to reason
/// about; because rows carry their origin site, changes also flow transitively
/// through intermediate sites, so a full mesh is not required.
/// </summary>
public class ReplicationBackgroundService : BackgroundService
{
    private const int MaxRoundsPerCycle = 50;

    private readonly ReplicationEngine _engine;
    private readonly ReplicationOptions _options;
    private readonly ReplicationStatusTracker _tracker;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SessionService _sessions;
    private readonly ILogger<ReplicationBackgroundService> _logger;

    public ReplicationBackgroundService(
        ReplicationEngine engine,
        IOptions<ReplicationOptions> options,
        ReplicationStatusTracker tracker,
        IHttpClientFactory httpClientFactory,
        SessionService sessions,
        ILogger<ReplicationBackgroundService> logger)
    {
        _engine = engine;
        _options = options.Value;
        _tracker = tracker;
        _httpClientFactory = httpClientFactory;
        _sessions = sessions;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled || _options.Peers.Count == 0)
        {
            _logger.LogInformation("Replication is disabled (no key or no peers configured).");
            return;
        }

        _logger.LogInformation("Replication enabled: site {SiteId}, {PeerCount} peer(s), every {Interval}s",
            _engine.SiteId, _options.Peers.Count, _options.IntervalSeconds);

        // Each peer has its own loop. A link that drops packets gives no error,
        // just a request that waits out the whole HTTP timeout, every cycle; with
        // one loop visiting peers in turn, that wait held up every other peer too.
        // Merges still run one at a time (ApplyAsync takes the write gate), and two
        // peers relaying the same rows is harmless: a merge is idempotent and a
        // watermark only moves forward.
        await Task.WhenAll(_options.Peers.Select(peer => RunPeerAsync(peer, stoppingToken)));
    }

    private async Task RunPeerAsync(ReplicationOptions.Peer peer, CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(2, _options.IntervalSeconds)));
        do
        {
            try
            {
                await SyncPeerAsync(peer, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                var status = _tracker.GetOrAdd(peer.Name, peer.Url);
                status.LastAttemptUtc = DateTime.UtcNow;
                status.LastError = ex.Message;
                _logger.LogWarning("Sync with peer {Peer} failed: {Error}", peer.Name, ex.Message);
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private async Task SyncPeerAsync(ReplicationOptions.Peer peer, CancellationToken ct)
    {
        var status = _tracker.GetOrAdd(peer.Name, peer.Url);
        status.LastAttemptUtc = DateTime.UtcNow;

        using var client = _httpClientFactory.CreateClient("harpo-replication");
        client.BaseAddress = new Uri(peer.Url.TrimEnd('/') + "/");
        client.DefaultRequestHeaders.Add(ReplicationEndpoints.KeyHeader, _options.Key);

        var pulledThisCycle = 0;
        var knowsAccounts = false;
        var knowsLinks = false;
        for (var round = 0; round < MaxRoundsPerCycle; round++)
        {
            var request = await _engine.BuildRequestAsync(peer.Name, ct);
            using var httpResponse = await client.PostAsJsonAsync("api/replication/pull", request, ct);
            httpResponse.EnsureSuccessStatusCode();
            var response = await httpResponse.Content.ReadFromJsonAsync<PullResponse>(ct)
                ?? throw new InvalidOperationException("Peer returned an empty response.");

            (knowsAccounts, knowsLinks) = (response.KnowsAccounts, response.Streams.Contains(ReplicatedTables.Links));
            _tracker.NoteSite(response.SiteId, knowsAccounts, knowsLinks);
            if (response.UtcNow != default)
            {
                status.ClockSkew = response.UtcNow - DateTime.UtcNow;
            }

            if (response.RowCount > 0)
            {
                await _engine.ApplyAsync(response, peer.Name, ct);
                if (response.SignInLinks.Count + response.SignInLinkStates.Count + response.Accounts.Count > 0)
                {
                    // Not at the next sweep: until these end, two people may share what belongs to one username.
                    await _sessions.EndOutdatedAsync(ct);
                }
                pulledThisCycle += response.RowCount;
            }
            if (!response.HasMore)
            {
                break;
            }
        }

        if (status.LastSuccessUtc is null || status.KnowsAccounts != knowsAccounts || status.KnowsLinks != knowsLinks)
        {
            await _engine.RememberPeerAsync(peer.Name, knowsAccounts, knowsLinks, ct);
        }
        // Only now, with everything merged: setup takes the two together to mean
        // that this peer's accounts, if it has any, are here.
        status.KnowsAccounts = knowsAccounts;
        status.KnowsLinks = knowsLinks;
        status.LastSuccessUtc = DateTime.UtcNow;
        status.LastError = null;
        status.LastPulledRows = pulledThisCycle;
        status.TotalPulledRows += pulledThisCycle;
    }
}
