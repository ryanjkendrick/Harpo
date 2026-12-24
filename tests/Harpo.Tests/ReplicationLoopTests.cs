using System.Net;
using System.Net.Http.Json;
using Harpo.Data;
using Harpo.Replication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>
/// The background pull loop itself, against stub peers: what one peer's trouble
/// does to the others.
/// </summary>
public class ReplicationLoopTests : IDisposable
{
    // In a file, as the service asks every peer at the same time, each with a connection of its own.
    // The one connection to a database in memory cannot be used by two at once.
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"harpo-loop-{Guid.NewGuid():N}.db");

    public void Dispose()
    {
        foreach (var file in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            File.Delete(file);
        }
    }

    // A link that drops packets gives no answer and no error: the request just
    // waits until the HTTP timeout. Every other peer answers at once, with nothing new.
    private sealed class StubPeers : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.Host == "silent")
            {
                await Task.Delay(Timeout.Infinite, ct);
            }
            var response = new PullResponse { SiteId = request.RequestUri.Host, UtcNow = DateTime.UtcNow, KnowsAccounts = true };
            if (request.RequestUri.Host != "older")
            {
                response.Streams.Add("links");
            }
            if (request.RequestUri.Host == "news")
            {
                response.SignInLinks.Add(new SignInLink
                {
                    Id = SignInLink.IdFor("https://sso.example", "1", "bob"), Provider = "https://sso.example", Subject = "1", Username = "bob",
                    LinkedAtUtc = DateTime.UtcNow, UpdatedAtUtc = DateTime.UtcNow, OriginSiteId = "news", OriginSeq = 1,
                });
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(response),
            };
        }
    }

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        // Same timeout as the real "harpo-replication" client.
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
    }

    [Fact]
    public void Every_kind_of_row_that_can_show_whose_a_name_is_leads_to_a_look_at_the_sessions()
    {
        string[] never = ["Entries", "Revisions", "Audits", "Icons"];
        var kinds = typeof(PullResponse).GetProperties().Where(p => p.PropertyType.IsGenericType && p.Name != nameof(PullResponse.Streams)).ToList();
        Assert.All(never, name => Assert.Contains(kinds, k => k.Name == name));
        Assert.All(kinds, kind =>
        {
            var response = new PullResponse();
            var rows = (System.Collections.IList)kind.GetValue(response)!;
            rows.Add(Activator.CreateInstance(kind.PropertyType.GetGenericArguments()[0]));
            Assert.Equal(1, response.RowCount);
            Assert.Equal(!never.Contains(kind.Name), response.MayEndSessions);
        });
        Assert.False(new PullResponse().MayEndSessions);
    }

    [Fact]
    public async Task A_peer_that_never_answers_does_not_hold_up_the_others()
    {
        using var site = new TestSite("alpha", databasePath: _path);
        var options = Options.Create(new ReplicationOptions
        {
            Key = "test-key",
            IntervalSeconds = 2,
            // The silent peer first: a loop that visits peers in turn waits on it before asking beta.
            Peers =
            {
                new ReplicationOptions.Peer { Name = "silent", Url = "http://silent" },
                new ReplicationOptions.Peer { Name = "beta", Url = "http://beta" },
            },
        });
        var tracker = new ReplicationStatusTracker();
        using var handler = new StubPeers();
        using var service = new ReplicationBackgroundService(site.Engine, options, tracker, new StubFactory(handler), site.Sessions,
            NullLogger<ReplicationBackgroundService>.Instance);

        await service.StartAsync(CancellationToken.None);
        try
        {
            var beta = tracker.GetOrAdd("beta", "http://beta");
            var silent = tracker.GetOrAdd("silent", "http://silent");
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (beta.LastSuccessUtc is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50);
            }
            var first = beta.LastSuccessUtc;
            Assert.NotNull(first);
            // And beta keeps its own pace: a second cycle about IntervalSeconds later.
            while (beta.LastSuccessUtc == first && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50);
            }
            Assert.True(beta.LastSuccessUtc > first, "beta was synced once, then not again while the silent peer was waiting");
            // All the while the silent peer's first request is still out.
            Assert.Null(silent.LastSuccessUtc);
            Assert.Null(silent.LastError);
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Hearing_that_a_name_is_somebody_elses_ends_the_sessions_under_it_at_once()
    {
        using var site = new TestSite("alpha", databasePath: _path);
        var bob = await site.SignInAsync("bob"); // with a password from the directory
        var carol = await site.SignInAsync("carol");
        var replication = new ReplicationOptions { Key = "test-key", IntervalSeconds = 2, Peers = { new ReplicationOptions.Peer { Name = "news", Url = "http://news" } } };
        using var handler = new StubPeers();
        using var service = new ReplicationBackgroundService(site.Engine, Options.Create(replication), new ReplicationStatusTracker(), new StubFactory(handler),
            site.Sessions, NullLogger<ReplicationBackgroundService>.Instance);

        await service.StartAsync(CancellationToken.None);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (await site.Sessions.IsLiveAsync(bob.SessionId) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }
        await service.StopAsync(CancellationToken.None);

        Assert.False(await site.Sessions.IsLiveAsync(bob.SessionId));
        Assert.True(await site.Sessions.IsLiveAsync(carol.SessionId));
    }

    [Fact]
    public async Task What_each_peers_version_has_is_noted_and_remembered()
    {
        using var site = new TestSite("alpha", databasePath: _path);
        var replication = new ReplicationOptions
        {
            Key = "test-key",
            IntervalSeconds = 2,
            Peers =
            {
                new ReplicationOptions.Peer { Name = "Older", Url = "http://older" },
                new ReplicationOptions.Peer { Name = "Beta", Url = "http://beta" },
            },
        };
        var tracker = new ReplicationStatusTracker();
        using var handler = new StubPeers();
        using var service = new ReplicationBackgroundService(site.Engine, Options.Create(replication), tracker, new StubFactory(handler), site.Sessions,
            NullLogger<ReplicationBackgroundService>.Instance);

        await service.StartAsync(CancellationToken.None);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (tracker.All.Count(p => p.LastSuccessUtc is not null) < 2 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }
        await service.StopAsync(CancellationToken.None);

        await using var db = site.Db.CreateDbContext();
        Assert.Equal([new BlockingSite("older", IsOlder: true)],
            await BlockingSites.FindAsync(db, tracker, replication, PeerFeature.Links, default));
        Assert.Empty(await BlockingSites.FindAsync(db, tracker, replication, PeerFeature.Accounts, default));
        // After a restart neither has been heard from.
        Assert.Equal([new BlockingSite("Older", IsOlder: true)],
            await BlockingSites.FindAsync(db, new ReplicationStatusTracker(), replication, PeerFeature.Links, default));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_site_that_pulls_here_is_known_by_its_version(bool older)
    {
        using var site = new TestSite("alpha");
        var tracker = new ReplicationStatusTracker();
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(site.Engine).AddSingleton(tracker).AddSingleton(Options.Create(new ReplicationOptions { Key = "test-key" }));
        await using var app = builder.Build();
        app.MapReplicationEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
        client.DefaultRequestHeaders.Add(ReplicationEndpoints.KeyHeader, "test-key");
        using var beta = new TestSite("beta");
        var request = await beta.Engine.BuildRequestAsync();
        if (older)
        {
            request.Streams.Clear();
        }

        var response = await client.PostAsJsonAsync("api/replication/pull", request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.True(tracker.Sites.Single() is { SiteId: "beta", KnowsAccounts: true } seen && seen.KnowsLinks == !older);
    }
}
