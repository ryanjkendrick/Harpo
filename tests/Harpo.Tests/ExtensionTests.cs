using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Harpo.Data;
using Harpo.Extension;
using Harpo.Security;
using Harpo.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

public class WebsiteTests
{
    [Theory]
    // The table in docs/browser-extension-design.md.
    [InlineData("https://example.com/login", "https://example.com", WebsiteMatch.Same)]
    [InlineData("https://example.com", "https://www.example.com", WebsiteMatch.Same)]
    [InlineData("https://example.com", "https://login.example.com", WebsiteMatch.Similar)]
    [InlineData("https://login.example.com", "https://example.com", WebsiteMatch.None)]
    [InlineData("https://login.example.com", "https://shop.example.com", WebsiteMatch.None)]
    [InlineData("https://example.com", "http://example.com", WebsiteMatch.NotEncrypted)]
    [InlineData("http://192.168.1.5:8080", "http://192.168.1.5:8080", WebsiteMatch.Same)]
    [InlineData("router.local", "http://router.local", WebsiteMatch.NotEncrypted)]
    [InlineData("https://nas.local:5001", "https://nas.local:5000", WebsiteMatch.OtherPort)]
    // Saved before the website had https.
    [InlineData("http://example.com", "https://example.com", WebsiteMatch.Same)]
    [InlineData("http://nas.local:5000", "https://nas.local", WebsiteMatch.OtherPort)]
    // www.
    [InlineData("https://www.example.com/a?b=c#d", "https://example.com", WebsiteMatch.Same)]
    [InlineData("https://www.example.com", "https://login.example.com", WebsiteMatch.Similar)]
    [InlineData("https://www.com", "https://example.com", WebsiteMatch.None)]
    [InlineData("https://wwwexample.com", "https://example.com", WebsiteMatch.None)]
    // Names that only look alike.
    [InlineData("https://example.com", "https://example.com.evil.test", WebsiteMatch.None)]
    [InlineData("https://example.com", "https://notexample.com", WebsiteMatch.None)]
    [InlineData("https://example.com", "https://example.co", WebsiteMatch.None)]
    [InlineData("https://example.com", "https://xn--exmple-cua.com", WebsiteMatch.None)]
    [InlineData("https://example.com", "https://example.com.", WebsiteMatch.None)]
    // Not to be filled in at a similar address without https, or at another port of one.
    [InlineData("https://example.com", "http://login.example.com", WebsiteMatch.None)]
    [InlineData("https://example.com", "https://login.example.com:8443", WebsiteMatch.None)]
    [InlineData("https://example.com:8443", "https://login.example.com:8443", WebsiteMatch.Similar)]
    // A whole top-level domain is no website.
    [InlineData("https://com", "https://example.com", WebsiteMatch.None)]
    // Tricks. What counts is where a browser would go.
    [InlineData("https://example.com@evil.test", "https://example.com", WebsiteMatch.None)]
    [InlineData("https://example.com@evil.test", "https://evil.test", WebsiteMatch.Same)]
    [InlineData("https://evil.test/https://example.com", "https://example.com", WebsiteMatch.None)]
    [InlineData("https://evil.test#example.com", "https://example.com", WebsiteMatch.None)]
    // Numbers.
    [InlineData("https://192.168.1.5", "https://1.5", WebsiteMatch.None)]
    [InlineData("https://1.5.0.0", "https://192.168.1.5.0.0", WebsiteMatch.None)]
    [InlineData("http://[::1]:5000/x", "http://[::1]:5000", WebsiteMatch.Same)]
    [InlineData("http://[0:0:0:0:0:0:0:1]:5000", "http://[::1]:5000", WebsiteMatch.Same)]
    [InlineData("nas:5001", "https://nas:5001", WebsiteMatch.Same)]
    // Other alphabets, and capitals.
    [InlineData("https://münchen.de/rathaus", "https://xn--mnchen-3ya.de", WebsiteMatch.Same)]
    [InlineData("https://MÜNCHEN.de", "https://login.xn--mnchen-3ya.de", WebsiteMatch.Similar)]
    [InlineData("https://straße.de", "https://strasse.de", WebsiteMatch.None)]
    [InlineData("https://Example.COM:443", "https://example.com", WebsiteMatch.Same)]
    public void An_entry_belongs_to_a_website(string saved, string page, WebsiteMatch expected) =>
        Assert.Equal(expected, Website.OfEntry(saved)!.Match(Website.OfPage(page)!));

    [Theory]
    [InlineData("")]
    [InlineData("see the wiki")]
    [InlineData("mailto:help@example.com")]
    [InlineData("ssh://example.com")]
    [InlineData("ftp://example.com")]
    [InlineData("javascript://example.com/%0aalert(1)")]
    [InlineData("file:///etc/passwd")]
    [InlineData("https://")]
    [InlineData("https://example.com\\@evil.test")]
    public void Not_every_entry_has_a_website(string saved) => Assert.Null(Website.OfEntry(saved));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("null")] // what browsers call the origin of a page without one
    [InlineData("example.com")]
    [InlineData("https://example.com/login")]
    [InlineData("https://example.com/?a")]
    [InlineData("https://example.com/#a")]
    [InlineData("https://ann@example.com")]
    [InlineData("chrome-extension://abcdefghijklmnopabcdefghijklmnop")]
    [InlineData("file:///")]
    [InlineData("data:text/html,x")]
    public void Only_an_origin_is_taken_for_a_page(string? origin) => Assert.Null(Website.OfPage(origin));

    [Theory]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/", true)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/harpo", true)]
    [InlineData("https://0123456789abcdef0123456789abcdef01234567.extensions.allizom.org/", true)]
    [InlineData("http://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/", false)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org", false)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org.evil.test/", false)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/\n", false)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/?a=", false)]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org:444/", false)]
    [InlineData("https://evil.test/abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/", false)]
    [InlineData("https://harpo.example/", false)]
    public void Codes_go_to_extensions_only(string address, bool expected) => Assert.Equal(expected, ExtensionAddress.Of(address) is not null);
}

public class ExtensionTests : IAsyncLifetime
{
    private const string Id = "abcdefghijklmnopabcdefghijklmnop", Address = $"https://{Id}.chromiumapp.org/harpo";
    private static readonly string Secret = new('s', 43);
    private static readonly string Challenge = System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(Secret)));

    private readonly TestSite _site = new("hq");
    private readonly ExtensionOptions _options = new() { AllowedIds = $"nonsense, {Id}" };
    private ExtensionService _extension = null!;
    private WebApplication _app = null!;
    private HttpClient _http = null!;

    public async ValueTask InitializeAsync()
    {
        _extension = NewService();
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(_extension).AddSingleton(_site.Vault).AddSingleton(Options.Create(_options)).AddSingleton(Options.Create(new SiteOptions { SiteId = "hq" }));
        _app = builder.Build();
        _app.MapExtensionEndpoints();
        await _app.StartAsync();
        _http = new HttpClient { BaseAddress = new Uri(_app.Urls.Single()) };
    }

    public async ValueTask DisposeAsync()
    {
        _http.Dispose();
        await _app.DisposeAsync();
        _site.Dispose();
    }

    private ExtensionService NewService() => new(_site.Db, _site.Sessions, _site.Audit, Options.Create(_options), _site.Time, NullLogger<ExtensionService>.Instance);

    private async Task<string> ConnectAsync(UserContext user) =>
        (await _extension.ConnectAsync(await _extension.GrantAsync(user, Address, Challenge), Secret, Address))!.Token;

    private async Task<(HttpStatusCode Status, JsonElement Body)> AskAsync(string? token, string what, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/extension/{what}") { Content = JsonContent.Create(body) };
        if (token is not null)
        {
            request.Headers.Authorization = new("Bearer", token);
        }
        using var response = await _http.SendAsync(request);
        Assert.True(response.Headers.CacheControl!.NoStore);
        return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement);
    }

    private async Task<string[]> NamesAsync(string token, string what, object body)
    {
        var (status, answer) = await AskAsync(token, what, body);
        Assert.Equal(HttpStatusCode.OK, status);
        return answer.GetProperty("entries").EnumerateArray().Select(e => $"{e.GetProperty("name")}:{e.GetProperty("match")}").ToArray();
    }

    private async Task<List<AuditEvent>> AuditAsync(string action)
    {
        await using var db = _site.Db.CreateDbContext();
        return await db.AuditEvents.AsNoTracking().Where(e => e.Action == action).OrderBy(e => e.OriginSeq).ToListAsync();
    }

    private Task<PasswordEntry> SaveAsync(UserContext user, Guid group, string name, string url, string totp = "") =>
        _site.Vault.CreateEntryAsync(user, group, name, "", url, "ann", "secret note", "pw-" + name, totp);

    // ---- connecting ----

    [Fact]
    public async Task A_code_becomes_a_token_once()
    {
        var bob = await _site.SignInAsync("bob");
        var code = await _extension.GrantAsync(bob, Address, Challenge);

        var (status, body) = await AskAsync(null, "connect", new { code, verifier = Secret, redirectUri = Address });
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(("bob", "hq", 1), (body.GetProperty("username").GetString(), body.GetProperty("site").GetString(), body.GetProperty("version").GetInt32()));
        var token = body.GetProperty("token").GetString()!;
        Assert.Equal("bob", (await _extension.FindUserAsync(token))!.Username);
        Assert.Equal(HttpStatusCode.BadRequest, (await AskAsync(null, "connect", new { code, verifier = Secret, redirectUri = Address })).Status);

        await using var db = _site.Db.CreateDbContext();
        var row = await db.ExtensionConnections.SingleAsync();
        Assert.DoesNotContain(token, JsonSerializer.Serialize(row));
        Assert.Equal("Chrome, Edge or a similar browser", Assert.Single(await AuditAsync(AuditActions.ExtensionConnect)).Detail);
    }

    [Theory]
    [InlineData("late")]
    [InlineData("wrong secret")]
    [InlineData("no secret")]
    [InlineData("another extension")]
    [InlineData("signed out")]
    [InlineData("switched off")]
    public async Task A_code_is_refused(string why)
    {
        _options.AllowedIds += $" {new string('a', 32)}";
        var extension = NewService();
        var bob = await _site.SignInAsync("bob");
        var code = await extension.GrantAsync(bob, Address, Challenge);
        switch (why)
        {
            case "late": _site.Time.Advance(ExtensionService.CodeLifetime); break;
            case "signed out": await _site.Sessions.EndAsync(bob.SessionId); break;
            case "switched off": _options.Enabled = false; break;
        }

        Assert.Null(await extension.ConnectAsync(code, why switch { "wrong secret" => new string('t', 43), "no secret" => null, _ => Secret },
            why == "another extension" ? $"https://{new string('a', 32)}.chromiumapp.org/harpo" : Address));

        _options.Enabled = true;
        if (why is not "switched off" and not "no secret")
        {
            Assert.Null(await extension.ConnectAsync(code, Secret, Address)); // used up
        }
        await using var db = _site.Db.CreateDbContext();
        Assert.False(await db.ExtensionConnections.AnyAsync());
    }

    [Fact]
    public async Task Only_extensions_that_are_allowed_get_a_code_and_only_for_somebody_signed_in()
    {
        var bob = await _site.SignInAsync("bob");
        foreach (var (address, challenge) in new[]
        {
            ($"https://{new string('b', 32)}.chromiumapp.org/", Challenge), ("https://evil.test/", Challenge), ("https://nonsense.chromiumapp.org/", Challenge),
            (Address, ""), (Address, "plain"), (Address, new string('!', 43)),
        })
        {
            await Assert.ThrowsAsync<VaultValidationException>(() => _extension.GrantAsync(bob, address, challenge));
        }
        await _site.Sessions.EndAsync(bob.SessionId);
        Assert.True((await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _extension.GrantAsync(bob, Address, Challenge))).SessionEnded);
        Assert.Empty(ExtensionAddress.Official); // when there are some, the first refusal above needs another look
    }

    [Fact]
    public async Task Connecting_again_replaces_the_connection_of_the_same_browser_and_leaves_the_others()
    {
        var (here, there) = (await _site.SignInAsync("bob"), await _site.SignInAsync("bob"));
        var other = await ConnectAsync(there);
        var first = await ConnectAsync(here);
        var second = await ConnectAsync(here);

        Assert.Null(await _extension.FindUserAsync(first));
        Assert.NotNull(await _extension.FindUserAsync(second));
        Assert.NotNull(await _extension.FindUserAsync(other));
        var mine = await _extension.GetMineAsync(here);
        Assert.Equal([true, false], mine.OrderByDescending(c => c.IsThisSession).Select(c => c.IsThisSession));
        Assert.Empty(await _extension.GetMineAsync(await _site.SignInAsync("carol")));

        await _extension.DisconnectAsync(await _site.SignInAsync("carol"), mine[0].Id); // not hers
        Assert.Equal(2, (await _extension.GetMineAsync(here)).Count);
        await _extension.DisconnectAsync(here, mine.Single(c => !c.IsThisSession).Id);
        Assert.Null(await _extension.FindUserAsync(other));
        Assert.True(await _site.Sessions.IsLiveAsync(there.SessionId)); // only the extension
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(second, "disconnect", new { })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await AskAsync(second, "search", new { term = "a" })).Status);
        Assert.Equal(2, (await AuditAsync(AuditActions.ExtensionDisconnect)).Count);
    }

    // ---- it ends with the session ----

    [Theory]
    [InlineData("signed out")]
    [InlineData("signed out everywhere")]
    [InlineData("disabled")]
    [InlineData("no longer an admin")]
    [InlineData("unused")]
    [InlineData("switched off")]
    public async Task The_token_ends_with_the_session(string how)
    {
        var alice = await _site.SignInAsync("alice");
        var token = await ConnectAsync(alice);
        Assert.NotNull(await _extension.FindUserAsync(token));
        switch (how)
        {
            case "signed out": await _site.Sessions.EndAsync(alice.SessionId); break;
            case "signed out everywhere": await _site.Sessions.EndAllForUserAsync("alice"); break;
            case "disabled": _site.DevDirectory.DevUsers.RemoveAll(u => u.Username == "alice"); break;
            case "no longer an admin": _site.DevDirectory.DevUsers.Single(u => u.Username == "alice").IsSiteAdmin = false; break;
            case "unused": _site.Time.Advance(_site.Sessions.Lifetime); break;
            case "switched off":
                _options.Enabled = false;
                Assert.Null(await _extension.FindUserAsync(token));
                await NewService().StartAsync();
                _options.Enabled = true; // and on again: they were ended, not hidden
                break;
        }
        if (how is "disabled" or "no longer an admin")
        {
            _site.Time.Advance(TimeSpan.FromMinutes(16));
            await _site.Sessions.RevalidateDueAsync();
        }

        Assert.Null(await _extension.FindUserAsync(token));
        Assert.Equal(HttpStatusCode.Unauthorized, (await AskAsync(token, "entries", new { website = "https://example.com" })).Status);
        await _site.Sessions.PurgeExpiredAsync();
        await using var db = _site.Db.CreateDbContext();
        Assert.False(await db.ExtensionConnections.AnyAsync());
    }

    [Fact]
    public async Task Using_the_extension_keeps_the_session_going()
    {
        var bob = await _site.SignInAsync("bob");
        var token = await ConnectAsync(bob);
        for (var hour = 0; hour < 12; hour++)
        {
            _site.Time.Advance(TimeSpan.FromHours(1));
            await _site.Sessions.RevalidateDueAsync();
            Assert.NotNull(await _extension.FindUserAsync(token));
        }
        Assert.True(await _site.Sessions.IsLiveAsync(bob.SessionId));
        Assert.Equal(_site.Time.GetUtcNow().UtcDateTime, Assert.Single(await _extension.GetMineAsync(bob)).LastUsedAtUtc);
    }

    // ---- what it opens ----

    [Fact]
    public async Task A_site_admin_gets_what_they_have_as_a_member()
    {
        var (alice, bob) = (await _site.SignInAsync("alice"), await _site.SignInAsync("bob"));
        var infra = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        var bobs = await _site.Groups.CreateGroupAsync(alice, "Finance", "");
        await using (var db = _site.Db.CreateDbContext())
        {
            // Whoever makes a group is a member of it.
            db.GroupMembers.RemoveRange(db.GroupMembers.Where(m => m.GroupId == bobs.Id));
            db.GroupMembers.Add(new GroupMember { Id = Guid.NewGuid(), GroupId = bobs.Id, Username = "bob", Role = GroupRole.Viewer });
            await db.SaveChangesAsync();
        }
        await SaveAsync(alice, infra.Id, "Router", "https://example.com");
        var bank = await SaveAsync(alice, bobs.Id, "Bank", "https://example.com"); // on Harpo's pages alice may
        var (hers, his) = (await ConnectAsync(alice), await ConnectAsync(bob));

        Assert.Equal(["Router:same"], await NamesAsync(hers, "entries", new { website = "https://example.com" }));
        Assert.Equal(["Router:"], await NamesAsync(hers, "search", new { term = "example" }));
        Assert.Equal(["Bank:same"], await NamesAsync(his, "entries", new { website = "https://example.com" }));
        Assert.Equal(HttpStatusCode.Forbidden, (await AskAsync(hers, "password", new { id = bank.Id })).Status);
        Assert.Equal("pw-Bank", (await AskAsync(his, "password", new { id = bank.Id })).Body.GetProperty("password").GetString());
        Assert.False((await _extension.FindUserAsync(hers))!.IsSiteAdmin);
    }

    [Fact]
    public async Task Entries_come_in_order_and_without_anything_secret()
    {
        var bob = await _site.SignInAsync("alice");
        var group = await _site.Groups.CreateGroupAsync(bob, "Infra", "");
        await SaveAsync(bob, group.Id, "A similar", "https://example.com");
        await SaveAsync(bob, group.Id, "Z same", "https://shop.example.com/login", "JBSWY3DPEHPK3PXP");
        await SaveAsync(bob, group.Id, "B port", "https://shop.example.com:8443");
        await SaveAsync(bob, group.Id, "C other", "https://other.example.com");
        await SaveAsync(bob, group.Id, "D none", "");
        var token = await ConnectAsync(bob);

        Assert.Equal(["Z same:same", "A similar:similar", "B port:otherPort"], await NamesAsync(token, "entries", new { website = "https://shop.example.com" }));
        Assert.Equal(["Z same:notEncrypted"], await NamesAsync(token, "entries", new { website = "http://shop.example.com" }).ContinueWith(t => t.Result.Where(n => n[0] == 'Z').ToArray()));
        Assert.Equal(["D none:none"], await NamesAsync(token, "search", new { term = "d none", website = "https://shop.example.com" }));
        Assert.Empty(await NamesAsync(token, "search", new { term = " " }));

        var all = (await AskAsync(token, "entries", new { website = "https://shop.example.com" })).Body;
        Assert.DoesNotContain("pw-", all.ToString());
        Assert.DoesNotContain("secret note", all.ToString());
        Assert.DoesNotContain("JBSW", all.ToString());
        Assert.Equal([true, false, false], all.GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("hasCode").GetBoolean()));
        Assert.Empty(await AuditAsync(AuditActions.PasswordCopy)); // looking is not recorded
    }

    [Fact]
    public async Task A_password_is_filled_in_only_where_it_belongs_and_recorded_with_the_website()
    {
        var alice = await _site.SignInAsync("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        var entry = await SaveAsync(alice, group.Id, "Shop", "https://example.com/login", "JBSWY3DPEHPK3PXP");
        var token = await ConnectAsync(alice);

        foreach (var what in new[] { "password", "code" })
        {
            foreach (var (website, similar, match) in new[]
            {
                ("https://evil.test", true, "none"), ("http://example.com", true, "notEncrypted"), ("https://example.com:8443", true, "otherPort"),
                ("https://login.example.com", false, "similar"),
            })
            {
                var (status, body) = await AskAsync(token, what, new { id = entry.Id, website, similar });
                Assert.Equal((HttpStatusCode.Conflict, match, "https://example.com"), (status, body.GetProperty("match").GetString(), body.GetProperty("savedFor").GetString()));
            }
            Assert.Equal(HttpStatusCode.BadRequest, (await AskAsync(token, what, new { id = entry.Id, website = "https://example.com/login" })).Status);
            Assert.Equal(HttpStatusCode.BadRequest, (await AskAsync(token, what, new { id = entry.Id, website = "" })).Status);
            Assert.Equal(HttpStatusCode.NotFound, (await AskAsync(token, what, new { id = Guid.NewGuid() })).Status);
        }
        Assert.Empty(await AuditAsync(AuditActions.PasswordCopy));
        Assert.Empty(await AuditAsync(AuditActions.TotpReveal));

        _site.Time.Advance(TimeSpan.FromMinutes(1));
        foreach (var what in new[] { "password", "code" })
        {
            foreach (var body in new object[] { new { id = entry.Id, website = "https://www.example.com" }, new { id = entry.Id, website = "https://login.example.com", similar = true }, new { id = entry.Id } })
            {
                var (status, answer) = await AskAsync(token, what, body);
                Assert.Equal(HttpStatusCode.OK, status);
                Assert.True(what == "code" ? answer.GetProperty("code").GetString()!.Length == 6 : answer.GetProperty("password").GetString() == "pw-Shop");
            }
        }
        string[] expected =
        [
            "filled in at https://www.example.com, with the browser extension",
            "filled in at https://login.example.com, saved for https://example.com, with the browser extension", "with the browser extension",
        ];
        var copies = await AuditAsync(AuditActions.PasswordCopy);
        Assert.Equal(expected, copies.Select(e => e.Detail));
        Assert.Equal(expected, (await AuditAsync(AuditActions.TotpReveal)).Select(e => e.Detail));
        Assert.All(copies, e => Assert.Equal((entry.Id, "alice"), (e.EntryId, e.Username)));
        Assert.Equal(3, AuditRow.Fold(copies).Count); // each website stays visible
    }

    [Fact]
    public async Task There_are_only_so_many_passwords_in_a_minute()
    {
        var alice = await _site.SignInAsync("alice");
        var group = await _site.Groups.CreateGroupAsync(alice, "Infra", "");
        var entry = await SaveAsync(alice, group.Id, "Shop", "https://example.com", "JBSWY3DPEHPK3PXP");
        var tokens = new[] { await ConnectAsync(alice), await ConnectAsync(await _site.SignInAsync("alice")) }; // a second browser gives no more
        for (var i = 0; i < ExtensionService.PerMinute; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await AskAsync(tokens[i % 2], i % 4 < 2 ? "password" : "code", new { id = entry.Id })).Status);
            _site.Time.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, (await AskAsync(tokens[0], "password", new { id = entry.Id })).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await AskAsync(tokens[1], "code", new { id = entry.Id })).Status);
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(tokens[0], "search", new { term = "shop" })).Status);
        var bob = await ConnectAsync(await _site.SignInAsync("bob"));
        Assert.Equal(HttpStatusCode.Forbidden, (await AskAsync(bob, "password", new { id = entry.Id })).Status); // not held up by alice

        _site.Time.Advance(TimeSpan.FromSeconds(40));
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(tokens[0], "password", new { id = entry.Id })).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await AskAsync(tokens[0], "password", new { id = entry.Id })).Status); // one had passed
    }

    // ---- the door ----

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task Nothing_opens_without_a_token(string? token)
    {
        var alice = await _site.SignInAsync("alice");
        await ConnectAsync(alice);
        foreach (var what in new[] { "entries", "search", "password", "code", "disconnect" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await AskAsync(token, what, new { id = Guid.NewGuid(), term = "a", website = "https://example.com" })).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await AskAsync(alice.SessionId, what, new { id = Guid.NewGuid() })).Status); // nor with a cookie's session
        }
    }

    [Fact]
    public async Task It_says_what_it_is_and_whether_it_is_switched_on()
    {
        Assert.Equal("""{"harpo":true,"enabled":true,"version":1}""", await _http.GetStringAsync("/api/extension"));
        var token = await ConnectAsync(await _site.SignInAsync("bob"));
        _options.Enabled = false;
        Assert.Equal("""{"harpo":true,"enabled":false,"version":1}""", await _http.GetStringAsync("/api/extension"));
        Assert.Equal(HttpStatusCode.NotFound, (await AskAsync(token, "search", new { term = "a" })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await AskAsync(null, "connect", new { code = "x" })).Status);
    }

    [Theory]
    [InlineData("https", "harpo.example", true)]
    [InlineData("http", "harpo.example", false)]
    [InlineData("http", "192.168.1.5:8080", false)]
    [InlineData("http", "localhost.example", false)]
    [InlineData("http", "localhost:8081", true)]
    [InlineData("http", "harpo.localhost", true)]
    [InlineData("http", "127.0.0.1:8081", true)]
    [InlineData("http", "[::1]:8081", true)]
    public void The_token_travels_only_encrypted(string scheme, string host, bool expected)
    {
        var context = new DefaultHttpContext();
        (context.Request.Scheme, context.Request.Host) = (scheme, new HostString(host));
        Assert.Equal(expected, ExtensionEndpoints.IsSafe(context.Request));
    }

    [Fact]
    public void Its_page_may_lead_to_the_extension_and_otherwise_keeps_the_policy()
    {
        var context = new DefaultHttpContext();
        context.Request.Host = new HostString("harpo.example");
        SecurityHeaders.AllowFormsTo(context, ExtensionAddress.Of(Address)!.Origin);
        Assert.Equal(SecurityHeaders.AppPolicy(context.Request.Host).Replace("form-action 'self'", $"form-action 'self' https://{Id}.chromiumapp.org"),
            context.Response.Headers.ContentSecurityPolicy.ToString());
    }
}
