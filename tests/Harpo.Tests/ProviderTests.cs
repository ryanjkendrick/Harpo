using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Harpo.Tests;

/// <summary>Somebody at <see cref="FakeProvider"/>.</summary>
public sealed class Someone(string subject, string name)
{
    /// <summary>What goes into the token, and what only the user info address tells.</summary>
    public Dictionary<string, object> Token { get; } = new() { ["sub"] = subject, ["preferred_username"] = name };
    public Dictionary<string, object> More { get; } = new() { ["sub"] = subject };
}

/// <summary>An OpenID Connect provider that is only as much of one as Harpo needs, and that can go wrong on request.</summary>
public sealed class FakeProvider : HttpMessageHandler
{
    public const string Issuer = "https://sso.example", ClientId = "harpo", Secret = "a secret & more, long enough to sign with";

    private RsaSecurityKey _key = NewKey();
    private readonly Dictionary<string, (Someone Person, IDictionary<string, string> Asked)> _codes = [];

    public Dictionary<string, Someone> RefreshTokens { get; } = [];
    public List<string> Revoked { get; } = [];
    public List<string> Scopes { get; } = ["openid", "profile", "email", "offline_access"];
    public int Requests { get; private set; }

    /// <summary>The error with which it turns down Harpo itself, before anybody has signed in.</summary>
    public string? Refuses { get; set; }
    private readonly Dictionary<string, Dictionary<string, string>> _asked = [];

    /// <summary>What the browser was sent with. Harpo tells this provider directly, and the address only says which request it is.</summary>
    public Dictionary<string, string> Asked(Uri sentTo) => _asked[QueryHelpers.ParseQuery(sentTo.Query)["request_uri"].ToString()];

    /// <summary>What every address answers, if set.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? Instead { get; set; }
    public bool SendsRefreshTokens { get; set; } = true;
    public bool SendsNewIdTokens { get; set; } = true;
    public bool Rotates { get; set; } = true;
    public string TokenPath { get; set; } = "/token";
    public string TokenIssuer { get; set; } = Issuer;
    public string TokenAudience { get; set; } = ClientId;

    private static RsaSecurityKey NewKey() => new(RSA.Create(2048)) { KeyId = Guid.NewGuid().ToString("N") };

    /// <summary>Signs with a key nobody has heard of.</summary>
    public void ForgeKey() => _key = NewKey();

    /// <summary>Signs with the client secret, as authentik does without a signing key.</summary>
    public bool SignsWithSecret { get; set; }
    private RsaSecurityKey? _published;

    /// <summary>The person signs in there: the address the browser is sent back to.</summary>
    public string Authorize(Uri sentTo, Someone person)
    {
        var asked = Asked(sentTo);
        var code = Guid.NewGuid().ToString("N");
        _codes[code] = (person, asked);
        return QueryHelpers.AddQueryString(asked["redirect_uri"], new Dictionary<string, string?> { ["code"] = code, ["state"] = asked["state"] });
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests++;
        _published ??= _key;
        if (Instead?.Invoke(request) is { } other)
        {
            return other;
        }
        var form = request.Content is null ? [] : QueryHelpers.ParseQuery(await request.Content.ReadAsStringAsync(cancellationToken)).ToDictionary(p => p.Key, p => p.Value.ToString());
        switch (request.RequestUri!.AbsolutePath)
        {
            case "/.well-known/openid-configuration":
                return Json(new
                {
                    issuer = Issuer, authorization_endpoint = Issuer + "/authorize", token_endpoint = Issuer + TokenPath, jwks_uri = Issuer + "/keys",
                    pushed_authorization_request_endpoint = Issuer + "/ask", userinfo_endpoint = Issuer + "/me", revocation_endpoint = Issuer + "/revoke", end_session_endpoint = Issuer + "/bye", scopes_supported = Scopes,
                });
            case "/keys":
                var key = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(_published.Rsa.ExportParameters(false)) { KeyId = _published.KeyId });
                return Json(new { keys = new[] { new { kty = key.Kty, kid = key.Kid, n = key.N, e = key.E, use = "sig" } } });
            case "/ask" when Refuses is { } error:
                return Json(new { error }, HttpStatusCode.BadRequest);
            case "/ask":
                _asked["urn:1"] = form;
                return Json(new { request_uri = "urn:1", expires_in = 60 }, HttpStatusCode.Created);
            case "/me":
                var token = new JsonWebToken(request.Headers.Authorization!.Parameter);
                return Json(People[token.GetPayloadValue<string>("person")].More);
            case "/revoke" when form["client_secret"] == Secret:
                Revoked.Add(form["token"]);
                RefreshTokens.Remove(form["token"]);
                return Json(new { });
            case "/token" when form["client_id"] != ClientId || form["client_secret"] != Secret:
                return Json(new { error = "invalid_client" }, HttpStatusCode.Unauthorized);
            case "/token" when form["grant_type"] == "authorization_code":
                if (!_codes.Remove(form["code"], out var sent) || sent.Asked["redirect_uri"] != form["redirect_uri"]
                    || sent.Asked["code_challenge"] != WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]))))
                {
                    return Json(new { error = "invalid_grant" }, HttpStatusCode.BadRequest);
                }
                return Tokens(sent.Person, sent.Asked["nonce"], null);
            case "/token" when form["grant_type"] == "refresh_token":
                return RefreshTokens.TryGetValue(form["refresh_token"], out var person)
                    ? Tokens(person, null, form["refresh_token"])
                    : Json(new { error = "invalid_grant", error_description = "Account disabled" }, HttpStatusCode.BadRequest);
        }
        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private Dictionary<string, Someone> People { get; } = [];

    private HttpResponseMessage Tokens(Someone person, string? nonce, string? used)
    {
        var id = Guid.NewGuid().ToString("N");
        People[id] = person;
        var answer = new Dictionary<string, object> { ["access_token"] = Sign(new() { ["person"] = id }), ["token_type"] = "Bearer", ["expires_in"] = 300 };
        if (used is null || SendsNewIdTokens)
        {
            var claims = new Dictionary<string, object>(person.Token);
            if (nonce is not null)
            {
                claims["nonce"] = nonce;
            }
            answer["id_token"] = Sign(claims);
        }
        if (SendsRefreshTokens && (used is null || Rotates))
        {
            if (used is not null)
            {
                RefreshTokens.Remove(used); // works once
            }
            var refresh = "refresh-" + Guid.NewGuid().ToString("N");
            RefreshTokens[refresh] = person;
            answer["refresh_token"] = refresh;
        }
        return Json(answer);
    }

    private string Sign(Dictionary<string, object> claims) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = TokenIssuer, Audience = TokenAudience, Claims = claims, Expires = DateTime.UtcNow.AddMinutes(5),
        SigningCredentials = SignsWithSecret
            ? new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Secret)), SecurityAlgorithms.HmacSha256)
            : new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
    });

    private static HttpResponseMessage Json(object answer, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(answer), Encoding.UTF8, "application/json") };
}

/// <summary>A site with the real handler, a real browser cookie jar, and <see cref="FakeProvider"/>.</summary>
public sealed class ProviderSite : IAsyncDisposable
{
    public FakeProvider Provider { get; } = new();
    public OidcOptions Settings { get; }
    public LocalSite Local { get; }
    public SignInLinkService Links { get; }
    public ProviderClient Client { get; }
    public string Log => string.Join('\n', _log.Lines);

    /// <summary>For what is said in the background once the site has started, which nothing waits for.</summary>
    public async Task SaysAsync(string expected)
    {
        for (var tries = 0; tries < 300 && !Log.Contains(expected); tries++)
        {
            await Task.Delay(50);
        }
        Assert.Contains(expected, Log);
    }

    private readonly LogLines _log = new();
    private readonly WebApplication _app;
    private HttpClient _browser = null!;

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Lines { get; } = new();
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> format) => Lines.Enqueue($"{level} {format(state, ex)} {ex}");
        public void Dispose() { }
    }

    /// <summary>For <see cref="SessionService"/>, which is made before the client is.</summary>
    private sealed class Later : IProviderSessions
    {
        public IProviderSessions Real { get; set; } = null!;
        public string SettingsStamp => Real.SettingsStamp;
        public Task<ProviderAnswer> RecheckAsync(SignInLink link, string encryptedRefreshToken) => Real.RecheckAsync(link, encryptedRefreshToken);
        public Task<bool> RevokeAsync(string encryptedRefreshToken) => Real.RevokeAsync(encryptedRefreshToken);
    }

    private sealed class Late : IAsyncDisposable
    {
        public async ValueTask DisposeAsync() => await Task.Delay(100);
    }

    public FirstSignInService FirstTimes { get; }

    /// <summary>To have something happen just before a command to the database.</summary>
    public CommandHook Hook { get; } = new();

    private ProviderSite(OidcOptions settings, bool localAccounts, ManualTime? time, FakeDirectory? directory, bool proofOnly)
    {
        Settings = settings;
        var later = new Later();
        Local = new LocalSite("hq", time, localAccounts: localAccounts, provider: true, asks: later, interceptors: Hook, directory: directory, proofOnly: proofOnly);
        Links = new SignInLinkService(Local.Site.Db, Local.Sessions, Local.Site.Audit, Local.Tracker, Options.Create(Local.Replication), Local.Site.Time, settings, Local.Lookups, Local.Status);

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders().SetMinimumLevel(LogLevel.Debug).AddProvider(_log);
        builder.Services.AddSingleton(settings).AddSingleton(Local.Methods).AddSingleton(Local.Codes).AddSingleton(Local.Site.Crypto);
        builder.Services.AddSingleton(Local.SignIn).AddSingleton(Local.Sessions).AddSingleton(Local.SignInAudit).AddSingleton(Links).AddSingleton(Local.Status);
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
        ProviderSignIn.Add(builder.Services, settings);
        // Not by registering the clock, which ASP.NET Core's handler would go by, too.
        FirstTimes = new FirstSignInService(
            Local.Site.Db, Local.Methods, settings, Links, Local.SignIn, Local.OldPasswords, Local.Sessions, Local.Codes, Local.Status, Local.Site.Time);
        builder.Services.AddSingleton(FirstTimes);
        builder.Services.Configure<OpenIdConnectOptions>(ProviderSignIn.Scheme, o => o.BackchannelHttpHandler = Provider);
        _app = builder.Build();
        _app.Use((http, next) =>
        {
            // What a request does after its answer may come later than the browser's next step, as on a busy computer.
            http.Response.OnStarting(() =>
            {
                http.Response.RegisterForDisposeAsync(new Late()); // the last one registered goes first
                return Task.CompletedTask;
            });
            return next();
        });
        _app.UseAuthentication();
        _app.MapProviderSignIn(settings);
        _app.MapGet("/who", (HttpContext http) => http.User.Claims.Select(c => $"{c.Type}={c.Value}"));
        later.Real = Client = _app.Services.GetRequiredService<ProviderClient>();
    }

    public static OidcOptions NewSettings() => new()
    {
        Authority = FakeProvider.Issuer, ClientId = FakeProvider.ClientId, ClientSecret = FakeProvider.Secret, PublicUrl = "http://localhost",
        UsernameClaim = "preferred_username", AdminClaim = "roles", AdminValue = "Harpo.Admin",
    };

    public static async Task<ProviderSite> StartAsync(OidcOptions? settings = null, bool localAccounts = false, ManualTime? time = null,
        Action<FakeProvider>? before = null, FakeDirectory? directory = null, bool proofOnly = false)
    {
        var site = new ProviderSite(settings ?? NewSettings(), localAccounts, time, directory, proofOnly);
        before?.Invoke(site.Provider); // the site asks for the description as it starts, and keeps it
        await site._app.StartAsync();
        site.NewBrowser();
        return site;
    }

    /// <summary>The sessions as the site sees them after a restart with other settings.</summary>
    public SessionService RestartedWith(OidcOptions settings) => new(
        Local.Site.Db, new NoPasswords(), Local.Methods, Options.Create(Local.Site.SessionOptions), Local.Site.Time, NullLogger<SessionService>.Instance,
        new ProviderClient(_app.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>(), settings, Local.Site.Crypto, NullLogger<ProviderClient>.Instance));

    private CookieContainer _cookies = new();
    private Uri BaseAddress => new(_app.Urls.Single().Replace("127.0.0.1", "localhost"));

    public void NewBrowser() => _browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, CookieContainer = _cookies = new CookieContainer() })
    {
        BaseAddress = BaseAddress,
    };

    /// <summary>What tells the question at a first sign-in whose browser it is.</summary>
    public Cookie? PendingCookie => _cookies.GetCookies(new Uri(BaseAddress, "/login/first")).SingleOrDefault(c => c.Name == ".harpo.first");
    public string? PendingId => PendingCookie?.Value;
    public string LastSetCookies { get; private set; } = "";

    /// <summary>Follows the address, at this site whatever port it says. Returns where it leads next.</summary>
    public async Task<Uri> GoAsync(string address)
    {
        using var response = await _browser.GetAsync(new Uri(address, UriKind.RelativeOrAbsolute) is { IsAbsoluteUri: true } uri ? uri.PathAndQuery : address);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        LastSetCookies = response.Headers.TryGetValues("Set-Cookie", out var set) ? string.Join('\n', set.Where(c => c.StartsWith(".harpo.first", StringComparison.Ordinal))) : "";
        return response.Headers.Location!;
    }

    public async Task<string> SignInAsync(Someone person, string returnUrl = "/groups") =>
        (await GoAsync(Provider.Authorize(await GoAsync($"/login/provider?returnUrl={Uri.EscapeDataString(returnUrl)}"), person))).ToString();

    public async Task<string[]> WhoAsync() => JsonSerializer.Deserialize<string[]>(await _browser.GetStringAsync("/who"))!;

    public async Task<List<UserSession>> SessionsAsync()
    {
        await using var db = Local.Site.Db.CreateDbContext();
        return await db.UserSessions.AsNoTracking().OrderBy(s => s.CreatedAtUtc).ToListAsync();
    }

    public async Task<List<AuditEvent>> AuditAsync(string action)
    {
        await using var db = Local.Site.Db.CreateDbContext();
        return await db.AuditEvents.AsNoTracking().Where(e => e.Action == action).OrderBy(e => e.OriginSeq).ToListAsync();
    }

    /// <summary>What <see cref="SessionMaintenanceService"/> does every 30 seconds.</summary>
    public async Task SweepAsync(TimeSpan after)
    {
        Local.Site.Time.Advance(after);
        await Local.Sessions.EndOutdatedAsync();
        await Local.Sessions.RevalidateDueAsync();
        await Local.Sessions.PurgeExpiredAsync();
        await Local.Sessions.RevokeEndedAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        _browser.Dispose();
        Local.Dispose();
    }
}

public class ProviderTests
{
    private static readonly UserContext Root = TestSite.User("root", siteAdmin: true);
    private static readonly TimeSpan Due = TimeSpan.FromMinutes(16);

    private static Someone Ann(params string[] roles)
    {
        var ann = new Someone("1", "Ann@Contoso.example") { Token = { ["name"] = "Ann Smith" } };
        if (roles.Length > 0)
        {
            ann.Token["roles"] = roles;
        }
        return ann;
    }

    // ---- settings ----

    private static IConfiguration Configuration(params (string Key, string Value)[] settings) =>
        new ConfigurationBuilder().AddInMemoryCollection(settings.Select(s => KeyValuePair.Create(s.Key, (string?)s.Value))).Build();

    [Theory]
    [InlineData("", "", false, null)]                 // as before: local accounts
    [InlineData("", "dc01", false, null)]
    [InlineData("", "", true, "oidc")]
    [InlineData("oidc", "", true, "oidc")]
    [InlineData("OIDC", "dc01", true, "oidc")]        // moved on from the directory, whose settings are still there
    [InlineData("oidc", "", false, "oidc")]           // and then the settings are checked
    [InlineData("", "dc01", true, "Auth:Ldap:ServiceUser")] // together with the directory, which needs one: see ProviderWithDirectoryTests
    [InlineData("Ldap", "dc01", true, "Auth:Ldap:ServiceUser")]
    [InlineData("Local", "", true, "'Local'")]
    [InlineData("Development", "", true, "'Development'")]
    public void The_provider_is_used_only_where_the_mode_says_so_and_never_silently_ignored(string mode, string server, bool set, string? expected)
    {
        var configuration = Configuration(("Auth:Mode", mode), ("Auth:Ldap:Server", server), ("Auth:Oidc:Authority", set ? "https://sso.example" : ""));

        if (expected is null or "oidc")
        {
            Assert.Equal(expected is not null, SignInMethods.Resolve(configuration).Provider);
        }
        else
        {
            Assert.Contains(expected, Assert.Throws<InvalidOperationException>(() => SignInMethods.Resolve(configuration)).Message);
        }
    }

    [Fact]
    public void A_provider_alone_leaves_no_password_that_works()
    {
        var alone = SignInMethods.Resolve(Configuration(("Auth:Mode", "Oidc")));
        var both = SignInMethods.Resolve(Configuration(("Auth:Mode", "Oidc"), ("Auth:LocalAccounts", "true")));

        Assert.False(alone.Passwords);
        Assert.True(both is { Passwords: true, LocalAccounts: true, OnlyLocalAccounts: false });
    }

    [Theory]
    [InlineData("", "", null)]
    [InlineData("Authority", "", "Authority is missing")]
    [InlineData("ClientId", "", "ClientId is missing")]
    [InlineData("ClientSecret", "", "ClientSecret is missing")]
    [InlineData("PublicUrl", "", "PublicUrl is missing")]
    [InlineData("UsernameClaim", "", "UsernameClaim is missing")]
    [InlineData("Authority", "http://sso.example", "Authority must be an https")]
    [InlineData("Authority", "sso.example", "Authority must be an https")]
    [InlineData("Authority", "http://localhost:8080/realms/x", null)]
    [InlineData("PublicUrl", "http://harpo.example", "PublicUrl must be an https")]
    [InlineData("PublicUrl", "https://harpo.example/vault", "without a path")]
    [InlineData("PublicUrl", "https://harpo.example/", null)]
    [InlineData("PublicUrl", "http://localhost:8080", null)]
    [InlineData("AdminValue", "", "AdminClaim and Auth:Oidc:AdminValue belong together")]
    [InlineData("RequiredClaim", "groups", "RequiredClaim and Auth:Oidc:RequiredValue belong together")]
    [InlineData("Scopes", "profile email", "must include openid")]
    [InlineData("Authority", "https://login.microsoftonline.com/common/v2.0", "your own tenant id")]
    [InlineData("Authority", "https://login.microsoftonline.com/Organizations/v2.0", "your own tenant id")]
    [InlineData("Authority", "https://login.microsoftonline.com/consumers/v2.0", "your own tenant id")]
    [InlineData("Authority", "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", null)]
    [InlineData("Authority", "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", "your own tenant id")] // consumers, by its id
    [InlineData("Authority", "https://sts.windows.net/common/", "your own tenant id")]
    [InlineData("SubjectClaim", "email", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "Preferred_Username", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "upn", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "preferred_username", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "mail", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "emails", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/EmailAddress", "SubjectClaim must be an id")]
    [InlineData("SubjectClaim", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", null)]
    [InlineData("SubjectClaim", "employee_id", null)]
    [InlineData("SubjectClaim", "sub", null)]
    [InlineData("RequiredClaims", "groups", "RequiredClaims is not a setting")]
    [InlineData("AdminUsers:0", "ann", "AdminUsers must be a single value")]
    [InlineData("ClientSecret:File", "/run/secrets/x", null)]
    [InlineData("Authority", "https://accounts.google.com", "RequiredClaim")]
    [InlineData("Authority", "https://Accounts.Google.com/", "RequiredClaim")]
    public void What_is_wrong_with_the_settings_is_said_and_what_is_right_is_not(string name, string value, string? problem)
    {
        var settings = typeof(OidcOptions).GetProperties().Where(p => p.CanWrite && p.PropertyType == typeof(string)).ToDictionary(p => p.Name, p => (string)p.GetValue(ProviderSite.NewSettings())!);
        if (name.Length > 0)
        {
            settings[name] = value;
        }

        var problems = OidcOptions.Read(Configuration(settings.Select(s => ("Auth:Oidc:" + s.Key, s.Value)).ToArray())).Problems();

        Assert.Equal(problem is null ? 0 : 1, problems.Count);
        Assert.All(problems, p => Assert.Contains(problem!, p));
    }

    [Fact]
    public void Google_is_fine_once_it_is_said_whose_accounts()
    {
        var google = ProviderSite.NewSettings();
        (google.Authority, google.RequiredClaim, google.RequiredValue) = ("https://accounts.google.com", "hd", "contoso.example");

        Assert.Empty(google.Problems());
    }

    [Theory]
    [InlineData("Auth:Oidc_RequiredClaim", "Auth:Oidc_RequiredClaim is not a setting")]
    [InlineData("Auth:OidcAdminUsers", "Auth:OidcAdminUsers is not a setting")]
    [InlineData("Auth:Oidc:RequiredClaim", "belong together")] // as it should be spelt, and then it counts
    public void A_setting_that_misses_the_section_is_not_passed_over(string key, string expected) =>
        Assert.Contains(OidcOptions.Read(Configuration(
            ("Auth:Oidc:Authority", "https://sso.example"), ("Auth:Oidc:ClientId", "harpo"), ("Auth:Oidc:ClientSecret", "s"),
            ("Auth:Oidc:PublicUrl", "https://harpo.example"), ("Auth:Oidc:UsernameClaim", "preferred_username"), (key, "groups"))).Problems(),
            p => p.Contains(expected));

    [Theory]
    [InlineData("roles", "", "Site administrators: those whose claim 'roles' has 'Harpo.Admin'")]
    [InlineData("roles", "Ann bob", "Site administrators: those whose claim 'roles' has 'Harpo.Admin'; ann, bob")]
    [InlineData("", "ann", "Site administrators: ann")]
    public async Task The_log_says_at_the_start_who_is_a_site_admin(string claim, string users, string expected)
    {
        var settings = ProviderSite.NewSettings();
        (settings.AdminClaim, settings.AdminUsers) = (claim, users);

        await using var site = await ProviderSite.StartAsync(settings);

        await site.SaysAsync(expected);
    }

    [Fact]
    public void The_claim_for_the_username_is_no_permanent_id()
    {
        var settings = ProviderSite.NewSettings();
        settings.UsernameClaim = settings.SubjectClaim = "staff_code";
        Assert.Contains("SubjectClaim must be an id", Assert.Single(settings.Problems()));

        settings.UsernameClaim = settings.SubjectClaim = "sub"; // some providers send a name in it, which never changes
        Assert.Empty(settings.Problems());
    }

    [Fact]
    public void Slips_in_the_settings_do_no_harm()
    {
        var read = OidcOptions.Read(Configuration(
            ("Auth:Oidc:Authority", " https://sso.example/realms/x/.well-known/openid-configuration\n"), ("Auth:Oidc:ClientSecret", "secret\n"),
            ("Auth:Oidc:PublicUrl", "https://harpo.example/"), ("Auth:Oidc:AdminUsers", "Ann@contoso.example, bob")));

        Assert.Equal(("https://sso.example/realms/x", "secret", "https://harpo.example/login/provider?ReturnUrl=%2Fgroups"), (read.Authority, read.ClientSecret, read.StartUrl("/groups")));
        Assert.True(read.IsSiteAdmin(new ProviderClaims(), "ann@contoso.example") && read.IsSiteAdmin(new ProviderClaims(), "bob") && !read.IsSiteAdmin(new ProviderClaims(), "ann"));
    }

    [Theory]
    [InlineData("https://login.microsoftonline.com/x/v2.0", "", "oid")]
    [InlineData("https://login.microsoftonline.us/x/v2.0", "", "oid")]
    [InlineData("https://contoso.ciamlogin.com/x/v2.0", "", "oid")]
    [InlineData("https://login.microsoftonline.com/x/v2.0", "employee_id", "employee_id")]
    [InlineData("https://login.microsoftonline.com.evil.example", "", "sub")]
    [InlineData("https://sts.windows.net/x/", "", "oid")]
    [InlineData("https://sso.example", "", "sub")]
    public void Entra_people_go_by_the_id_that_is_the_same_for_every_application(string authority, string claim, string expected) =>
        Assert.Equal(expected, new OidcOptions { Authority = authority, SubjectClaim = claim }.Subject);

    // ---- signing in, with the real handler ----

    [Fact]
    public async Task Somebody_new_signs_in_and_nothing_from_the_provider_reaches_the_cookie()
    {
        await using var site = await ProviderSite.StartAsync();

        var sentTo = await site.GoAsync("/login/provider?returnUrl=%2Fgroups");
        var asked = site.Provider.Asked(sentTo);
        Assert.StartsWith("https://sso.example/authorize?", sentTo.ToString());
        Assert.Equal(("code", "http://localhost/signin-oidc", "S256", "openid profile email offline_access"),
            (asked["response_type"], asked["redirect_uri"], asked["code_challenge_method"], asked["scope"]));
        Assert.NotEqual("form_post", asked.GetValueOrDefault("response_mode"));
        Assert.Equal("/groups", (await site.GoAsync(site.Provider.Authorize(sentTo, Ann("Harpo.Admin", "Other")))).ToString());

        var session = Assert.Single(await site.SessionsAsync());
        var link = SignInLink.IdFor(FakeProvider.Issuer, "1", "ann@contoso.example");
        Assert.Equal(("ann@contoso.example", true, link), (session.Username, session.IsSiteAdmin, session.LinkId));
        Assert.Equal(
            new[]
            {
                $"{System.Security.Claims.ClaimTypes.NameIdentifier}=ann@contoso.example", $"{System.Security.Claims.ClaimTypes.Name}=ann@contoso.example",
                $"{System.Security.Claims.ClaimTypes.Role}={HarpoClaims.SiteAdminRole}", $"{HarpoClaims.DisplayName}=Ann Smith", $"{HarpoClaims.SessionId}={session.Id}",
                $"{HarpoClaims.TypedName}=ann@contoso.example", $"{HarpoClaims.LinkId}={link:N}",
            }.Order(), (await site.WhoAsync()).Order());
        var refresh = Assert.Single(site.Provider.RefreshTokens).Key;
        Assert.DoesNotContain(refresh, session.EncryptedRefreshToken);
        Assert.Equal(refresh, site.Local.Site.Crypto.Decrypt(session.EncryptedRefreshToken));
        Assert.Equal("with single sign-on", Assert.Single(await site.AuditAsync(AuditActions.LoginSuccess)).Detail);
        Assert.DoesNotContain(refresh, site.Log);
        Assert.DoesNotContain(FakeProvider.Secret, site.Log);
    }

    [Fact]
    public async Task The_extension_works_after_single_sign_on_and_ends_with_the_link()
    {
        await using var site = await ProviderSite.StartAsync();
        var (db, options, address, secret) = (site.Local.Site.Db, new Harpo.Extension.ExtensionOptions { AllowedIds = new string('a', 32) }, $"https://{new string('a', 32)}.chromiumapp.org/", new string('s', 43));
        var extension = new Harpo.Extension.ExtensionService(db, site.Local.Sessions, site.Local.Site.Audit, Options.Create(options), site.Local.Site.Time, NullLogger<Harpo.Extension.ExtensionService>.Instance);
        await site.SignInAsync(Ann());
        var session = Assert.Single(await site.SessionsAsync());
        var ann = new UserContext(session.Username, session.Username, session.IsSiteAdmin) { SessionId = session.Id, LinkId = session.LinkId };
        var code = await extension.GrantAsync(ann, address, WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(secret))));
        var token = (await extension.ConnectAsync(code, secret, address))!.Token;

        var user = (await extension.FindUserAsync(token))!;
        Assert.NotNull(user.LinkId);
        Assert.Equal(session.LinkId, user.LinkId);
        await site.Local.Sessions.RequireLiveAsync(user); // what every request does

        // Somebody else with the same username, who came in another way, neither sees nor ends it.
        await using (var context = db.CreateDbContext())
        {
            context.UserSessions.Add(new UserSession { Id = "other", Username = session.Username, CreatedAtUtc = session.CreatedAtUtc, LastSeenAtUtc = session.LastSeenAtUtc, LastValidatedAtUtc = session.LastValidatedAtUtc });
            await context.SaveChangesAsync();
        }
        var other = new UserContext(session.Username, session.Username, false) { SessionId = "other" };
        var connection = Assert.Single(await extension.GetMineAsync(ann));
        Assert.Empty(await extension.GetMineAsync(other));
        await extension.DisconnectAsync(other, connection.Id);
        Assert.NotNull(await extension.FindUserAsync(token));

        await site.Links.RemoveAsync(Root, session.LinkId!.Value);
        await site.Local.Sessions.EndOutdatedAsync();
        Assert.Null(await extension.FindUserAsync(token));
    }

    [Fact]
    public async Task What_the_token_leaves_out_comes_from_the_user_info()
    {
        await using var site = await ProviderSite.StartAsync();
        var ann = new Someone("1", "x");
        ann.Token.Remove("preferred_username");
        (ann.More["preferred_username"], ann.More["name"], ann.More["roles"]) = ("ann", "Ann Smith", new[] { "Harpo.Admin" });

        Assert.Equal("/groups", await site.SignInAsync(ann));

        Assert.True(Assert.Single(await site.SessionsAsync()) is { Username: "ann", IsSiteAdmin: true });
    }

    [Theory]
    [InlineData("//evil.example")]
    [InlineData("https://evil.example/")]
    [InlineData("/\\evil.example")]
    public async Task Nobody_is_sent_elsewhere_afterwards(string returnUrl)
    {
        await using var site = await ProviderSite.StartAsync();

        Assert.Equal("/", await site.SignInAsync(Ann(), returnUrl));
    }

    [Theory]
    [InlineData("required", ProviderProblem.NotAllowed)]
    [InlineData("no subject", ProviderProblem.Incomplete)]
    [InlineData("no username", ProviderProblem.Incomplete)]
    [InlineData("odd username", ProviderProblem.BadName)]
    [InlineData("unverified", ProviderProblem.Unverified)]
    [InlineData("name in use", ProviderProblem.NameInUse)]
    [InlineData("clash", ProviderProblem.Clash)]
    [InlineData("older site", ProviderProblem.OlderSite)]
    public async Task Whoever_is_refused_gets_no_session_and_hears_why(string why, ProviderProblem expected)
    {
        var settings = ProviderSite.NewSettings();
        if (why == "required")
        {
            (settings.RequiredClaim, settings.RequiredValue) = ("roles", "Harpo.User");
        }
        if (why == "no subject")
        {
            settings.SubjectClaim = "oid";
        }
        if (why == "unverified")
        {
            settings.UsernameClaim = "email";
        }
        await using var site = await ProviderSite.StartAsync(settings);
        var ann = Ann("Harpo.Admin");
        switch (why)
        {
            case "no username": ann.Token.Remove("preferred_username"); break;
            case "odd username": ann.Token["preferred_username"] = "ann smith"; break;
            case "unverified": (ann.Token["email"], ann.Token["email_verified"]) = ("ann@contoso.example", false); break;
            case "name in use": await site.Local.Site.Groups.EnsurePersonalVaultAsync(TestSite.User("ann@contoso.example")); break;
            case "clash":
                await site.SignInAsync(ann);
                await site.Links.RemoveAsync(Root, SignInLink.IdFor(FakeProvider.Issuer, "1", "ann@contoso.example"));
                await site.Links.KeepAsync(Root, SignInLink.IdFor(FakeProvider.Issuer, "1", "ann@contoso.example"), confirmed: true);
                await using (var db = site.Local.Site.Db.CreateDbContext())
                {
                    db.SignInLinks.Add(new SignInLink { Id = Guid.NewGuid(), Provider = FakeProvider.Issuer, Subject = "2", Username = "ann@contoso.example" });
                    await db.SaveChangesAsync();
                }
                site.NewBrowser();
                break;
            case "older site":
                site.Local.Replication.Peers.Add(new() { Name = "branch", Url = "http://branch" });
                break;
        }

        Assert.Equal($"/login?Problem={expected}", await site.SignInAsync(ann));

        Assert.Empty(await site.SessionsAsync());
        Assert.Empty(await site.WhoAsync());
        await site.Local.Sessions.RevokeEndedAsync();
        Assert.Empty(site.Provider.RefreshTokens); // what nobody will use is given back
        var refusals = await site.AuditAsync(AuditActions.SignInLinkRefuse);
        if (expected == ProviderProblem.Incomplete)
        {
            Assert.Empty(refusals);
            Assert.Contains(why == "no subject" ? "'oid'" : "'preferred_username'", site.Log);
        }
        else
        {
            Assert.EndsWith($"; 1 at {FakeProvider.Issuer}", Assert.Single(refusals).Detail);
            Assert.Contains($"Warning Nobody was signed in{(refusals[0].Target.Contains('@') ? " as ann@contoso.example" : "")}: {refusals[0].Detail}", site.Log);
            Assert.Equal(SignInAudit.UnknownAccount, refusals[0].Username);
        }
    }

    [Theory]
    [InlineData("on the way back from the provider")]
    [InlineData("between code and token")]
    [InlineData("between token and claims")]
    public async Task Whoever_signs_in_again_is_not_disturbed_by_the_end_of_their_last_session(string when)
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());
        await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id); // signed out
        var first = Assert.Single(site.Provider.RefreshTokens).Key;
        site.NewBrowser();
        var asked = false;
        site.Provider.Instead = request =>
        {
            if (!asked && request.RequestUri!.AbsolutePath == (when == "between code and token" ? "/token" : when == "between token and claims" ? "/me" : ""))
            {
                asked = true;
                site.Local.Sessions.RevokeEndedAsync().GetAwaiter().GetResult();
            }
            // Keycloak, which has one session for both, forgets the new sign-in with the old one.
            return site.Provider.Revoked.Count > 0 && request.RequestUri!.AbsolutePath is "/token" or "/me"
                ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : null;
        };

        var there = await site.GoAsync("/login/provider?returnUrl=%2Fgroups");
        var back = site.Provider.Authorize(there, Ann());
        if (when == "on the way back from the provider")
        {
            await site.Local.Sessions.RevokeEndedAsync();
        }
        Assert.Equal("/groups", (await site.GoAsync(back)).ToString());

        site.Provider.Instead = null;
        Assert.Empty(site.Provider.Revoked);
        await site.SweepAsync(TimeSpan.FromSeconds(30));
        Assert.Empty(site.Provider.Revoked); // nor later, while they are in
        Assert.Contains(first, site.Provider.RefreshTokens.Keys);
        Assert.Single(await site.SessionsAsync());
    }

    [Fact]
    public async Task An_ended_session_is_revoked_once_whoever_was_signing_in_is_done_or_has_given_up()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());
        await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id);
        site.NewBrowser();

        await site.GoAsync("/login/provider"); // somebody who is asked for a password there, or closes the page
        await site.Local.Sessions.RevokeEndedAsync();
        Assert.Empty(site.Provider.Revoked);
        await site.SweepAsync(TimeSpan.FromSeconds(30));
        Assert.Single(site.Provider.Revoked);
    }

    [Fact]
    public async Task On_a_busy_site_an_ended_session_is_not_kept_for_long()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());
        await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id);
        for (var sweep = 1; sweep <= 10; sweep++)
        {
            site.NewBrowser();
            await site.GoAsync("/login/provider");
            Assert.Empty(site.Provider.Revoked);
            site.Local.Site.Time.Advance(TimeSpan.FromSeconds(30));
            await site.GoAsync("/login/provider");
            await site.Local.Sessions.RevokeEndedAsync();
        }
        Assert.Single(site.Provider.Revoked);
    }

    [Fact]
    public async Task A_verified_address_can_be_the_username_and_somebody_linked_is_not_asked_again()
    {
        var settings = ProviderSite.NewSettings();
        settings.UsernameClaim = "email";
        await using var site = await ProviderSite.StartAsync(settings);
        var ann = Ann();
        (ann.Token["email"], ann.Token["email_verified"]) = ("ann@contoso.example", true);
        Assert.Equal("/groups", await site.SignInAsync(ann));

        ann.Token["email_verified"] = false; // she has another one now
        site.NewBrowser();

        Assert.Equal("/groups", await site.SignInAsync(ann));
        Assert.All(await site.SessionsAsync(), s => Assert.Equal("ann@contoso.example", s.Username));
    }

    [Theory]
    [InlineData("forged key")]
    [InlineData("signed with the client secret")]
    [InlineData("other issuer")]
    [InlineData("other audience")]
    [InlineData("code used twice")]
    [InlineData("other browser")]
    [InlineData("changed state")]
    [InlineData("user info of somebody else")]
    [InlineData("no code")]
    public async Task What_did_not_come_from_the_provider_for_this_browser_opens_nothing(string how)
    {
        await using var site = await ProviderSite.StartAsync();
        var ann = Ann();
        var back = site.Provider.Authorize(await site.GoAsync("/login/provider"), ann);
        var expected = ProviderProblem.Failed;
        switch (how)
        {
            case "forged key": site.Provider.ForgeKey(); break;
            case "signed with the client secret": site.Provider.SignsWithSecret = true; break;
            case "other issuer": site.Provider.TokenIssuer = "https://other.example"; break;
            case "other audience": site.Provider.TokenAudience = "another application"; break;
            case "code used twice":
                Assert.Equal("/", (await site.GoAsync(back)).ToString());
                site.NewBrowser();
                expected = ProviderProblem.Expired;
                break;
            case "other browser": site.NewBrowser(); expected = ProviderProblem.Expired; break;
            case "changed state": back = back.Replace("state=", "state=x"); expected = ProviderProblem.Expired; break;
            case "user info of somebody else": ann.More["sub"] = "2"; break;
            case "no code": back = "/signin-oidc"; expected = ProviderProblem.Expired; break;
        }

        Assert.Equal($"/login?Problem={expected}", (await site.GoAsync(back)).ToString());

        Assert.Empty(await site.WhoAsync());
        Assert.Equal(how == "code used twice" ? 1 : 0, (await site.SessionsAsync()).Count);
    }

    [Theory]
    [InlineData("access_denied", ProviderProblem.Refused)]
    [InlineData("server_error", ProviderProblem.Failed)]
    public async Task What_the_provider_says_instead_of_a_code_is_not_shown_as_it_is(string error, ProviderProblem expected)
    {
        await using var site = await ProviderSite.StartAsync();
        var state = site.Provider.Asked(await site.GoAsync("/login/provider"))["state"];

        Assert.Equal($"/login?Problem={expected}",
            (await site.GoAsync($"/signin-oidc?error={error}&error_description=%3Cb%3Ehello%3C%2Fb%3E&state={Uri.EscapeDataString(state)}")).ToString());
    }

    [Fact]
    public async Task A_provider_that_is_down_is_said_to_be_down()
    {
        await using var site = await ProviderSite.StartAsync();
        var back = site.Provider.Authorize(await site.GoAsync("/login/provider"), Ann());

        site.Provider.Instead = _ => throw new HttpRequestException("no connection");
        Assert.Equal("/login?Problem=Unreachable", (await site.GoAsync(back)).ToString());
        await using var other = await ProviderSite.StartAsync(before: provider => provider.Instead = _ => throw new HttpRequestException("no connection"));
        Assert.Equal("/login?Problem=Unreachable", (await other.GoAsync("/login/provider")).ToString());
        await other.SaysAsync("nobody can sign in through it for now");
    }

    [Fact]
    public async Task A_provider_that_does_not_accept_the_settings_is_not_said_to_be_down()
    {
        await using var site = await ProviderSite.StartAsync();
        site.Provider.Refuses = "invalid_client";

        Assert.Equal("/login?Problem=Failed", (await site.GoAsync("/login/provider")).ToString());
        Assert.Contains("Error Nobody can sign in through the provider: Message contains error: 'invalid_client'", site.Log);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("openid offline_access", false)] // then they know
    public async Task A_provider_that_forbids_what_Harpo_asks_for_by_itself_is_explained(string scopes, bool explained)
    {
        var settings = ProviderSite.NewSettings();
        settings.Scopes = scopes;
        await using var site = await ProviderSite.StartAsync(settings);
        var back = site.Provider.Authorize(await site.GoAsync("/login/provider"), Ann());
        site.Provider.Instead = Answer("/token", HttpStatusCode.BadRequest, """{"error":"not_allowed","error_description":"Offline tokens not allowed for the user or client"}""");

        Assert.Equal("/login?Problem=Failed", (await site.GoAsync(back)).ToString());

        Assert.Equal(explained, site.Log.Contains("set Auth:Oidc:Scopes to 'openid profile email'"));
    }

    [Theory]
    [InlineData("openid groups", "", "openid groups")]
    [InlineData("", "", "openid profile email offline_access")]
    [InlineData("", "unknown", "openid profile email")]
    [InlineData("", "Keycloak", "openid profile email")]
    [InlineData("openid offline_access", "Keycloak", "openid offline_access")]
    public async Task A_refresh_token_is_asked_for_only_where_that_is_needed_and_the_settings_do_not_differ(string set, string which, string expected)
    {
        var settings = ProviderSite.NewSettings();
        settings.Scopes = set;
        await using var site = await ProviderSite.StartAsync(settings, before: provider =>
        {
            if (which == "unknown")
            {
                provider.Scopes.Remove("offline_access");
            }
            provider.TokenPath = which == "Keycloak" ? "/realms/x/protocol/openid-connect/token" : provider.TokenPath;
        });

        Assert.Equal(expected, site.Provider.Asked(await site.GoAsync("/login/provider"))["scope"]);
    }

    [Theory]
    [InlineData("/signout-oidc")]
    [InlineData("/signout-callback-oidc")]
    public async Task No_other_site_can_sign_people_out(string path)
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());

        await Assert.ThrowsAnyAsync<Exception>(() => site.GoAsync(path)); // there is nothing there

        Assert.NotEmpty(await site.WhoAsync());
    }

    // ---- staying signed in ----

    [Fact]
    public async Task Somebody_the_provider_still_vouches_for_stays_and_each_new_token_replaces_the_last()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann("Harpo.Admin"));
        var first = Assert.Single(await site.SessionsAsync());

        for (var i = 0; i < 3; i++)
        {
            await site.SweepAsync(Due);
        }

        var now = Assert.Single(await site.SessionsAsync());
        Assert.NotEqual(first.EncryptedRefreshToken, now.EncryptedRefreshToken);
        Assert.Equal(Assert.Single(site.Provider.RefreshTokens).Key, site.Local.Site.Crypto.Decrypt(now.EncryptedRefreshToken));
        Assert.Equal(site.Local.Site.Time.GetUtcNow().UtcDateTime, now.LastValidatedAtUtc);
        Assert.Empty(site.Provider.Revoked);
    }

    [Theory]
    [InlineData("disabled", EndedSessions.ProviderRefused)]
    [InlineData("no longer an admin", EndedSessions.RoleChanged)]
    [InlineData("now an admin", EndedSessions.RoleChanged)]
    [InlineData("no longer allowed", EndedSessions.ProviderRefused)]
    [InlineData("somebody else", EndedSessions.ProviderRefused)]
    [InlineData("must sign in again", EndedSessions.ProviderRefused)]
    public async Task Whoever_the_provider_no_longer_vouches_for_is_signed_out(string what, string reason)
    {
        var settings = ProviderSite.NewSettings();
        (settings.RequiredClaim, settings.RequiredValue) = ("groups", "staff");
        await using var site = await ProviderSite.StartAsync(settings);
        var ann = what == "now an admin" ? Ann() : Ann("Harpo.Admin");
        ann.Token["groups"] = "staff";
        await site.SignInAsync(ann);
        switch (what)
        {
            case "disabled": site.Provider.RefreshTokens.Clear(); break;
            case "no longer an admin": ann.Token.Remove("roles"); break;
            case "now an admin": ann.Token["roles"] = "Harpo.Admin"; break;
            case "no longer allowed": ann.Token["groups"] = "former staff"; break;
            case "somebody else": ann.Token["sub"] = ann.More["sub"] = "2"; break;
            case "must sign in again": site.Provider.Instead = Answer("/token", HttpStatusCode.BadRequest, """{"error":"interaction_required"}"""); break;
        }

        await site.SweepAsync(TimeSpan.FromMinutes(1));
        Assert.Single(await site.SessionsAsync()); // not due yet
        await site.SweepAsync(Due);

        Assert.Empty(await site.SessionsAsync());
        Assert.Equal((reason, 1), Assert.Single(site.Local.Sessions.TakeEnded()) is var ended ? (ended.Reason, ended.Count) : default);
        if (what != "must sign in again")
        {
            Assert.Empty(site.Provider.RefreshTokens);
        }
    }

    private static Func<HttpRequestMessage, HttpResponseMessage?> Answer(string path, HttpStatusCode status, string text) =>
        request => request.RequestUri!.AbsolutePath == path ? new HttpResponseMessage(status) { Content = new StringContent(text) } : null;

    [Theory]
    [InlineData("no connection")]
    [InlineData("secret expired")]
    [InlineData("server error")]
    [InlineData("invalid_grant with a server error")]
    [InlineData("a proxy's page")]
    [InlineData("forged token")]
    [InlineData("token of another issuer")]
    [InlineData("token for another application")]
    [InlineData("user info of somebody else")]
    [InlineData("no user info")]
    public async Task Trouble_that_is_not_about_the_person_signs_out_nobody_until_the_grace_is_over(string what)
    {
        await using var site = await ProviderSite.StartAsync();
        var ann = Ann();
        await site.SignInAsync(ann);
        switch (what)
        {
            case "token of another issuer": site.Provider.TokenIssuer = "https://other.example"; break;
            case "token for another application": site.Provider.TokenAudience = "another application"; break;
            case "user info of somebody else": ann.More["sub"] = "2"; break;
            case "no connection": site.Provider.Instead = _ => throw new HttpRequestException("no connection"); break;
            case "secret expired": site.Provider.Instead = Answer("/token", HttpStatusCode.Unauthorized, """{"error":"invalid_client"}"""); break;
            case "server error": site.Provider.Instead = Answer("/token", HttpStatusCode.InternalServerError, "oops"); break;
            case "invalid_grant with a server error": site.Provider.Instead = Answer("/token", HttpStatusCode.BadGateway, """{"error":"invalid_grant"}"""); break;
            case "a proxy's page": site.Provider.Instead = Answer("/token", HttpStatusCode.Forbidden, "<html>"); break;
            case "forged token": site.Provider.ForgeKey(); break;
            case "no user info": site.Provider.Instead = Answer("/me", HttpStatusCode.Unauthorized, ""); break;
        }

        await site.SweepAsync(Due);
        await site.SweepAsync(TimeSpan.FromMinutes(200));
        var session = Assert.Single(await site.SessionsAsync());
        if (what.Contains("token") || what.Contains("user info"))
        {
            // It was renewed all the same, so what is stored has to be the new one.
            Assert.True(site.Provider.RefreshTokens.ContainsKey(site.Local.Site.Crypto.Decrypt(session.EncryptedRefreshToken)));
        }
        Assert.Empty(site.Local.Sessions.TakeEnded());
        site.Provider.Instead ??= Answer("/token", HttpStatusCode.InternalServerError, "");
        await site.SweepAsync(TimeSpan.FromMinutes(60));

        Assert.Empty(await site.SessionsAsync());
        Assert.Equal(EndedSessions.ProviderUnreachable, Assert.Single(site.Local.Sessions.TakeEnded()).Reason);
    }

    [Fact]
    public async Task Once_the_provider_is_back_everybody_is_asked_about_again()
    {
        await using var site = await ProviderSite.StartAsync();
        for (var i = 1; i <= 5; i++)
        {
            await site.SignInAsync(new Someone($"{i}", $"person{i}"));
            site.NewBrowser();
        }
        site.Provider.Instead = _ => throw new HttpRequestException("no connection");
        var before = site.Provider.Requests;

        await site.SweepAsync(Due);
        Assert.Equal(before + SessionService.ProviderIsDownAfter, site.Provider.Requests); // not five times ten seconds
        Assert.Equal(5, (await site.SessionsAsync()).Count);
        site.Provider.Instead = null;
        await site.SweepAsync(TimeSpan.FromSeconds(30));

        Assert.All(await site.SessionsAsync(), s => Assert.Equal(site.Local.Site.Time.GetUtcNow().UtcDateTime, s.LastValidatedAtUtc));
    }

    [Fact]
    public async Task Whoever_the_provider_never_answers_for_does_not_hold_up_the_others()
    {
        await using var site = await ProviderSite.StartAsync();
        var stuck = new List<string>();
        for (var i = 1; i <= 12; i++)
        {
            await site.SignInAsync(new Someone($"{i}", $"person{i}"));
            if (i is >= 2 and <= 6)
            {
                stuck.AddRange(site.Provider.RefreshTokens.Keys.Except(stuck).Where(t => site.Provider.RefreshTokens[t].Token["sub"].Equals($"{i}")));
            }
            site.NewBrowser();
        }
        Assert.Equal(5, stuck.Count);
        site.Provider.Instead = request => request.RequestUri!.AbsolutePath == "/token"
            && stuck.Any(request.Content!.ReadAsStringAsync().Result.Contains) ? throw new TaskCanceledException("no answer in time") : null;
        site.Provider.RefreshTokens.Remove(site.Provider.RefreshTokens.Single(t => t.Value.Token["sub"].Equals("12")).Key); // disabled there

        await site.SweepAsync(Due);
        for (var i = 0; i < 4; i++)
        {
            await site.SweepAsync(TimeSpan.FromSeconds(30));
        }
        Assert.Equal(11, (await site.SessionsAsync()).Count);
        Assert.Equal(("person12", EndedSessions.ProviderRefused), Assert.Single(site.Local.Sessions.TakeEnded()) is var refused ? (refused.Username, refused.Reason) : default);
        stuck.RemoveRange(3, 2); // it answers for person5 and person6 again
        for (var i = 0; i < 20; i++)
        {
            foreach (var session in await site.SessionsAsync())
            {
                await site.Local.Sessions.IsLiveAsync(session.Id); // busy
            }
            await site.SweepAsync(TimeSpan.FromMinutes(15));
            await site.SweepAsync(TimeSpan.FromSeconds(30));
            await site.SweepAsync(TimeSpan.FromSeconds(30));
        }

        Assert.Equal(["person1", "person10", "person11", "person5", "person6", "person7", "person8", "person9"], (await site.SessionsAsync()).Select(s => s.Username).Order(StringComparer.Ordinal));
        Assert.All(site.Local.Sessions.TakeEnded(), e => Assert.Equal(EndedSessions.ProviderUnreachable, e.Reason));
    }

    [Fact]
    public async Task A_few_people_the_provider_never_answers_for_do_not_make_it_look_down()
    {
        await using var site = await ProviderSite.StartAsync();
        for (var i = 1; i <= 12; i++)
        {
            await site.SignInAsync(new Someone($"{i}", $"person{i}"));
            site.NewBrowser();
        }
        var asked = 0;
        site.Provider.Instead = request => request.RequestUri!.AbsolutePath == "/token" && ++asked % 2 == 0 ? throw new TaskCanceledException("no answer in time") : null;

        await site.SweepAsync(Due);

        Assert.Equal(12, asked);
    }

    [Theory]
    [InlineData("the same", false)]
    [InlineData("name", false)]
    [InlineData("admins", true)]
    [InlineData("who may enter", true)]
    public async Task Sessions_opened_under_other_settings_end_even_if_nobody_can_be_asked(string what, bool end)
    {
        var settings = ProviderSite.NewSettings();
        settings.AdminUsers = "ann, bob";
        await using var site = await ProviderSite.StartAsync(settings);
        site.Provider.SendsRefreshTokens = false;
        await site.SignInAsync(new Someone("1", "ann"));
        var now = ProviderSite.NewSettings();
        (now.AdminUsers, now.Name) = (what == "admins" ? "bob" : " Ann,bob ", what == "name" ? "Contoso" : "");
        if (what == "who may enter")
        {
            (now.RequiredClaim, now.RequiredValue) = ("groups", "staff");
        }

        var ended = await site.RestartedWith(now).EndOutdatedAsync();

        Assert.Equal(end ? 1 : 0, ended);
        Assert.Equal(end ? "sso " : null, ended == 0 ? null : now.SettingsStamp[..4]);
    }

    [Theory]
    [InlineData("no token", false)]
    [InlineData("no re-check", false)]
    [InlineData("both", true)]
    public async Task Activity_keeps_a_session_open_only_if_the_provider_can_be_asked(string what, bool stays)
    {
        await using var site = await ProviderSite.StartAsync();
        site.Provider.SendsRefreshTokens = what != "no token";
        site.Local.Site.SessionOptions.RevalidateMinutes = what == "no re-check" ? 0 : 15;
        await site.SignInAsync(Ann());
        var id = Assert.Single(await site.SessionsAsync()).Id;

        for (var hour = 1; hour < 8; hour++)
        {
            await site.SweepAsync(TimeSpan.FromHours(1));
            Assert.True(await site.Local.Sessions.IsLiveAsync(id));
        }
        site.Local.Site.Time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(stays, await site.Local.Sessions.IsLiveAsync(id));
        await site.SweepAsync(TimeSpan.Zero);

        Assert.Equal(stays ? 1 : 0, (await site.SessionsAsync()).Count);
        Assert.Empty(site.Local.Sessions.TakeEnded()); // ordinary expiry
    }

    [Fact]
    public async Task The_sweep_alone_also_ends_a_session_nobody_can_be_asked_about()
    {
        await using var site = await ProviderSite.StartAsync();
        site.Provider.SendsRefreshTokens = false;
        await site.SignInAsync(Ann());
        for (var hour = 1; hour < 8; hour++)
        {
            await site.SweepAsync(TimeSpan.FromHours(1));
            Assert.True(await site.Local.Sessions.IsLiveAsync(Assert.Single(await site.SessionsAsync()).Id)); // busy
        }

        await site.SweepAsync(TimeSpan.FromHours(1));

        Assert.Empty(await site.SessionsAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Without_a_new_token_and_with_nothing_to_go_by_the_session_gets_a_fixed_end(bool saysEnough)
    {
        await using var site = await ProviderSite.StartAsync();
        site.Provider.SendsNewIdTokens = false;
        var ann = Ann("Harpo.Admin");
        if (saysEnough)
        {
            ann.More["roles"] = "Harpo.Admin";
        }
        await site.SignInAsync(ann);

        await site.SweepAsync(Due);

        var session = Assert.Single(await site.SessionsAsync());
        Assert.Equal(saysEnough, session.EncryptedRefreshToken.Length > 0);
        Assert.Equal(saysEnough ? 1 : 0, site.Provider.RefreshTokens.Count);
        if (saysEnough)
        {
            ann.More["roles"] = "Other";
            await site.SweepAsync(Due);
            Assert.Empty(await site.SessionsAsync());
        }
    }

    [Fact]
    public async Task Signing_out_makes_the_token_worthless_and_does_not_wait_for_the_provider()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());
        var token = Assert.Single(site.Provider.RefreshTokens).Key;

        Assert.True(await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id));
        Assert.Empty(site.Provider.Revoked);
        await site.SweepAsync(TimeSpan.Zero);

        Assert.Equal([token], site.Provider.Revoked);
    }

    [Fact]
    public async Task Whoever_signs_out_and_in_again_stays_signed_in()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(Ann());
        await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id);
        site.NewBrowser();
        await site.SignInAsync(Ann());

        await site.SweepAsync(TimeSpan.Zero);

        Assert.Empty(site.Provider.Revoked); // Keycloak would take it to mean both
        await site.Local.Sessions.EndAsync(Assert.Single(await site.SessionsAsync()).Id);
        await site.SweepAsync(TimeSpan.Zero);
        Assert.Single(site.Provider.Revoked);
    }

    // ---- one name, one way in ----

    [Fact]
    public async Task A_session_ends_when_its_link_is_removed_or_may_be_somebody_elses()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));
        site.NewBrowser();
        await site.SignInAsync(new Someone("2", "bob"));
        site.NewBrowser();
        await site.SignInAsync(new Someone("3", "cat"));

        await using (var db = site.Local.Site.Db.CreateDbContext()) // as another site's rows arrive
        {
            db.SignInLinkStates.Add(new SignInLinkState { Id = SignInLink.IdFor(FakeProvider.Issuer, "1", "ann"), IsRemoved = true });
            db.SignInLinks.Add(new SignInLink { Id = Guid.NewGuid(), Provider = FakeProvider.Issuer, Subject = "9", Username = "bob" });
            await db.SaveChangesAsync();
        }
        await site.Local.Sessions.EndOutdatedAsync();

        Assert.Equal("cat", Assert.Single(await site.SessionsAsync()).Username);
        Assert.Equal([("ann", EndedSessions.LinkRemoved), ("bob", EndedSessions.LinkBlocked)], site.Local.Sessions.TakeEnded().Select(e => (e.Username, e.Reason)).Order());
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("checked membership")]
    [InlineData("codes")]
    public async Task Somebody_signed_in_does_not_see_what_a_sync_brings_of_another_person_with_the_name(string what)
    {
        using var directorySite = new LocalSite("ad", localAccounts: false, directory: new FakeDirectory()); // where no one has a link
        var ann = TestSite.User("ann");
        var root = TestSite.User("root", siteAdmin: true);
        var group = await directorySite.Site.Groups.CreateGroupAsync(root, "Ops", "");
        switch (what)
        {
            case "vault":
                var vault = await directorySite.Site.Groups.EnsurePersonalVaultAsync(ann);
                await directorySite.Site.Vault.CreateEntryAsync(ann, vault.Id, "bank", "", "", "", "", "of the other ann");
                break;
            default:
                await using (var db = directorySite.Site.Db.CreateDbContext())
                {
                    if (what == "codes")
                    {
                        db.SecondFactors.Add(new SecondFactor { Id = Guid.NewGuid(), Username = "ann", EncryptedSecret = directorySite.Site.Crypto.Encrypt("x") });
                    }
                    else
                    {
                        db.GroupMembers.Add(new GroupMember { Id = Guid.NewGuid(), GroupId = group.Id, Username = "ann", AddedBy = "root", Verified = true, CreatedAtUtc = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc) });
                    }
                    await db.SaveChangesAsync();
                }
                break;
        }
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));
        site.NewBrowser();
        await site.SignInAsync(new Someone("2", "bob"));
        var bob = (await site.SessionsAsync()).Single(s => s.Username == "bob").Id;
        using var peer = new PeerSite(directorySite.Site);
        var tracker = new Harpo.Replication.ReplicationStatusTracker();
        using var service = new Harpo.Replication.ReplicationBackgroundService(site.Local.Site.Engine,
            Options.Create(new Harpo.Replication.ReplicationOptions { Key = "k", IntervalSeconds = 3600, Peers = { new() { Name = "ad", Url = "http://ad" } } }),
            tracker, peer, site.Local.Sessions, NullLogger<Harpo.Replication.ReplicationBackgroundService>.Instance);

        await service.StartAsync(CancellationToken.None);
        // Not by looking at the sessions: a test site has a single connection, which the service is using.
        for (var deadline = DateTime.UtcNow.AddSeconds(30); tracker.All is [{ LastSuccessUtc: null, LastError: null }] or [] && DateTime.UtcNow < deadline;)
        {
            await Task.Delay(20);
        }
        await service.StopAsync(CancellationToken.None);
        Assert.Null(Assert.Single(tracker.All).LastError);
        Assert.NotNull(tracker.All[0].LastSuccessUtc);

        Assert.Equal(bob, Assert.Single(await site.SessionsAsync()).Id);
        Assert.Equal(("ann", EndedSessions.LinkBlocked), Assert.Single(site.Local.Sessions.TakeEnded()) is var ended ? (ended.Username, ended.Reason) : default);
    }

    [Fact]
    public async Task What_the_site_knows_by_itself_does_not_wait_for_a_provider_that_is_slow()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));
        var asked = new TaskCompletionSource();
        var answer = new TaskCompletionSource<ProviderAnswer>();
        var slow = new SlowProvider(ProviderSite.NewSettings().SettingsStamp, asked, answer.Task);
        var sessions = new SessionService(site.Local.Site.Db, new NoPasswords(), site.Local.Methods, Options.Create(site.Local.Site.SessionOptions),
            site.Local.Site.Time, NullLogger<SessionService>.Instance, slow);
        site.Local.Site.Time.Advance(Due);

        var recheck = sessions.RevalidateDueAsync();
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await using (var db = site.Local.Site.Db.CreateDbContext())
        {
            await db.SignInLinks.ExecuteDeleteAsync(); // as if a sync had brought that it is not good any more
        }
        Assert.Equal(1, await sessions.EndOutdatedAsync()); // while the other is still waiting

        Assert.Empty(await site.SessionsAsync());
        answer.SetResult(new ProviderAnswer(DirectoryAccountStatus.Active, EncryptedRefreshToken: "new"));
        await recheck;
        Assert.Empty(await site.SessionsAsync());
    }

    private sealed class SlowProvider(string stamp, TaskCompletionSource asked, Task<ProviderAnswer> answer) : IProviderSessions
    {
        public string SettingsStamp => stamp;
        public Task<bool> RevokeAsync(string encryptedRefreshToken) => Task.FromResult(true);
        public Task<ProviderAnswer> RecheckAsync(SignInLink link, string encryptedRefreshToken)
        {
            asked.TrySetResult();
            return answer;
        }
    }

    /// <summary>A site as the other one's replication sees it.</summary>
    private sealed class PeerSite(TestSite site) : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => new(HttpStatusCode.OK)
        {
            Content = System.Net.Http.Json.JsonContent.Create(
                await site.Engine.BuildResponseAsync((await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync<Harpo.Replication.PullRequest>(request.Content!, cancellationToken))!)),
        };
    }

    [Fact]
    public async Task No_session_opens_with_a_link_that_was_removed_a_moment_ago()
    {
        await using var site = await ProviderSite.StartAsync();
        var link = await site.Links.ResolveAsync(new ProviderPerson(FakeProvider.Issuer, "1", "ann", ""));
        await site.Links.RemoveAsync(Root, link.LinkId);

        var refused = await Assert.ThrowsAsync<SessionRefusedException>(() => site.Local.Sessions.CreateAsync(new AuthResult("ann", "Ann", false, LinkId: link.LinkId)));

        Assert.Equal(EndedSessions.LinkRemoved, refused.Reason);
    }

    [Fact]
    public async Task Nobody_from_the_directory_gets_in_under_a_name_with_a_link_and_whoever_is_in_is_signed_out()
    {
        using var site = new TestSite("branch"); // where people have passwords
        var bob = await site.SignInAsync("bob");
        var carol = await site.SignInAsync("carol");
        await using (var db = site.Db.CreateDbContext())
        {
            db.SignInLinks.Add(new SignInLink { Id = Guid.NewGuid(), Provider = FakeProvider.Issuer, Subject = "1", Username = "bob" });
            await db.SaveChangesAsync();
        }

        await site.Sessions.EndOutdatedAsync();

        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Groups.EnsurePersonalVaultAsync(bob));
        await site.Groups.EnsurePersonalVaultAsync(carol);
        Assert.Equal(EndedSessions.NameLinked, (await Assert.ThrowsAsync<SessionRefusedException>(() => site.SignInAsync("bob"))).Reason);
        Assert.Equal(("bob", EndedSessions.NameLinked), Assert.Single(site.Sessions.TakeEnded()) is var ended ? (ended.Username, ended.Reason) : default);
    }

    [Fact]
    public async Task Somebody_from_the_directory_never_gets_a_vault_of_the_persons_with_the_link()
    {
        using var site = new TestSite("branch");
        var bob = await site.SignInAsync("bob");
        var linked = TestSite.User("bob") with { LinkId = SignInLink.IdFor(FakeProvider.Issuer, "1", "bob") };
        await using (var db = site.Db.CreateDbContext())
        {
            db.SignInLinks.Add(new SignInLink { Id = linked.LinkId.Value, Provider = FakeProvider.Issuer, Subject = "1", Username = "bob" });
            await db.SaveChangesAsync();
        }

        var his = await site.Groups.EnsurePersonalVaultAsync(bob); // still signed in, until the next sweep

        using var other = new TestSite("hq");
        Assert.NotEqual((await other.Groups.EnsurePersonalVaultAsync(linked)).Id, his.Id);
        Assert.Equal((await other.Groups.EnsurePersonalVaultAsync(TestSite.User("bob") with { Username = "bob" })).OwnerUsername, his.OwnerUsername);
    }

    [Fact]
    public async Task A_cookie_does_for_the_link_it_was_made_for_and_no_other()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));
        var session = Assert.Single(await site.SessionsAsync());
        var ann = new UserContext("ann", "Ann", false) { SessionId = session.Id, LinkId = session.LinkId };

        await site.Local.Sessions.RequireLiveAsync(ann);
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Local.Sessions.RequireLiveAsync(ann with { LinkId = null }));
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => site.Local.Sessions.RequireLiveAsync(ann with { LinkId = Guid.NewGuid() }));
    }

    [Fact]
    public async Task Sessions_end_when_the_site_stops_using_the_provider_or_starts_to()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));

        Assert.Equal(0, await site.Local.Sessions.EndOutdatedAsync());
        Assert.Equal(1, await site.Local.SessionsWith(new NoPasswords(), new SignInMethods(true, false)).EndOutdatedAsync());

        using var before = new TestSite("old"); // people from the directory
        await before.SignInAsync("bob");
        var after = new SessionService(before.Db, new NoPasswords(), new SignInMethods(false, false, Provider: true), Options.Create(before.SessionOptions),
            before.Time, NullLogger<SessionService>.Instance);
        Assert.Equal(1, await after.EndOutdatedAsync());
        Assert.Equal(EndedSessions.MethodOff, Assert.Single(after.TakeEnded()).Reason);
    }

    [Fact]
    public async Task A_local_account_beside_the_provider_works_as_everywhere_and_never_for_a_name_with_a_link()
    {
        await using var site = await ProviderSite.StartAsync(localAccounts: true);
        await site.SignInAsync(new Someone("1", "ann") { Token = { ["roles"] = "Harpo.Admin" } });
        var session = Assert.Single(await site.SessionsAsync());
        var ann = new UserContext("ann", "Ann", true) { SessionId = session.Id, LinkId = session.LinkId };

        await site.Local.AddAsync(ann, "emergency");
        await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.AddAsync(ann, "ann"));

        Assert.NotNull(await site.Local.TrySignInAsync("emergency"));
        Assert.Null(await site.Local.TrySignInAsync("ann"));
        Assert.Equal("/login/first?ReturnUrl=%2Fgroups", await NewcomerAsync("emergency")); // may prove that it is theirs

        Task<string> NewcomerAsync(string name)
        {
            site.NewBrowser();
            return site.SignInAsync(new Someone("5", name));
        }
    }

    [Fact]
    public async Task Whoever_signs_in_with_the_provider_cannot_block_themselves_with_one_time_codes()
    {
        await using var site = await ProviderSite.StartAsync();
        await site.SignInAsync(new Someone("1", "ann"));
        var session = Assert.Single(await site.SessionsAsync());
        var ann = new UserContext("ann", "Ann", false) { SessionId = session.Id, LinkId = session.LinkId };
        site.Local.Codes.BeginSetup(ann);

        var refused = await Assert.ThrowsAsync<VaultValidationException>(() => site.Local.Codes.ConfirmSetupAsync(ann, "123456", "password", null));

        Assert.Contains("single sign-on", refused.Message);
    }

    [Fact]
    public async Task Refresh_tokens_move_to_a_new_master_key()
    {
        var path = Path.Combine(Path.GetTempPath(), $"harpo-provider-{Guid.NewGuid():N}.db");
        try
        {
            string old;
            using (var before = new TestSite("hq", databasePath: path))
            {
                old = before.Crypto.Encrypt("the token");
                await before.Groups.EnsurePersonalVaultAsync(TestSite.User("ann"));
                await using var db = before.Db.CreateDbContext();
                db.SiteSettings.Add(new SiteSetting { Id = KeyRotation.CanaryId, Value = before.Crypto.Encrypt(KeyRotation.CanaryPlaintext) });
                db.UserSessions.Add(new UserSession { Id = "s", Username = "ann", LinkId = Guid.NewGuid(), EncryptedRefreshToken = old });
                await db.SaveChangesAsync();
            }

            using var after = new TestSite("hq", masterKey: "another key", previousMasterKeys: [TestSite.MasterKey], databasePath: path);
            await KeyRotation.EnsureMasterKeyStateAsync(after.Db, after.Crypto, after.Audit, NullLogger.Instance);

            using var alone = new TestSite("x", masterKey: "another key");
            await using var changed = after.Db.CreateDbContext();
            Assert.Equal("the token", alone.Crypto.Decrypt((await changed.UserSessions.SingleAsync()).EncryptedRefreshToken));
        }
        finally
        {
            foreach (var file in new[] { path, path + "-wal", path + "-shm" })
            {
                File.Delete(file);
            }
        }
    }
}
