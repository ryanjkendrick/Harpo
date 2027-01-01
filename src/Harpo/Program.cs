using System.Security.Claims;
using Harpo;
using Harpo.Backups;
using Harpo.Components;
using Harpo.Data;
using Harpo.Extension;
using Harpo.Import;
using Harpo.Offline;
using Harpo.Replication;
using Harpo.Security;
using Harpo.Services;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

// We ship the SQLCipher build of SQLite (optional full-file encryption via
// Harpo:DatabaseKey); with the Sqlite.Core packages the provider must be
// initialized explicitly before any database use.
SQLitePCL.Batteries_V2.Init();

var (command, settingArguments) = BackupCommands.Split(args);
var builder = WebApplication.CreateBuilder(settingArguments);

// Any config value may be supplied via a file (Docker/K8s secrets):
// <Key>__File=/run/secrets/... — see FileConfigurationSecrets.
FileConfigurationSecrets.ApplyFileIndirection(builder.Configuration);

// "restore", "check" and "backups" do their work and end, instead of starting the site.
if (command is not null)
{
    return await BackupCommands.RunAsync(command, builder.Configuration, Console.Out, Console.Error);
}

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddCascadingAuthenticationState();

// ---- Options ----
builder.Services.Configure<SiteOptions>(builder.Configuration.GetSection("Harpo"));
builder.Services.Configure<Harpo.Offline.OfflineOptions>(builder.Configuration.GetSection("Harpo:Offline"));
builder.Services.Configure<ExtensionOptions>(builder.Configuration.GetSection("Harpo:Extension"));
builder.Services.Configure<Harpo.Import.ExportOptions>(builder.Configuration.GetSection("Harpo:Export"));
builder.Services.Configure<AuditOptions>(builder.Configuration.GetSection("Harpo:Audit"));
builder.Services.Configure<HealthOptions>(builder.Configuration.GetSection("Harpo:Health"));
builder.Services.Configure<IconOptions>(builder.Configuration.GetSection("Harpo:Icons"));
builder.Services.Configure<ReplicationOptions>(builder.Configuration.GetSection("Replication"));
builder.Services.Configure<LdapOptions>(builder.Configuration.GetSection("Auth:Ldap"));
builder.Services.Configure<DevAuthOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.Configure<AuthSessionOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.Configure<LocalPasswordOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.Configure<RecoveryOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.Configure<LoginThrottleOptions>(builder.Configuration.GetSection("Auth:Lockout"));

// ---- Data ----
var rawConnectionString = builder.Configuration.GetConnectionString("Harpo") ?? "Data Source=harpo.db";
var dbEncryption = DbEncryptionOptions.FromConfiguration(builder.Configuration);
var connectionString = DbEncryption.ApplyKey(rawConnectionString, dbEncryption);
builder.Services.AddSingleton<DbEncryptionStatus>();
builder.Services.AddDbContextFactory<HarpoDbContext>(options => options.UseSqlite(connectionString));
builder.Services.AddSingleton(TimeProvider.System);

// ---- Domain services ----
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<CryptoService>();
builder.Services.AddSingleton<AuditService>();
builder.Services.AddHostedService<AuditRetentionService>();
builder.Services.AddSingleton<SignInAudit>();
builder.Services.AddSingleton<GroupService>();
builder.Services.AddSingleton<VaultService>();
builder.Services.AddSingleton<HealthService>();
builder.Services.AddSingleton<RotationService>();
builder.Services.AddSingleton<IconService>();
builder.Services.AddSingleton<DatabaseScrubber>();
builder.Services.AddHostedService<PurgeScrubService>();
builder.Services.AddSingleton<PurgeService>();
builder.Services.AddSingleton(BackupSettings.FromConfiguration(builder.Configuration, rawConnectionString, dbEncryption));
builder.Services.AddSingleton<BackupService>();
builder.Services.AddHostedService<BackupScheduler>();
builder.Services.AddSingleton<BackupAdministration>();
builder.Services.AddSingleton<Harpo.Offline.OfflineSnapshotThrottle>();
builder.Services.AddSingleton<Harpo.Import.ExportThrottle>();
builder.Services.AddSingleton<Harpo.Import.AllGroupsExportThrottle>();

// ---- Authentication: local accounts, an LDAP bind against Active Directory, an OpenID Connect provider, or dev users for local testing ----
var signInMethods = SignInMethods.Resolve(builder.Configuration);
var devAuth = signInMethods.Development;
builder.Services.AddSingleton(signInMethods);
builder.Services.AddSingleton<LocalPasswords>();
builder.Services.AddSingleton<AccountService>();
builder.Services.AddSingleton<SignInLinkService>();
builder.Services.AddSingleton<SetupService>();
builder.Services.AddHostedService<SetupCodeLogger>();
builder.Services.AddSignInMethods(signInMethods);
builder.Services.AddSingleton<LoginThrottle>();
builder.Services.AddSingleton<SignInService>();
var secondFactor = SecondFactorService.Resolve(builder.Configuration);
builder.Services.AddSingleton(sp => ActivatorUtilities.CreateInstance<SecondFactorService>(sp, secondFactor));

// ---- Sessions: a server-side record behind every cookie (see SessionService) ----
builder.Services.AddSingleton<SessionService>();
builder.Services.AddHostedService<SessionMaintenanceService>();
builder.Services.AddSingleton<ExtensionService>();
builder.Services.AddExtensionAccess();
// Open pages re-check their session every 30 s and fall back to the sign-in page once it ends.
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Authorization.AuthenticationStateProvider,
    SessionAuthenticationStateProvider>();
builder.Services.AddScoped<CircuitConnection>();
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler>(
    services => services.GetRequiredService<CircuitConnection>());

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = ".harpo.auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.LoginPath = "/login";
        options.AccessDeniedPath = "/denied";
        // A cookie is only as good as its server-side session: signed out,
        // expired, disabled in the directory, or issued before sessions
        // existed (no session claim) — refused, and cleared from the browser.
        options.Events.OnValidatePrincipal = async context =>
        {
            var sessions = context.HttpContext.RequestServices.GetRequiredService<SessionService>();
            var sessionId = context.Principal?.FindFirstValue(HarpoClaims.SessionId);
            if (!await sessions.IsLiveAsync(sessionId, touch: SessionService.IsActivity(context.Request.Path), context.HttpContext.RequestAborted))
            {
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        };
        options.Events.OnSigningIn = BrowserSession.EndEarlierAsync;
    });
// Cookie lifetime follows the session's (Auth:SessionHours, Auth:SlidingExpiration).
builder.Services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
    .Configure<SessionService>((options, sessions) =>
    {
        options.ExpireTimeSpan = sessions.Lifetime;
        options.SlidingExpiration = sessions.SlidingExpiration;
    });
var provider = OidcOptions.Read(builder.Configuration, signInMethods.ProviderWithDirectory);
if (signInMethods.Provider)
{
    if (provider.Problems() is { Count: > 0 } problems)
    {
        throw new InvalidOperationException("Signing in with OpenID Connect is not set up right:\n  " + string.Join("\n  ", problems));
    }
    ProviderSignIn.Add(builder.Services, provider);
}
builder.Services.AddSingleton(provider);
builder.Services.AddAuthorization();

// Who may hold an interactive connection open, and how many (see InteractiveConnections).
builder.Services.AddInteractiveConnectionLimits(
    builder.Configuration.GetSection("Harpo:Connections").Get<ConnectionLimitOptions>() ?? new ConnectionLimitOptions());

// Cookie/antiforgery keys must survive container restarts.
var keysPath = builder.Configuration["Harpo:DataProtectionKeysPath"];
if (!string.IsNullOrWhiteSpace(keysPath))
{
    Directory.CreateDirectory(keysPath);
    builder.Services.AddDataProtection()
        .SetApplicationName("Harpo")
        .PersistKeysToFileSystem(new DirectoryInfo(keysPath));
    // Encrypt the persisted key ring with the master key: the keys/ directory
    // lives in /data but is NOT covered by SQLCipher, so a stolen volume could
    // otherwise be used to forge an auth cookie. See MasterKeyXmlEncryptor.
    builder.Services.AddOptions<KeyManagementOptions>()
        .Configure<CryptoService>((options, crypto) => options.XmlEncryptor = new MasterKeyXmlEncryptor(crypto));
}

// ---- Cross-site replication ----
builder.Services.AddHttpClient("harpo-replication", client => client.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddSingleton<ReplicationEngine>();
builder.Services.AddSingleton<ReplicationStatusTracker>();
builder.Services.AddHostedService<ReplicationBackgroundService>();

var app = builder.Build();

// Fail fast on bad configuration (missing master key, missing LDAP server, ...).
_ = app.Services.GetRequiredService<CryptoService>();
_ = app.Services.GetRequiredService<OldPasswords>(); // whatever checks passwords, also if the sign-in page does not use it
if (devAuth)
{
    app.Logger.LogWarning(
        "AUTH IS IN DEVELOPMENT MODE — users come from Auth:DevUsers in configuration. " +
        "Never use this outside local testing; set Auth:Mode to Local for accounts kept in Harpo, to Ldap for Active Directory, or to Oidc for single sign-on.");
}

// Before anything touches the database file, and held until the process ends.
using var databaseLock = await DbFileLock.AcquireAsync(rawConnectionString, app.Logger);

BackupRestore.UndoInterrupted(DbEncryption.FilePath(rawConnectionString), app.Logger);

// Encrypt / rekey / decrypt the database file to match configuration, then init.
await DbEncryption.EnsureEncryptionStateAsync(rawConnectionString, dbEncryption, app.Logger);
await app.Services.GetRequiredService<BackupService>().BeforeUpgradeAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>());
await DbInitializer.InitializeAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>(), connectionString, app.Logger);
await DbEncryption.ReportStateAsync(
    rawConnectionString, dbEncryption, app.Services.GetRequiredService<DbEncryptionStatus>(), app.Logger);
await Harpo.Replication.OwnRows.PrepareAsync(app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>());
await Harpo.Replication.UpgradeResync.EnsureAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>(), app.Logger);

// Validate the master key against the stored data (fail fast on a wrong key),
// and re-encrypt local data when a key rotation is in progress.
await KeyRotation.EnsureMasterKeyStateAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>(),
    app.Services.GetRequiredService<CryptoService>(),
    app.Services.GetRequiredService<AuditService>(),
    app.Logger);

await RestoreRecord.RecordAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>(), app.Services.GetRequiredService<AuditService>(), app.Logger);

// Finish any purge this site received but could not carry out yet (while on an
// earlier version), and remove from the file what an interrupted purge left.
await Purging.FinishAsync(
    app.Services.GetRequiredService<IDbContextFactory<HarpoDbContext>>(),
    app.Services.GetRequiredService<DatabaseScrubber>(),
    app.Logger);

// Before the first request: how people sign in may have been changed since the last start.
await app.Services.GetRequiredService<SessionService>().EndOutdatedAsync();
await app.Services.GetRequiredService<ExtensionService>().StartAsync();
if (await app.Services.GetRequiredService<SignInLinkService>().CountCutOffAsync() is > 0 and var cutOff)
{
    app.Logger.LogWarning(
        "{Count} people sign in with single sign-on, which is not set up at this site. They cannot sign in here, with a password either. " +
        "Set Auth:Oidc as before or as at the other sites, or remove their links: Administration, Single sign-on.", cutOff);
}

if (secondFactor == SecondFactorPolicy.Off
    && await app.Services.GetRequiredService<SecondFactorService>().CountAsync() is > 0 and var ignored)
{
    app.Logger.LogWarning(
        "Auth:SecondFactor is Off: {Count} people have one-time codes, but their password alone lets them in on this site.", ignored);
}

// Server-level icon catalogue: import whatever the admin mounted into the icons folder.
await app.Services.GetRequiredService<IconService>().ImportFromDirectoryAsync();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

// After the two re-executing handlers above, so error and not-found pages get the headers too.
app.UseSecurityHeaders();
app.UseSignInAfterEndedSession();

app.UseCors(); // only what the browser extension asks says that others may read it
app.UseAuthentication();
app.UseAuthorization();
app.UseInteractiveConnectionLimits();
app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode(options =>
    {
        // Blazor would add "frame-ancestors 'self'" of its own to these pages.
        // The whole policy, framing included, is set once for every response by
        // UseSecurityHeaders; a second, weaker one here would only confuse.
        options.ContentSecurityFrameAncestorsPolicy = null;
    });

if (signInMethods.Provider)
{
    app.MapProviderSignIn(provider);
}
app.MapReplicationEndpoints();
app.MapOfflineEndpoints();
app.MapExtensionEndpoints();
app.MapExportEndpoints();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

// For monitoring, and not part of the above: Docker would call a site unhealthy that works. Anybody may ask, so it
// says nothing more, and only what is known already: the folder is not looked into.
app.MapGet("/healthz/backup", (BackupService backups, HttpContext http) =>
{
    http.Response.Headers.CacheControl = "no-store";
    return backups.Status.IsWell ? Results.Ok(new { status = "ok" })
        : Results.Json(new { status = "failing" }, statusCode: StatusCodes.Status503ServiceUnavailable);
}).AllowAnonymous();

// Catalogue icons. Immutable per id, so clients may cache hard. The headers
// neuter scripted SVGs even when the URL is opened directly.
app.MapGet("/api/icons/{id:guid}", async (Guid id, IconService icons, HttpContext http, CancellationToken ct) =>
{
    var icon = await icons.GetDataAsync(id, ct);
    if (icon is null)
    {
        return Results.NotFound();
    }
    http.Response.Headers.ContentSecurityPolicy = "sandbox; default-src 'none'";
    http.Response.Headers.XContentTypeOptions = "nosniff";
    http.Response.Headers.CacheControl = "private, max-age=86400, immutable";
    return Results.File(icon.Value.Data, icon.Value.ContentType);
}).RequireAuthorization();

app.MapPost("/logout", async (HttpContext context, IAntiforgery antiforgery, SessionService sessions, SignInAudit signIns, IOptionsMonitor<CookieAuthenticationOptions> cookies) =>
{
    var user = context.User;
    if (user.Identity?.IsAuthenticated == true)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(context);
        }
        catch (AntiforgeryValidationException)
        {
            return Results.BadRequest();
        }
    }
    else
    {
        // From a page left open for longer than its cookie lasts. The page's token is made for whoever the cookie names, so
        // it cannot be checked any more. The session may still be there, kept going by the extension.
        if (BrowserSession.Find(context, cookies.Get(CookieAuthenticationDefaults.AuthenticationScheme)) is not { } earlier)
        {
            // Browsers leave the cookie out when another website sends somebody here (SameSite). Nothing may happen then, and
            // above all the cookie must stay: without it nobody could end the session it belongs to, or the extension's connection.
            return Results.LocalRedirect("/login");
        }
        user = earlier;
    }
    // Ending the session, not just deleting this browser's cookie, is what signs
    // out every other tab and every page still open on it.
    if (await sessions.EndAsync(user.FindFirstValue(HarpoClaims.SessionId))
        && user.Identity?.Name is { Length: > 0 } username)
    {
        await signIns.SignedOutAsync(username);
    }
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    // Someone from a provider is still signed in there, so that page offers to end that too.
    return Results.LocalRedirect(user.HasClaim(c => c.Type == HarpoClaims.LinkId) ? "/login?SignedOut=true" : "/login");
}).AllowAnonymous();

app.Run();
return 0;
