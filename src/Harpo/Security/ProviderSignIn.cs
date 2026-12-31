using Harpo.Components.Pages;
using Harpo.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Harpo.Security;

/// <summary>
/// Signing in through an OpenID Connect provider. ASP.NET Core's handler does the protocol:
/// it sends the browser there, exchanges the code that comes back, and checks the token.
/// What follows is <see cref="ProviderSignInService"/>.
/// </summary>
public static class ProviderSignIn
{
    public const string Scheme = "provider";
    public const string StartPath = "/login/provider";

    // What the provider said, from one step of the handler to the next.
    private static readonly object ClaimsKey = new(), IssuerKey = new(), VisitKey = new();

    public static void Add(IServiceCollection services, OidcOptions provider)
    {
        services.AddSingleton<ProviderClient>();
        services.AddSingleton<IProviderSessions>(sp => sp.GetRequiredService<ProviderClient>());
        services.AddSingleton<ProviderSignInService>();
        services.AddSingleton<FirstSignInService>();
        services.AddHostedService<ProviderStartupCheck>();
        services.AddAuthentication().AddOpenIdConnect(Scheme, options => Configure(options, provider));
    }

    internal static void Configure(OpenIdConnectOptions options, OidcOptions provider)
    {
        options.Authority = provider.Authority;
        options.RequireHttpsMetadata = !new Uri(provider.Authority).IsLoopback;
        options.ClientId = provider.ClientId;
        options.ClientSecret = provider.ClientSecret;
        options.CallbackPath = OidcOptions.CallbackPath;
        options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.Scope.Clear();
        foreach (var scope in provider.ScopeList)
        {
            options.Scope.Add(scope);
        }

        // The answer comes back in the address. A posted one would need cookies that browsers send along from other sites.
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = OpenIdConnectResponseMode.Query;
        foreach (var cookie in new[] { options.CorrelationCookie, options.NonceCookie })
        {
            cookie.SameSite = SameSiteMode.Lax;
            cookie.SecurePolicy = provider.PublicUrl.StartsWith("https:", StringComparison.OrdinalIgnoreCase) ? CookieSecurePolicy.Always : CookieSecurePolicy.None;
        }

        // Claims as the provider names them, and all of them: see ProviderClaims.
        options.MapInboundClaims = false;
        options.ClaimActions.Clear();
        options.GetClaimsFromUserInfoEndpoint = true;
        options.SaveTokens = true; // for the refresh token; they go no further than TicketReceived
        options.BackchannelTimeout = TimeSpan.FromSeconds(10);
        options.DisableTelemetry = true;

        // Signing out at the provider does not sign out here: another site could use these addresses to do it.
        options.RemoteSignOutPath = default;
        options.SignedOutCallbackPath = default;

        options.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = async context =>
            {
                context.ProtocolMessage.RedirectUri = provider.PublicUrl + OidcOptions.CallbackPath;
                if (provider.Scopes.Length == 0 && !provider.WithDirectory
                    && NeedsOfflineAccess(await context.Options.ConfigurationManager!.GetConfigurationAsync(context.HttpContext.RequestAborted)))
                {
                    context.ProtocolMessage.Scope += " offline_access";
                }
            },
            OnMessageReceived = context =>
            {
                var http = context.HttpContext;
                var visit = http.RequestServices.GetRequiredService<SessionService>().ProviderSignIns.Returned();
                http.Items[VisitKey] = visit; // over before the answer is sent, see Done
                http.Response.RegisterForDispose(visit); // or, whatever goes wrong, with the request
                return Task.CompletedTask;
            },
            OnTokenValidated = context =>
            {
                context.HttpContext.Items[ClaimsKey] = new ProviderClaims().Add(context.Principal!.Claims);
                context.HttpContext.Items[IssuerKey] = context.SecurityToken.Issuer;
                return Task.CompletedTask;
            },
            OnUserInformationReceived = context =>
            {
                (context.HttpContext.Items[ClaimsKey] as ProviderClaims)!.Add(context.User.RootElement);
                return Task.CompletedTask;
            },
            OnTicketReceived = async context =>
            {
                var http = context.HttpContext;
                var outcome = await http.RequestServices.GetRequiredService<ProviderSignInService>().SignInAsync(
                    (string)http.Items[IssuerKey]!, (ProviderClaims)http.Items[ClaimsKey]!, context.Properties!.GetTokenValue("refresh_token"));
                if (outcome.Principal is { } principal)
                {
                    // Only this principal goes into the cookie: no claim and no token of the provider's.
                    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, new AuthenticationProperties { IsPersistent = false });
                    http.Response.Redirect(Login.SafeReturnUrl(context.ReturnUri));
                }
                else if (outcome.Pending is { } pending)
                {
                    Components.Pages.FirstTime.Remember(http, pending);
                    http.Response.Redirect("/login/first" + (Login.SafeReturnUrl(context.ReturnUri) is var target && target == "/" ? "" : $"?ReturnUrl={Uri.EscapeDataString(target)}"));
                }
                else
                {
                    http.Response.Redirect(ProblemUrl(outcome.Problem));
                }
                Done(context.HttpContext);
                context.HandleResponse();
            },
            OnAccessDenied = context =>
            {
                Logger(context.HttpContext).LogInformation("The provider did not let somebody in, or they turned back there");
                context.Response.Redirect(ProblemUrl(ProviderProblem.Refused));
                Done(context.HttpContext);
                context.HandleResponse();
                return Task.CompletedTask;
            },
            OnRemoteFailure = context =>
            {
                var problem = ProblemOf(context.Failure);
                var reason = ProviderClient.Explain(context.Failure);
                Logger(context.HttpContext).Log(problem == ProviderProblem.Expired ? LogLevel.Information : LogLevel.Error,
                    "A sign-in through the provider failed: {Error}{Hint}", reason, Hint(provider, reason));
                context.Response.Redirect(ProblemUrl(problem));
                Done(context.HttpContext);
                context.HandleResponse();
                return Task.CompletedTask;
            },
        };
    }

    /// <summary>They are in, or not. Nobody who has the answer should count as still on the way.</summary>
    private static void Done(HttpContext http) => (http.Items[VisitKey] as IDisposable)?.Dispose();

    public static void MapProviderSignIn(this WebApplication app, OidcOptions provider) =>
        app.MapGet(StartPath, async (HttpContext http, SessionService sessions, string? returnUrl) =>
        {
            var target = Login.SafeReturnUrl(returnUrl);
            if (http.User.Identity?.IsAuthenticated == true)
            {
                http.Response.Redirect(target);
                return;
            }
            try
            {
                await http.ChallengeAsync(Scheme, new AuthenticationProperties { RedirectUri = target });
                sessions.ProviderSignIns.Started();
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !http.RequestAborted.IsCancellationRequested)
            {
                var reason = ProviderClient.Explain(ex);
                Logger(http).LogError("Nobody can sign in through the provider: {Error}{Hint}", reason, Hint(provider, reason));
                http.Response.Headers.SetCookie = default; // those for the way back, which nobody goes
                // Some are asked beforehand, and may answer that Harpo's settings are not right.
                http.Response.Redirect(ProblemUrl(ex is OpenIdConnectProtocolException ? ProviderProblem.Failed : ProviderProblem.Unreachable));
            }
        }).AllowAnonymous();

    /// <summary>
    /// Whether a refresh token has to be asked for. Keycloak sends one anyway, bound to the person's
    /// session there. Asked for this scope, it forgets that session at once, so the next application
    /// wants the password again; and it can forbid the scope, and then nobody gets in.
    /// </summary>
    private static bool NeedsOfflineAccess(OpenIdConnectConfiguration configuration) =>
        configuration.ScopesSupported.Contains("offline_access")
        && configuration.TokenEndpoint?.Contains("/protocol/openid-connect/", StringComparison.Ordinal) != true;

    private static string ProblemUrl(ProviderProblem problem) => $"/login?Problem={problem}";

    private static ProviderProblem ProblemOf(Exception? failure) =>
        ProviderClient.IsUnreachable(failure) ? ProviderProblem.Unreachable
        // The handler has no other way of saying it: the cookies of this sign-in are gone, or its state is not one of ours.
        : failure is AuthenticationFailureException { InnerException: null } && failure.Data.Count == 0
            && (failure.Message.Contains("Correlation", StringComparison.OrdinalIgnoreCase) || failure.Message.Contains("state", StringComparison.OrdinalIgnoreCase))
            ? ProviderProblem.Expired
        : ProviderProblem.Failed;

    /// <summary>Harpo asks for this scope by itself, so nobody would know where it comes from.</summary>
    private static string Hint(OidcOptions provider, string reason) =>
        provider.Scopes.Length == 0 && (reason.Contains("offline", StringComparison.OrdinalIgnoreCase) || reason.Contains("invalid_scope"))
            ? " The provider may not allow 'offline_access' for Harpo. Allow it there, or set Auth:Oidc:Scopes to 'openid profile email'." : "";

    private static ILogger Logger(HttpContext http) => http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ProviderSignIn));
}

/// <summary>Says in the log, once the site has started, if signing in through the provider will not work, or not as expected.</summary>
public sealed class ProviderStartupCheck(
    OidcOptions provider, SignInMethods methods, SecondFactorService codes,
    Microsoft.Extensions.Options.IOptionsMonitor<OpenIdConnectOptions> handler, ILogger<ProviderStartupCheck> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("People sign in through {Authority}. The address to register there is {Callback}",
            provider.Authority, provider.PublicUrl + OidcOptions.CallbackPath);
        string[] admins =
        [
            .. provider.AdminClaim.Length > 0 && !provider.WithDirectory ? new[] { $"those whose claim '{provider.AdminClaim}' has '{provider.AdminValue}'" } : [],
            .. provider.AdminList.Count > 0 ? new[] { string.Join(", ", provider.AdminList) } : [],
        ];
        if (provider.WithDirectory)
        {
            logger.LogInformation("Active Directory says who they are, who is disabled and who is a site administrator. Everybody gives their Active Directory password once");
            if (provider.Unused.Count > 0)
            {
                logger.LogWarning("Active Directory says who people are and who is a site administrator, so these settings do nothing: {Settings}", string.Join(", ", provider.Unused));
            }
            if (methods.DirectoryPasswords)
            {
                logger.LogWarning(
                    "An Active Directory password alone still opens Harpo for everybody who has not signed in through the provider yet. Set Auth:Ldap:PasswordSignIn to false to end that.");
            }
        }
        logger.LogInformation("{Who} may sign in. Site administrators: {Admins}",
            provider.RequiredClaim.Length > 0 ? $"Those whose claim '{provider.RequiredClaim}' has '{provider.RequiredValue}'" : "Everybody the provider lets through to Harpo",
            provider.WithDirectory ? "as Active Directory says" : admins.Length > 0 ? string.Join("; ", admins) : "none from the provider");
        if (!provider.CanHaveAdmins && !methods.LocalAccounts)
        {
            logger.LogWarning("Nobody can be a site administrator. Set Auth:Oidc:AdminClaim and Auth:Oidc:AdminValue, or Auth:Oidc:AdminUsers.");
        }
        if (codes.Policy == SecondFactorPolicy.Required)
        {
            logger.LogWarning("Auth:SecondFactor is Required, but Harpo asks nobody for a code who signs in through the provider. Require it there.");
        }
        try
        {
            var configuration = await handler.Get(ProviderSignIn.Scheme).ConfigurationManager!.GetConfigurationAsync(stoppingToken);
            if (string.IsNullOrEmpty(configuration.TokenEndpoint) || string.IsNullOrEmpty(configuration.AuthorizationEndpoint))
            {
                logger.LogError("What answers at {Authority} is not an OpenID Connect provider. Check Auth:Oidc:Authority.", provider.Authority);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
        {
            logger.LogWarning("The provider cannot be reached at {Authority}, so nobody can sign in through it for now: {Error}", provider.Authority, ProviderClient.Explain(ex));
        }
    }
}
