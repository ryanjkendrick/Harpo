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
    private static readonly object ClaimsKey = new(), IssuerKey = new();

    public static void Add(IServiceCollection services, OidcOptions provider)
    {
        services.AddSingleton<ProviderClient>();
        services.AddSingleton<IProviderSessions>(sp => sp.GetRequiredService<ProviderClient>());
        services.AddSingleton<ProviderSignInService>();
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
                if (provider.Scopes.Length == 0
                    && (await context.Options.ConfigurationManager!.GetConfigurationAsync(context.HttpContext.RequestAborted)).ScopesSupported.Contains("offline_access"))
                {
                    context.ProtocolMessage.Scope += " offline_access"; // where a refresh token has to be asked for
                }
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
                else
                {
                    http.Response.Redirect(ProblemUrl(outcome.Problem));
                }
                context.HandleResponse();
            },
            OnAccessDenied = context =>
            {
                context.Response.Redirect(ProblemUrl(ProviderProblem.Refused));
                context.HandleResponse();
                return Task.CompletedTask;
            },
            OnRemoteFailure = context =>
            {
                var problem = ProblemOf(context.Failure);
                Logger(context.HttpContext).Log(problem == ProviderProblem.Expired ? LogLevel.Information : LogLevel.Error,
                    "A sign-in through the provider failed: {Error}", Explain(context.Failure));
                context.Response.Redirect(ProblemUrl(problem));
                context.HandleResponse();
                return Task.CompletedTask;
            },
        };
    }

    public static void MapProviderSignIn(this WebApplication app, OidcOptions provider) =>
        app.MapGet(StartPath, async (HttpContext http, string? returnUrl) =>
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
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !http.RequestAborted.IsCancellationRequested)
            {
                Logger(http).LogError("Nobody can sign in through the provider: {Error}", Explain(ex));
                http.Response.Redirect(ProblemUrl(ProviderProblem.Unreachable));
            }
        }).AllowAnonymous();

    private static string ProblemUrl(ProviderProblem problem) => $"/login?Problem={problem}";

    private static ProviderProblem ProblemOf(Exception? failure) =>
        ProviderClient.IsUnreachable(failure) ? ProviderProblem.Unreachable
        // The handler has no other way of saying it: the cookies of this sign-in are gone, or its state is not one of ours.
        : failure is AuthenticationFailureException { InnerException: null } && failure.Data.Count == 0
            && (failure.Message.Contains("Correlation", StringComparison.OrdinalIgnoreCase) || failure.Message.Contains("state", StringComparison.OrdinalIgnoreCase))
            ? ProviderProblem.Expired
        : ProviderProblem.Failed;

    /// <summary>The messages, which hold no token or secret, and not the whole exception.</summary>
    private static string Explain(Exception? ex) => ex is null ? "no reason given"
        : ex.InnerException is null || ex.Message.Contains(ex.InnerException.Message) ? ex.Message
        : $"{ex.Message} {Explain(ex.InnerException)}";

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
            logger.LogWarning("The provider cannot be reached at {Authority}, so nobody can sign in through it for now: {Error}", provider.Authority, ex.Message);
        }
    }
}
