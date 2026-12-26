using Harpo.Security;
using Harpo.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;

namespace Harpo.Tests;

/// <summary>A session that ends while a page is being made: the cookie was still good, and the services refuse.</summary>
public class EndedSessionRedirectTests
{
    private static async Task<HttpContext> SendAsync(string method, string path, string query, RequestDelegate page)
    {
        var services = new ServiceCollection().AddLogging();
        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(options => { options.Cookie.Name = ".harpo.auth"; options.LoginPath = "/login"; });
        var provider = services.BuildServiceProvider();
        var app = new ApplicationBuilder(provider);
        app.UseSignInAfterEndedSession();
        app.Run(page);

        var context = new DefaultHttpContext { RequestServices = provider };
        (context.Request.Method, context.Request.Scheme, context.Request.Host) = (method, "https", new HostString("harpo.corp.example"));
        (context.Request.Path, context.Request.QueryString) = (path, new QueryString(query));
        context.Request.Headers.Cookie = ".harpo.auth=old";
        await app.Build()(context);
        return context;
    }

    private static VaultAccessDeniedException Ended() => new(SessionService.SessionEndedMessage) { SessionEnded = true };

    [Theory]
    [InlineData("GET")]
    [InlineData("POST")]
    public async Task The_browser_goes_to_the_sign_in_page_and_from_there_back(string method)
    {
        var response = (await SendAsync(method, "/vault/3f2c", "?q=router", _ => throw Ended())).Response;

        Assert.Equal(StatusCodes.Status302Found, response.StatusCode);
        Assert.Equal("https://harpo.corp.example/login?ReturnUrl=%2Fvault%2F3f2c%3Fq%3Drouter", response.Headers.Location.ToString());
        Assert.StartsWith(".harpo.auth=; expires=Thu, 01 Jan 1970", response.Headers.SetCookie.ToString());
    }

    [Fact]
    public async Task Somebody_who_may_not_see_something_is_not_signed_out()
    {
        var refused = await Assert.ThrowsAsync<VaultAccessDeniedException>(
            () => SendAsync("GET", "/account", "", _ => throw new VaultAccessDeniedException("You are not a member of this group.")));
        Assert.False(refused.SessionEnded);
    }

    [Fact]
    public async Task Half_a_page_is_not_followed_by_a_redirect()
    {
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => SendAsync("GET", "/account", "", context =>
        {
            context.Features.Set<IHttpResponseFeature>(new Started());
            throw Ended();
        }));
    }

    private sealed class Started : HttpResponseFeature
    {
        public override bool HasStarted => true;
    }
}
