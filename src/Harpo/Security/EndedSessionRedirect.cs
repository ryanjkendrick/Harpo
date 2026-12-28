using Harpo.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Harpo.Security;

/// <summary>
/// The cookie is checked when a request arrives. A session that ends right after that is
/// noticed by the services (<see cref="SessionService.RequireLiveAsync"/>), and what they throw
/// would reach the browser as the general error page. Answered here as the cookie check answers
/// it: the cookie is cleared and the browser sent to the sign-in page, and from there back.
/// </summary>
public static class EndedSessionRedirect
{
    /// <summary>Goes inside the exception handler, so that this is not logged as an error either.</summary>
    public static IApplicationBuilder UseSignInAfterEndedSession(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            try
            {
                await next();
            }
            catch (VaultAccessDeniedException ex) when (ex.SessionEnded && !context.Response.HasStarted)
            {
                await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                await context.ChallengeAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        });
}
