using System.Security.Claims;
using Harpo.Services;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Harpo.Security;

/// <summary>One browser has one session.</summary>
public static class BrowserSession
{
    /// <summary>
    /// Somebody signs in: the session this browser had before ends. It may still be good although its
    /// cookie has expired, as the extension and open pages keep a session going without renewing the
    /// cookie. Signing out would then end the new one only, and leave the extension connected to the old.
    /// </summary>
    public static async Task EndEarlierAsync(CookieSigningInContext context)
    {
        var earlier = Find(context.HttpContext, context.Options)?.FindFirstValue(HarpoClaims.SessionId);
        if (earlier is not null && earlier != context.Principal?.FindFirstValue(HarpoClaims.SessionId))
        {
            await context.HttpContext.RequestServices.GetRequiredService<SessionService>().EndAsync(earlier, CancellationToken.None);
        }
    }

    /// <summary>
    /// Whose cookie the browser sent, also if it has expired, for which the cookie handler gives nobody. Good for
    /// ending the session it names, and for nothing else.
    /// </summary>
    public static ClaimsPrincipal? Find(HttpContext http, CookieAuthenticationOptions options) =>
        options.CookieManager.GetRequestCookie(http, options.Cookie.Name!) is { } cookie ? options.TicketDataFormat.Unprotect(cookie)?.Principal : null;
}
