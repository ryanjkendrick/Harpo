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
        // Read here and not by the cookie handler, which gives nothing for an expired one.
        var cookie = context.Options.CookieManager.GetRequestCookie(context.HttpContext, context.Options.Cookie.Name!);
        var earlier = cookie is null ? null : context.Options.TicketDataFormat.Unprotect(cookie)?.Principal.FindFirstValue(HarpoClaims.SessionId);
        if (earlier is not null && earlier != context.Principal?.FindFirstValue(HarpoClaims.SessionId))
        {
            await context.HttpContext.RequestServices.GetRequiredService<SessionService>().EndAsync(earlier, CancellationToken.None);
        }
    }
}
