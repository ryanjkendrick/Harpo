using Harpo.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Harpo.Extension;

/// <summary>
/// What the browser extension may ask. The token in the Authorization header is all that counts:
/// a cookie opens nothing here, so no website can ask in somebody's name, and the token opens
/// nothing anywhere else. Everything is a POST, so that nothing people look for is in an address, or a log of them.
/// </summary>
public static class ExtensionEndpoints
{
    public const string Path = "/api/extension";

    /// <summary>For an extension to know what it can ask. Goes up when something changes that an older one would not understand.</summary>
    public const int Version = 1;

    internal const int MaxResults = 50;

    public sealed record ConnectRequest(string? Code, string? Verifier, string? RedirectUri);
    public sealed record WebsiteRequest(string? Website);
    public sealed record SearchRequest(string? Term, string? Website);

    /// <param name="Website">Where it is filled in. Without one it is copied.</param>
    /// <param name="Similar">The person was asked about a similar address, and agreed.</param>
    public sealed record SecretRequest(Guid Id, string? Website, bool Similar);

    /// <param name="Match">same, similar, notEncrypted, otherPort or none; null if no website was named.</param>
    public sealed record FoundEntry(Guid Id, string Name, string Username, string Vault, bool HasCode, string? SavedFor, string? Match);

    /// <summary>The token goes over the network with every request, so only encrypted, or not over the network at all.</summary>
    public static bool IsSafe(HttpRequest request) =>
        request.IsHttps || request.Host.Host is "localhost" or "127.0.0.1" or "[::1]" || request.Host.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    public static void MapExtensionEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup(Path).AllowAnonymous().WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        // Says that this is a Harpo, and one it can talk to, before anybody signs in.
        api.MapGet("", (IOptions<ExtensionOptions> options, HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { harpo = true, enabled = options.Value.Enabled, version = Version });
        });

        api.MapPost("/connect", async (ConnectRequest request, ExtensionService extension, IOptions<Data.SiteOptions> site, HttpContext http, CancellationToken ct) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return !extension.Enabled ? Off()
                : !IsSafe(http.Request) ? Problem(StatusCodes.Status400BadRequest, "Harpo has to be opened with https.")
                : await extension.ConnectAsync(request.Code, request.Verifier, request.RedirectUri, ct) is { } connection
                    ? Results.Ok(new { token = connection.Token, username = connection.User.Username, site = site.Value.SiteId, version = Version })
                    : Problem(StatusCodes.Status400BadRequest, "That took too long, or was done already. Connect again.");
        });

        api.MapPost("/disconnect", (ExtensionService extension, HttpContext http, CancellationToken ct) => ForUserAsync(http, extension, ct, async (user, token) =>
        {
            await extension.DisconnectAsync(user, token, ct);
            return Results.Ok(new { });
        }));

        api.MapPost("/entries", (WebsiteRequest request, ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            ForUserAsync(http, extension, ct, async (user, _) => Website.OfPage(request.Website) is { } page
                ? Found(await vault.GetEntriesForWebsiteAsync(user, page, MaxResults, ct), page)
                : NoWebsite()));

        api.MapPost("/search", (SearchRequest request, ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            ForUserAsync(http, extension, ct, async (user, _) => request.Website is null || Website.OfPage(request.Website) is not null
                ? Found(await vault.SearchEntriesAsync(user, request.Term ?? "", MaxResults, ct), Website.OfPage(request.Website))
                : NoWebsite()));

        api.MapPost("/password", (SecretRequest request, ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            ForUserAsync(http, extension, ct, async (user, _) =>
            {
                if (UseOf(request) is not { } use)
                {
                    return NoWebsite();
                }
                extension.TakeOne(user);
                return Results.Ok(new { password = await vault.RevealPasswordAsync(user, request.Id, RevealPurpose.Copy, ct, use) });
            }));

        api.MapPost("/code", (SecretRequest request, ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            ForUserAsync(http, extension, ct, async (user, _) =>
            {
                if (UseOf(request) is not { } use)
                {
                    return NoWebsite();
                }
                extension.TakeOne(user);
                var code = await vault.GetTotpCodeAsync(user, request.Id, ct, use);
                return Results.Ok(new { code = code.Code, secondsLeft = code.SecondsRemaining });
            }));
    }

    private static ExtensionUse? UseOf(SecretRequest request) =>
        request.Website is null ? new ExtensionUse()
        : Website.OfPage(request.Website) is { } page ? new ExtensionUse(page, request.Similar)
        : null;

    private static IResult Found(List<EntryMatch> entries, Website? page) => Results.Ok(new
    {
        entries = entries.Select(e =>
        {
            var saved = Website.OfEntry(e.Url);
            return new FoundEntry(e.EntryId, e.Name, e.Username, e.GroupName, e.HasCode, saved?.ToString(),
                page is null ? null : NameOf(saved?.Match(page) ?? WebsiteMatch.None));
        }),
    });

    private static string NameOf(WebsiteMatch match) => System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(match.ToString());

    private static async Task<IResult> ForUserAsync(
        HttpContext http, ExtensionService extension, CancellationToken ct, Func<UserContext, string, Task<IResult>> answer)
    {
        http.Response.Headers.CacheControl = "no-store";
        if (!extension.Enabled)
        {
            return Off();
        }
        var token = http.Request.Headers.Authorization.ToString() is var sent && sent.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? sent[7..].Trim() : null;
        if (await extension.FindUserAsync(token, ct) is not { } user)
        {
            return NotConnected();
        }
        try
        {
            return await answer(user, token!);
        }
        catch (VaultAccessDeniedException ex)
        {
            return ex.SessionEnded ? NotConnected() : Problem(StatusCodes.Status403Forbidden, ex.Message);
        }
        catch (VaultNotFoundException ex)
        {
            return Problem(StatusCodes.Status404NotFound, ex.Message);
        }
        catch (OtherWebsiteException ex)
        {
            return Results.Json(new { error = ex.Message, match = NameOf(ex.Match), savedFor = ex.Saved?.ToString() }, statusCode: StatusCodes.Status409Conflict);
        }
        catch (ExtensionLimitException ex)
        {
            http.Response.Headers.RetryAfter = Math.Ceiling(ex.RetryAfter.TotalSeconds).ToString("0");
            return Problem(StatusCodes.Status429TooManyRequests, ex.Message);
        }
    }

    private static IResult Off() => Problem(StatusCodes.Status404NotFound, "The browser extension is switched off on this site.");
    private static IResult NotConnected() => Problem(StatusCodes.Status401Unauthorized, "The extension is not connected any more. Connect it again.");
    private static IResult NoWebsite() => Problem(StatusCodes.Status400BadRequest, "That is not the address of a website.");
    private static IResult Problem(int status, string error) => Results.Json(new { error }, statusCode: status);
}
