using System.Text.Json;
using Harpo.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Harpo.Extension;

/// <summary>
/// What the browser extension may ask. The token in the Authorization header is all that counts:
/// a cookie opens nothing here, so no website can ask in somebody's name, and the token opens
/// nothing anywhere else. Everything is a POST, so that nothing people look for is in an address, or a log of them.
///
/// The extension has no permission for Harpo's address in the browser. With one, its requests could carry Harpo's
/// cookie, and a bad update of it could do all that the person can. So Harpo says itself that extensions may read
/// what these addresses answer, and never that they may send cookies.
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

    /// <param name="Website">Where it is filled in.</param>
    /// <param name="Similar">The person was asked about a similar address, and agreed.</param>
    /// <param name="Copy">It is copied instead. Said outright, so that a website that is left out by mistake is not taken for this.</param>
    public sealed record SecretRequest(Guid Id, string? Website, bool Similar, bool Copy);

    /// <param name="VaultId">For the way to it on Harpo's pages.</param>
    /// <param name="Match">same, similar, notEncrypted, otherPort or none; null if no website was named.</param>
    public sealed record FoundEntry(Guid Id, string Name, string Username, string Vault, Guid VaultId, bool HasCode, string? SavedFor, string? Match);

    internal static readonly string[] FromProxies = ["Forwarded", "Via", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-For", "X-Original-Proto"];

    /// <summary>
    /// The token goes over the network with every request, so only encrypted, or not over the network at all.
    /// Some proxies ask for "localhost" whatever the browser asked for, so with a sign of one that does not count.
    /// One that adds nothing cannot be told, so the extension itself has to refuse an address without https as well.
    /// </summary>
    public static bool IsSafe(HttpRequest request) =>
        request.IsHttps || (!FromProxies.Any(request.Headers.ContainsKey)
            && (request.Host.Host is "localhost" or "127.0.0.1" or "[::1]" || request.Host.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// Any extension, and no website. Firefox makes up an address for each browser, so there is nothing to tell them apart by,
    /// and one that is not allowed here has no token. It gets an answer so that it can say why.
    /// </summary>
    internal static bool IsExtension(string origin) =>
        origin.StartsWith("chrome-extension://", StringComparison.Ordinal) || origin.StartsWith("moz-extension://", StringComparison.Ordinal);

    public static void AddExtensionAccess(this IServiceCollection services) => services.AddCors(options => options.AddPolicy(Path, policy => policy
        .SetIsOriginAllowed(IsExtension).WithMethods("GET", "POST").WithHeaders("Authorization", "Content-Type").SetPreflightMaxAge(TimeSpan.FromHours(1))));

    public static void MapExtensionEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup(Path).AllowAnonymous().RequireCors(Path).WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        // Says that this is a Harpo, and one it can talk to, before anybody signs in.
        api.MapGet("", (IOptions<ExtensionOptions> options, HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { harpo = true, enabled = options.Value.Enabled, version = Version });
        });

        api.MapPost("/connect", async (ExtensionService extension, IOptions<Data.SiteOptions> site, HttpContext http, CancellationToken ct) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return !extension.Enabled ? Off()
                : !IsSafe(http.Request) ? NotEncrypted()
                : await ReadAsync<ConnectRequest>(http, ct) is not { } request ? NotUnderstood()
                : await extension.ConnectAsync(request.Code, request.Verifier, request.RedirectUri, ct) is { } connection
                    ? Results.Ok(new { token = connection.Token, username = connection.User.Username, site = site.Value.SiteId, version = Version })
                    : Problem(StatusCodes.Status400BadRequest, "The request to connect has expired or was already used. Connect again.");
        });

        api.MapPost("/disconnect", (ExtensionService extension, HttpContext http, CancellationToken ct) => ForUserAsync(http, extension, ct, async (user, token) =>
        {
            await extension.DisconnectAsync(user, token, ct);
            return Results.Ok(new { });
        }));

        api.MapPost("/entries", (ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            AnswerAsync<WebsiteRequest>(http, extension, ct, async (user, request) => Website.OfPage(request.Website) is { } page
                ? Found(await vault.GetEntriesForWebsiteAsync(user, page, MaxResults + 1, ct), page)
                : NoWebsite()));

        api.MapPost("/search", (ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            AnswerAsync<SearchRequest>(http, extension, ct, async (user, request) => request.Website is null || Website.OfPage(request.Website) is not null
                ? Found(await vault.SearchEntriesAsync(user, request.Term ?? "", MaxResults + 1, ct), Website.OfPage(request.Website))
                : NoWebsite()));

        api.MapPost("/password", (ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            AnswerAsync<SecretRequest>(http, extension, ct, async (user, request) =>
            {
                if (UseOf(request) is not { } use)
                {
                    return NoWebsite();
                }
                extension.TakeOne(user);
                return Results.Ok(new { password = await vault.RevealPasswordAsync(user, request.Id, RevealPurpose.Copy, ct, use) });
            }));

        api.MapPost("/code", (ExtensionService extension, VaultService vault, HttpContext http, CancellationToken ct) =>
            AnswerAsync<SecretRequest>(http, extension, ct, async (user, request) =>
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

    /// <summary>Null if it is not the JSON it should be, or too much. ASP.NET Core would answer with a page for people.</summary>
    private static async Task<T?> ReadAsync<T>(HttpContext http, CancellationToken ct) where T : class
    {
        try
        {
            return http.Request.HasJsonContentType() ? await http.Request.ReadFromJsonAsync<T>(ct) : null;
        }
        catch (Exception ex) when (ex is JsonException or BadHttpRequestException or InvalidOperationException)
        {
            return null;
        }
    }

    private static Task<IResult> AnswerAsync<T>(HttpContext http, ExtensionService extension, CancellationToken ct, Func<UserContext, T, Task<IResult>> answer) where T : class =>
        ForUserAsync(http, extension, ct, async (user, _) => await ReadAsync<T>(http, ct) is { } request ? await answer(user, request) : NotUnderstood());

    private static ExtensionUse? UseOf(SecretRequest request) =>
        request.Copy ? (request.Website is null ? new ExtensionUse() : null)
        : Website.OfPage(request.Website) is { } page ? new ExtensionUse(page, request.Similar)
        : null;

    private static IResult Found(List<EntryMatch> entries, Website? page) => Results.Ok(new
    {
        entries = entries.Take(MaxResults).Select(e =>
        {
            var saved = Website.OfEntry(e.Url);
            return new FoundEntry(e.EntryId, e.Name, e.Username, e.GroupName, e.GroupId, e.HasCode, saved?.ToString(),
                page is null ? null : NameOf(saved?.Match(page) ?? WebsiteMatch.None));
        }),
        more = entries.Count > MaxResults,
    });

    private static string NameOf(WebsiteMatch match) => JsonNamingPolicy.CamelCase.ConvertName(match.ToString());

    private static async Task<IResult> ForUserAsync(
        HttpContext http, ExtensionService extension, CancellationToken ct, Func<UserContext, string, Task<IResult>> answer)
    {
        http.Response.Headers.CacheControl = "no-store";
        if (!extension.Enabled)
        {
            return Off();
        }
        if (!IsSafe(http.Request))
        {
            return NotEncrypted();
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
    private static IResult NotEncrypted() => Problem(StatusCodes.Status400BadRequest, "Harpo has to be opened with https.");
    private static IResult NotUnderstood() => Problem(StatusCodes.Status400BadRequest, "Harpo does not understand this request. The extension or Harpo may need an update.");
    private static IResult NotConnected() => Problem(StatusCodes.Status401Unauthorized, "The extension is not connected any more. Connect it again.");
    private static IResult NoWebsite() => Problem(StatusCodes.Status400BadRequest, "That is not the address of a website.");
    private static IResult Problem(int status, string error) => Results.Json(new { error }, statusCode: status);
}
