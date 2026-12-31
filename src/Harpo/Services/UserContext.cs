using System.Security.Claims;
using Harpo.Security;

namespace Harpo.Services;

/// <summary>The authenticated caller, as seen by the service layer.</summary>
public sealed record UserContext(string Username, string DisplayName, bool IsSiteAdmin)
{
    /// <summary>
    /// The server-side session this caller signed in with. Services check it is
    /// still live (<see cref="SessionService.RequireLiveAsync"/>) before revealing
    /// or changing anything, so an interactive page that cached this context when
    /// it opened loses access the moment the session ends — sign-out in another
    /// tab, account disabled, admin role changed, expiry.
    ///
    /// Null only for contexts built in-process that never came from a sign-in
    /// (the startup icon import, unit tests). Every context derived from a
    /// principal has one: <see cref="FromPrincipal"/> never returns null here.
    /// </summary>
    public string? SessionId { get; init; }

    /// <summary>
    /// Somebody acting only as a member, whatever else they are: <see cref="IsSiteAdmin"/> is false though
    /// their session may be a site administrator's. For the browser extension.
    /// </summary>
    public bool IsMemberOnly { get; init; }

    /// <summary>What Harpo does by itself.</summary>
    public static readonly UserContext Server = new("server", "Server", IsSiteAdmin: true);

    /// <summary>The username as typed when signing in; see <see cref="HarpoClaims.TypedName"/>.</summary>
    public string TypedName { get; init; } = Username;

    /// <summary>For someone from an OpenID Connect provider, their link; see <see cref="Data.UserSession.LinkId"/>.</summary>
    public Guid? LinkId { get; init; }

    public static UserContext FromPrincipal(ClaimsPrincipal principal)
    {
        var username = principal.Identity?.Name
            ?? throw new InvalidOperationException("No authenticated user.");
        var displayName = principal.FindFirstValue(HarpoClaims.DisplayName) ?? username;
        var isSiteAdmin = principal.IsInRole(HarpoClaims.SiteAdminRole);
        return new UserContext(username.ToLowerInvariant(), displayName, isSiteAdmin)
        {
            // A principal without a session claim (a cookie from before sessions
            // existed) gets an id that matches no session: denied, never exempt.
            SessionId = principal.FindFirstValue(HarpoClaims.SessionId) ?? "",
            TypedName = principal.FindFirstValue(HarpoClaims.TypedName) ?? username,
            LinkId = Guid.TryParse(principal.FindFirstValue(HarpoClaims.LinkId), out var link) ? link : null,
        };
    }
}

/// <summary>The caller is not allowed to see or touch the requested object.</summary>
public sealed class VaultAccessDeniedException : Exception
{
    public VaultAccessDeniedException(string message) : base(message)
    {
    }

    /// <summary>The caller has to sign in again, whatever they asked for (<see cref="Security.EndedSessionRedirect"/>).</summary>
    public bool SessionEnded { get; init; }
}

public sealed class VaultNotFoundException : Exception
{
    public VaultNotFoundException(string message) : base(message)
    {
    }
}

/// <summary>
/// An edit that was not saved, because somebody else changed the same fields after the
/// editor was opened. See <see cref="VaultService.UpdateEntryAsync"/>.
/// </summary>
public sealed class EntryChangedException(EntryView now, EntryFields merged, IReadOnlyList<string> fields)
    : Exception($"{now.Entry.UpdatedBy} changed this entry while you were editing it.")
{
    /// <summary>The entry as it is: what the next attempt has seen.</summary>
    public EntryView Now { get; } = now;
    /// <summary>What the editor should show: the user's own changes over the entry as it is.</summary>
    public EntryFields Merged { get; } = merged;
    /// <summary>The fields both changed: "name", "icon", "url", "username", "notes" or "totp".</summary>
    public IReadOnlyList<string> Fields { get; } = fields;
}

public sealed class VaultValidationException : Exception
{
    public VaultValidationException(string message, string? field = null) : base(message)
    {
        Field = field;
    }

    /// <summary>
    /// The input the problem belongs to ("name", "password", "totp"), when there
    /// is one — lets a form show the message at that field instead of in a
    /// summary far from it.
    /// </summary>
    public string? Field { get; }
}
