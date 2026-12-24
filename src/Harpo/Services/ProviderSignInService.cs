using System.Security.Claims;
using Harpo.Security;

namespace Harpo.Services;

/// <summary>Why a sign-in through the provider came to nothing. The sign-in page has a text for each.</summary>
public enum ProviderProblem
{
    None,

    /// <summary>The provider did not let them in, or they turned back there.</summary>
    Refused,

    /// <summary>The provider let them in, but <c>Auth:Oidc:RequiredClaim</c> does not.</summary>
    NotAllowed,

    /// <summary>The provider leaves out something Harpo needs: a matter of settings.</summary>
    Incomplete,

    /// <summary>Their address, which would be their username, is not verified.</summary>
    Unverified,
    BadName,
    NameInUse,
    Clash,
    OlderSite,

    /// <summary>It took too long, or the browser came back a second time.</summary>
    Expired,
    Unreachable,
    Failed,
}

public sealed record ProviderSignInOutcome(ClaimsPrincipal? Principal, ProviderProblem Problem = ProviderProblem.None);

/// <summary>
/// The steps after a provider has vouched for somebody: whether they may enter, who they
/// are here, whether they are a site admin, and the session. No one-time code is asked for,
/// as that is the provider's part. Whoever calls this has checked the token.
/// </summary>
public sealed class ProviderSignInService(
    OidcOptions provider, SignInLinkService links, SignInService signIn, SessionService sessions, SignInAudit audit,
    CryptoService crypto, ILogger<ProviderSignInService> logger)
{
    public async Task<ProviderSignInOutcome> SignInAsync(string issuer, ProviderClaims claims, string? refreshToken)
    {
        var token = string.IsNullOrEmpty(refreshToken) ? "" : crypto.Encrypt(refreshToken);
        var outcome = await TryAsync(issuer, claims, token);
        if (outcome.Principal is null)
        {
            sessions.Discard(token);
        }
        return outcome;
    }

    // Not stopped by a closed connection, as with a password: the code from the provider is used up.
    private async Task<ProviderSignInOutcome> TryAsync(string issuer, ProviderClaims claims, string encryptedToken)
    {
        if (provider.PersonOf(issuer, claims) is not { } person)
        {
            logger.LogError("{Provider} sent no claim '{Claim}', so Harpo cannot tell who signed in. See Auth:Oidc:SubjectClaim and Scopes.", issuer, provider.Subject);
            return new(null, ProviderProblem.Incomplete);
        }
        if (!provider.MayEnter(claims))
        {
            return await RefuseAsync(ProviderProblem.NotAllowed, person, "", $"{provider.RequiredClaim} is not {provider.RequiredValue}");
        }
        var link = await links.ResolveAsync(person);
        switch (link.Refusal)
        {
            case LinkRefusal.BadName when provider.IsUnverified(claims):
                return await RefuseAsync(ProviderProblem.Unverified, person, "", "the provider says that their address is not verified");
            case LinkRefusal.BadName when !claims.Has(provider.UsernameClaim):
                logger.LogError("{Provider} sent no claim '{Claim}', so somebody new has no username. See Auth:Oidc:UsernameClaim and Scopes.", issuer, provider.UsernameClaim);
                return new(null, ProviderProblem.Incomplete);
            case LinkRefusal.BadName:
                return await RefuseAsync(ProviderProblem.BadName, person, "", $"{provider.UsernameClaim} has characters that no username here can have");
            case LinkRefusal.NameInUse:
                return await RefuseAsync(ProviderProblem.NameInUse, person, link.Username, "the username belongs to somebody");
            case LinkRefusal.Clash:
                return await RefuseAsync(ProviderProblem.Clash, person, link.Username, "the username may be somebody else's, too");
            case LinkRefusal.OlderSite:
                return await RefuseAsync(ProviderProblem.OlderSite, person, link.Username,
                    $"no new people until these sites run 0.11 or have synced: {string.Join(", ", link.Sites!.Select(s => s.Name))}");
        }
        var displayName = person.DisplayName.Length > 0 ? person.DisplayName : link.Username;
        try
        {
            return new(await signIn.SignInAsync(
                new AuthResult(link.Username, displayName, provider.IsSiteAdmin(claims, link.Username), provider.SettingsStamp, link.LinkId, encryptedToken),
                "with single sign-on"));
        }
        catch (SessionRefusedException ex) // settled or removed in this very moment
        {
            return await RefuseAsync(ProviderProblem.Clash, person, link.Username, ex.Reason);
        }
    }

    private async Task<ProviderSignInOutcome> RefuseAsync(ProviderProblem problem, ProviderPerson person, string username, string reason)
    {
        var detail = $"{reason}; {person.Subject} at {person.Provider}";
        logger.LogWarning("Nobody was signed in{As}: {Detail}", username.Length > 0 ? $" as {username}" : "", detail.ReplaceLineEndings(" "));
        await audit.ProviderRefusedAsync(username, detail);
        return new(null, problem);
    }
}
