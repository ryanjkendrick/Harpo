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

    /// <summary>They are linked, and the directory has no such account any more, or it is disabled or has expired.</summary>
    NotInDirectory,
    DirectoryUnreachable,

    /// <summary>It took too long, or the browser came back a second time.</summary>
    Expired,
    Unreachable,
    Failed,
}

/// <param name="Pending">There is a question first: the id for <see cref="FirstSignInService"/>.</param>
public sealed record ProviderSignInOutcome(ClaimsPrincipal? Principal, ProviderProblem Problem = ProviderProblem.None, string? Pending = null);

/// <summary>
/// The steps after a provider has vouched for somebody: whether they may enter, who they
/// are here, whether they are a site admin, and the session. No one-time code is asked for,
/// as that is the provider's part. Where there is a directory, that says the middle two, and who is
/// disabled. Whoever calls this has checked the token.
/// </summary>
public sealed class ProviderSignInService(
    OidcOptions provider, SignInLinkService links, FirstSignInService firstSignIns, SignInService signIn, SessionService sessions, SignInAudit audit, IAccountStatus accounts,
    CryptoService crypto, ILogger<ProviderSignInService> logger)
{
    /// <summary>For the person, on the sign-in page and at the question.</summary>
    public const string OlderSiteText = "New people cannot sign in just now, as another Harpo site has to be upgraded or reached first. Ask a site administrator.",
        ClashText = "Your username may also be that of another person. Ask a site administrator to resolve this.";

    public async Task<ProviderSignInOutcome> SignInAsync(string issuer, ProviderClaims claims, string? refreshToken)
    {
        // Of no use beside a directory: that is asked whether they may stay.
        var token = string.IsNullOrEmpty(refreshToken) || provider.WithDirectory ? "" : crypto.Encrypt(refreshToken);
        var outcome = await TryAsync(issuer, claims, token);
        if (outcome is { Principal: null, Pending: null })
        {
            sessions.Discard(token, person: provider.PersonOf(issuer, claims));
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
        var ask = await firstSignIns.CanAskAsync();
        var link = await links.ResolveAsync(person, make: !ask);
        var isAdmin = provider.IsSiteAdmin(claims, link.Username);
        LinkOutcome? another = null;
        if (provider.WithDirectory && link.Refusal == LinkRefusal.None)
        {
            var there = await accounts.RevalidateAsync(link.Username, CancellationToken.None);
            if (there.Status == DirectoryAccountStatus.Disabled)
            {
                return await RefuseAsync(ProviderProblem.NotInDirectory, person, link.Username, "disabled or expired in the directory, or no longer there");
            }
            if (there.Status != DirectoryAccountStatus.Active)
            {
                return new(null, ProviderProblem.DirectoryUnreachable);
            }
            if (there.DirectoryId.Length == 0)
            {
                logger.LogError("Active Directory does not say which account {User} is: Auth:Ldap:ServiceUser cannot read objectGUID. Nobody can sign in through the provider like this.", link.Username);
                return new(null, ProviderProblem.DirectoryUnreachable);
            }
            if (link.IsAccount(there.DirectoryId))
            {
                await links.SeenAsync(person, link.LinkId);
                isAdmin = there.IsSiteAdmin;
            }
            else
            {
                // Somebody else may have been given the username there: this person's rights are not theirs.
                (another, link) = (link, link with { Refusal = LinkRefusal.NotInDirectory });
            }
        }
        if (ask && (link.IsNew || link.Refusal is LinkRefusal.NameInUse or LinkRefusal.BadName or LinkRefusal.NotInDirectory))
        {
            if (await links.GetBlockingSitesAsync() is { Count: > 0 } sites)
            {
                link = link with { Refusal = LinkRefusal.OlderSite, Sites = sites }; // no use in asking
            }
            else
            {
                if (another is not null)
                {
                    await RefuseAsync(ProviderProblem.NotInDirectory, person, link.Username, "another account has the username in the directory now");
                }
                else if (link.Refusal == LinkRefusal.NotInDirectory)
                {
                    // Listed until they answer: not everybody has, or knows, a password there. Nothing was refused yet.
                    await links.NoteRefusedAsync(person, "has not said yet who they are in Active Directory");
                }
                else if (link.Refusal != LinkRefusal.None)
                {
                    // Listed already: they may have lost the old password, too.
                    await RefuseAsync(ProviderProblem.NameInUse, person, link.Refusal == LinkRefusal.BadName ? "" : link.Username, ReasonOf(link, claims));
                }
                return new(null, Pending: firstSignIns.Begin(person, claims, encryptedToken, another));
            }
        }
        switch (link.Refusal)
        {
            case LinkRefusal.BadName when provider.IsUnverified(claims):
                return await RefuseAsync(ProviderProblem.Unverified, person, "", ReasonOf(link, claims));
            case LinkRefusal.BadName when !claims.Has(provider.UsernameClaim):
                logger.LogError("{Provider} sent no claim '{Claim}', so somebody new has no username. See Auth:Oidc:UsernameClaim and Scopes.", issuer, provider.UsernameClaim);
                return new(null, ProviderProblem.Incomplete);
            case LinkRefusal.BadName:
                return await RefuseAsync(ProviderProblem.BadName, person, "", ReasonOf(link, claims));
            case LinkRefusal.NameInUse:
                return await RefuseAsync(ProviderProblem.NameInUse, person, link.Username, ReasonOf(link, claims));
            case LinkRefusal.Clash:
                return await RefuseAsync(ProviderProblem.Clash, person, link.Username, ReasonOf(link, claims));
            case LinkRefusal.OlderSite:
                return await RefuseAsync(ProviderProblem.OlderSite, person, link.Username,
                    $"no new people until these sites run 0.11 or have synced: {string.Join(", ", link.Sites!.Select(s => s.Name))}");
        }
        var displayName = person.DisplayName.Length > 0 ? person.DisplayName : link.Username;
        try
        {
            return new(await signIn.SignInAsync(
                new AuthResult(link.Username, displayName, isAdmin, provider.SettingsStamp, link.LinkId, encryptedToken),
                "with single sign-on"));
        }
        catch (SessionRefusedException ex) // settled or removed in this very moment
        {
            return await RefuseAsync(ProviderProblem.Clash, person, link.Username, ex.Reason);
        }
    }

    private string ReasonOf(LinkOutcome link, ProviderClaims claims) => link.Refusal switch
    {
        LinkRefusal.NameInUse => "the username belongs to somebody",
        LinkRefusal.Clash => "the username may be somebody else's, too",
        _ => provider.IsUnverified(claims) ? "the provider says that their address is not verified"
            : !claims.Has(provider.UsernameClaim) ? $"the provider sent no {provider.UsernameClaim}"
            : $"{provider.UsernameClaim} has characters that no username here can have",
    };

    private async Task<ProviderSignInOutcome> RefuseAsync(ProviderProblem problem, ProviderPerson person, string username, string reason)
    {
        var detail = $"{reason}; {person.Subject} at {person.Provider}";
        logger.LogWarning("Nobody was signed in{As}: {Detail}", username.Length > 0 ? $" as {username}" : "", detail.ReplaceLineEndings(" "));
        await audit.ProviderRefusedAsync(username, detail);
        if (problem is ProviderProblem.NameInUse or ProviderProblem.BadName or ProviderProblem.Unverified)
        {
            // Not those who may not enter, whom no link would help: there could be any number of them.
            // Nor a clash: they have a link, and are in the list of people.
            await links.NoteRefusedAsync(person, reason);
        }
        return new(null, problem);
    }
}
