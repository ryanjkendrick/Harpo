using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using Harpo.Data;
using Harpo.Security;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Services;

/// <summary>Someone the provider vouched for who has no link yet, and is asked whether they have used Harpo before.</summary>
/// <param name="Name">What to call them, so that they notice if it is not them.</param>
/// <param name="NewUsername">The username they get if they are new; null if it is not free.</param>
/// <param name="Taken">The username the provider gives them, if somebody has it already.</param>
/// <param name="Known">Where there is a directory: the username they have at another site, or had here.</param>
/// <param name="IsAnother">Another account has that username in the directory now.</param>
/// <param name="Proven">The username whose password they have given, and which now wants a one-time code.</param>
/// <param name="Problem">Why it is no use asking any more, if something has come up since.</param>
public sealed record FirstSignIn(string Name, string? NewUsername, string? Taken, string? Proven, string? Problem = null, string? Known = null,
    bool IsAnother = false);

/// <summary>
/// What checks the password at that question. The sign-in page may take fewer: a directory's can be
/// good for nothing but this (<see cref="SignInMethods.ProofOnly"/>).
/// </summary>
public sealed record OldPasswords(IAuthenticator Authenticator);

/// <param name="Problem">For the person to read; null if they are in, or if there is another step.</param>
public sealed record FirstSignInOutcome(ClaimsPrincipal? Principal, string? Problem = null);

/// <summary>
/// The question at a first sign-in through a provider, where an old way of signing in still works:
/// "Have you used Harpo before?" Whoever has gives their old username and password, and keeps what
/// is theirs whatever the provider calls them. Asked even if the name they would get is free: they
/// would otherwise start again with an empty vault, and not know why.
/// <para>
/// Where there is a directory, everybody is asked who they are in it, once. Nobody gets a username
/// from the provider then.
/// </para>
/// </summary>
public sealed class FirstSignInService(
    IDbContextFactory<HarpoDbContext> dbFactory, SignInMethods methods, OidcOptions provider, SignInLinkService links, SignInService signIn,
    OldPasswords oldPasswords, SessionService sessions, SecondFactorService codes, IAccountStatus accounts, TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15); // the old password may have to be looked for

    /// <summary>How long the same form, sent twice, gets the same answer.</summary>
    private static readonly TimeSpan RepeatLifetime = TimeSpan.FromMinutes(1);

    private const int MaxPerPerson = 5;
    private const string Expired = "That took too long, or is already done. Sign in again.";

    // In memory: a restart only means signing in again. Under its own lock.
    private readonly Dictionary<string, Step> _pending = new(StringComparer.Ordinal);

    private sealed class Step(ProviderPerson person, ProviderClaims claims, string encryptedToken, LinkOutcome? another)
    {
        /// <summary>The link they have, if its username is another account in the directory: it does not let them in, though it is in order.</summary>
        public LinkOutcome? Another { get; } = another;
        public ProviderPerson Person { get; } = person;
        public ProviderClaims Claims { get; } = claims;
        public string EncryptedToken { get; } = encryptedToken;
        public DateTimeOffset Expires { get; set; }
        public SemaphoreSlim Turn { get; } = new(1);
        public AuthResult? Proven { get; set; }
        /// <summary>What the browser sent to get in, and what it got: a double click shows only the answer to the second.</summary>
        public (string Sent, FirstSignInOutcome Outcome)? Done { get; set; }
    }

    /// <summary>Whether anybody could still prove that they have used Harpo before.</summary>
    public async Task<bool> CanAskAsync()
    {
        if (methods.Directory)
        {
            return true;
        }
        if (!methods.LocalAccounts)
        {
            return false;
        }
        await using var db = await dbFactory.CreateDbContextAsync();
        return (await LocalAuthenticator.LoadAsync(db, null, CancellationToken.None)).Any(a => a.CanSignIn);
    }

    /// <summary>Returns the id for the browser's cookie.</summary>
    /// <param name="another">Their link, if another account has its username in the directory now.</param>
    public string Begin(ProviderPerson person, ProviderClaims claims, string encryptedToken, LinkOutcome? another = null)
    {
        var now = time.GetUtcNow();
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        List<Step> over = [];
        lock (_pending)
        {
            var gone = _pending.Where(p => p.Value.Expires <= now)
                .Concat(_pending.Where(p => p.Value.Done is null && p.Value.Person.Provider == person.Provider && p.Value.Person.Subject == person.Subject)
                    .OrderByDescending(p => p.Value.Expires).Skip(MaxPerPerson - 1)).ToList();
            gone.ForEach(p => _pending.Remove(p.Key));
            _pending.Add(id, new Step(person, claims, encryptedToken, another) { Expires = now + Lifetime });
            // Not while they are being asked again, maybe in the same browser: see SessionService.RevokeEndedAsync.
            over = gone.Select(p => p.Value).Where(s => s.Done is null
                && !_pending.Values.Any(p => p.Done is null && p.Person.Provider == s.Person.Provider && p.Person.Subject == s.Person.Subject)).ToList();
        }
        over.ForEach(step => sessions.Discard(step.EncryptedToken, person: step.Person));
        return id;
    }

    /// <summary>What the page asks the person behind the id in the browser's cookie; null once it is over.</summary>
    public async Task<FirstSignIn?> FindAsync(string? id)
    {
        if (Find(id) is not { Done: null } step)
        {
            return null;
        }
        var fresh = await links.ResolveAsync(step.Person, make: false);
        var isAnother = fresh.Refusal == LinkRefusal.None && step.Another is { } link && (link.LinkId, link.DirectoryIds) == (fresh.LinkId, fresh.DirectoryIds);
        if (!fresh.IsNew && fresh.Refusal == LinkRefusal.None && !isAnother)
        {
            return null; // settled meanwhile, in another tab or by a site admin
        }
        return new FirstSignIn(
            step.Person.DisplayName.Length > 0 ? step.Person.DisplayName : step.Person.Username.Length > 0 ? step.Person.Username : step.Person.Subject,
            fresh.IsNew ? fresh.Username : null, fresh.Refusal == LinkRefusal.NameInUse ? fresh.Username : null, step.Proven?.Username,
            fresh.Refusal is LinkRefusal.OlderSite or LinkRefusal.Clash ? WhyNot(fresh.Refusal) : null,
            isAnother || (fresh.Refusal == LinkRefusal.NotInDirectory && fresh.Username.Length > 0) ? fresh.Username : null, isAnother);
    }

    private static string WhyNot(LinkRefusal refusal) => refusal switch
    {
        LinkRefusal.OlderSite => ProviderSignInService.OlderSiteText,
        LinkRefusal.Clash => ProviderSignInService.ClashText,
        LinkRefusal.NotInDirectory => "Give your Active Directory username and password.",
        _ => "That username is not free any more. Ask a site administrator.",
    };

    private Step? Find(string? id)
    {
        lock (_pending)
        {
            return id is not null && _pending.TryGetValue(id, out var step) && step.Expires > time.GetUtcNow() ? step : null;
        }
    }

    /// <summary>They have not used Harpo before: they get the username the provider gives them.</summary>
    public Task<FirstSignInOutcome> NewAsync(string? id) => InTurnAsync(id, "new", async step =>
    {
        if (methods.Directory)
        {
            return new FirstSignInOutcome(null, WhyNot(LinkRefusal.NotInDirectory)); // nobody is new here, and the directory has not been asked
        }
        var link = await links.ResolveAsync(step.Person);
        return link.Refusal == LinkRefusal.None ? await EnterAsync(step, link, provider.IsSiteAdmin(step.Claims, link.Username))
            : new FirstSignInOutcome(null, WhyNot(link.Refusal));
    });

    /// <summary>
    /// Their old username and password. If nothing comes back, neither a principal nor a problem, a
    /// one-time code is needed too. Everything that limits guessing at the sign-in page does here.
    /// </summary>
    public Task<FirstSignInOutcome> ProveAsync(string? id, string username, string password, IPAddress? address, CancellationToken requestAborted) =>
        InTurnAsync(id, $"{username}\n{password}", async step =>
        {
            step.Proven = null;
            var (result, problem) = await signIn.CheckPasswordAsync(username, password, address, requestAborted, oldPasswords.Authenticator);
            if (result is null)
            {
                return new FirstSignInOutcome(null, problem);
            }
            if (methods.Directory)
            {
                if (await links.WhyNotInDirectoryAsync(step.Person, result, CancellationToken.None) is { } reason)
                {
                    return new FirstSignInOutcome(null, reason);
                }
            }
            else if (await sessions.WhyRefusedAsync(result, CancellationToken.None) is not null)
            {
                return new FirstSignInOutcome(null, "That username may be another person's. Ask a site administrator to link you.");
            }
            // Only if they could have the name: somebody else may be the site admin of that name.
            var asThere = step.Person.Username.Trim().ToLowerInvariant();
            if (provider.IsSiteAdmin(step.Claims, asThere) && !provider.IsSiteAdmin(step.Claims, result.Username)
                && (await links.ResolveAsync(step.Person, make: false)).IsNew)
            {
                return new FirstSignInOutcome(null,
                    $"As '{asThere}' you are a site administrator, by the setting Auth:Oidc:AdminUsers, and as '{result.Username}' you would not be. Add '{result.Username}' to it first.");
            }
            if (codes.Policy != SecondFactorPolicy.Off && await codes.HasAsync(result.Username, CancellationToken.None))
            {
                step.Proven = result;
                return new FirstSignInOutcome(null);
            }
            return await LinkAsync(step, result, username, withoutCode: codes.Policy != SecondFactorPolicy.Off);
        });

    /// <summary>The code of the person whose password was right.</summary>
    public Task<FirstSignInOutcome> CodeAsync(string? id, string code, IPAddress? address, CancellationToken requestAborted) =>
        InTurnAsync(id, code, async step =>
        {
            if (step.Proven is not { } proven)
            {
                return new FirstSignInOutcome(null, "Give your old username and password first.");
            }
            if (methods.Directory)
            {
                // The password may have been given a while ago. Before the code, which can be used only once.
                var there = await accounts.RevalidateAsync(proven.Username, CancellationToken.None);
                if (there.Status is DirectoryAccountStatus.Unavailable or DirectoryAccountStatus.Unknown)
                {
                    return new FirstSignInOutcome(null, "Active Directory cannot be reached at the moment. Try again later.");
                }
                if (there.Status != DirectoryAccountStatus.Active || there.DirectoryId != proven.DirectoryId)
                {
                    step.Proven = null;
                    return new FirstSignInOutcome(null, "Your Active Directory account is disabled, or was changed just now. Ask a site administrator.");
                }
                proven = proven with { IsSiteAdmin = there.IsSiteAdmin };
            }
            return await signIn.CheckCodeAsync(proven.Username, code, address, requestAborted) is { } problem ? new FirstSignInOutcome(null, problem)
                : await LinkAsync(step, proven, proven.Username, withoutCode: false);
        });

    /// <summary>Back to the username and password.</summary>
    public void Restart(string? id)
    {
        if (Find(id) is { } step)
        {
            step.Proven = null;
        }
    }

    private async Task<FirstSignInOutcome> LinkAsync(Step step, AuthResult proven, string typed, bool withoutCode)
    {
        LinkOutcome link;
        // The directory has just said it, along with whose password it is.
        var isAdmin = methods.Directory ? proven.IsSiteAdmin : provider.IsSiteAdmin(step.Claims, proven.Username);
        try
        {
            // Not stopped by a closed connection from here on, as at the sign-in page.
            link = await links.ProveAsync(step.Person, proven, isAdmin, withoutCode, CancellationToken.None);
        }
        catch (VaultValidationException ex)
        {
            return new FirstSignInOutcome(null, ex.Message);
        }
        signIn.Forgive(typed, proven.Username);
        return await EnterAsync(step, link, isAdmin);
    }

    private async Task<FirstSignInOutcome> EnterAsync(Step step, LinkOutcome link, bool isAdmin)
    {
        var name = step.Person.DisplayName.Length > 0 ? step.Person.DisplayName : link.Username;
        try
        {
            return new FirstSignInOutcome(await signIn.SignInAsync(
                new AuthResult(link.Username, name, isAdmin, provider.SettingsStamp, link.LinkId, step.EncryptedToken),
                "with single sign-on"));
        }
        catch (SessionRefusedException)
        {
            return new FirstSignInOutcome(null, ProviderSignInService.ClashText);
        }
    }

    private async Task<FirstSignInOutcome> InTurnAsync(string? id, string sent, Func<Step, Task<FirstSignInOutcome>> act)
    {
        if (Find(id) is not { } step)
        {
            return new FirstSignInOutcome(null, Expired);
        }
        await step.Turn.WaitAsync();
        try
        {
            if (step.Done is { } done)
            {
                return done.Sent == sent ? done.Outcome : new FirstSignInOutcome(null, Expired);
            }
            var outcome = await act(step);
            if (outcome.Principal is not null)
            {
                step.Done = (sent, outcome);
                step.Proven = null;
                step.Expires = time.GetUtcNow() + RepeatLifetime;
            }
            return outcome;
        }
        finally
        {
            step.Turn.Release();
        }
    }
}
