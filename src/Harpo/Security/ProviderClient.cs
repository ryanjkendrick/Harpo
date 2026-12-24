using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Harpo.Data;
using Harpo.Services;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Harpo.Security;

/// <summary>
/// What Harpo asks the provider by itself, without a browser: whether someone who signed in
/// earlier may stay, and to forget a session that has ended. ASP.NET Core's handler does the
/// sign-in itself but neither of these.
/// </summary>
public sealed class ProviderClient(
    IOptionsMonitor<OpenIdConnectOptions> handler, OidcOptions provider, CryptoService crypto, ILogger<ProviderClient> logger) : IProviderSessions
{
    // The answers that are about the person. All others are about Harpo's own settings, such
    // as a client secret that has expired, or trouble at the provider: nobody is signed out for those.
    private static readonly string[] Refusals =
        ["invalid_grant", "interaction_required", "login_required", "consent_required", "account_selection_required"];

    public string SettingsStamp => provider.SettingsStamp;

    private OpenIdConnectOptions Options => handler.Get(ProviderSignIn.Scheme);

    public async Task<ProviderAnswer> RecheckAsync(SignInLink link, string encryptedRefreshToken)
    {
        if (!crypto.TryDecrypt(encryptedRefreshToken, out var refreshToken, out _))
        {
            logger.LogWarning("The stored sign-in of {User} cannot be decrypted, so the provider cannot be asked about it", link.Username);
            return new ProviderAnswer(DirectoryAccountStatus.Unknown);
        }
        string? next = null;
        try
        {
            var configuration = await ConfigurationAsync();
            using var response = await PostAsync(configuration.TokenEndpoint, new()
            {
                ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken,
            });
            var answer = await JsonAsync(response);
            if (!response.IsSuccessStatusCode)
            {
                var error = Text(answer, "error") ?? "";
                if ((int)response.StatusCode < 500 && Refusals.Contains(error))
                {
                    logger.LogInformation("{Provider} refused to renew the sign-in of {User}: {Error} {Description}",
                        link.Provider, link.Username, error, Text(answer, "error_description"));
                    return new ProviderAnswer(DirectoryAccountStatus.Disabled);
                }
                logger.LogError(
                    "{Provider} did not answer whether {User} may stay signed in: {Status} {Error} {Description}. If this goes on, everybody from "
                    + "the provider is signed out once Auth:RevalidateGraceMinutes have passed. A client secret that has expired is a usual cause.",
                    link.Provider, link.Username, (int)response.StatusCode, error, Text(answer, "error_description"));
                return new ProviderAnswer(DirectoryAccountStatus.Unavailable);
            }
            // Before anything else can go wrong: the old one may not work a second time.
            next = Text(answer, "refresh_token") is { Length: > 0 } sent && sent != refreshToken ? crypto.Encrypt(sent) : null;
            return await JudgeAsync(link, configuration, Text(answer, "id_token"), Text(answer, "access_token")) with { EncryptedRefreshToken = next };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.LogWarning("{Provider} could not be asked whether {User} may stay signed in: {Error}", link.Provider, link.Username, Explain(ex));
            return new ProviderAnswer(DirectoryAccountStatus.Unavailable, EncryptedRefreshToken: next, IsDown: IsUnreachable(ex));
        }
    }

    /// <summary>The token was renewed, so the account is in order. Whether the person may still use Harpo, and as what, is in the claims.</summary>
    private async Task<ProviderAnswer> JudgeAsync(SignInLink link, OpenIdConnectConfiguration configuration, string? idToken, string? accessToken)
    {
        var claims = new ProviderClaims();
        if (idToken is not null)
        {
            var parameters = Options.TokenValidationParameters.Clone();
            parameters.ValidIssuer = configuration.Issuer;
            parameters.IssuerSigningKeys = configuration.SigningKeys;
            var checkedToken = await Options.TokenHandler.ValidateTokenAsync(idToken, parameters);
            if (!checkedToken.IsValid)
            {
                Options.ConfigurationManager!.RequestRefresh(); // the provider may have new keys
                throw new InvalidOperationException($"its new token is not valid ({checkedToken.Exception?.GetType().Name})");
            }
            claims.Add(checkedToken.ClaimsIdentity.Claims);
        }
        if (accessToken is not null && !string.IsNullOrEmpty(configuration.UserInfoEndpoint))
        {
            var more = await UserInfoAsync(configuration.UserInfoEndpoint, accessToken);
            if (claims.First("sub") is { } sub && more.First("sub") != sub)
            {
                throw new InvalidOperationException("its user info is about somebody else");
            }
            claims.Add(more);
        }

        if (claims.First(provider.Subject) is { } subject && subject != link.Subject)
        {
            logger.LogError("{Provider} renewed the sign-in of {User} for somebody else", link.Provider, link.Username);
            return new ProviderAnswer(DirectoryAccountStatus.Disabled);
        }
        if (idToken is null && !new[] { provider.Subject, provider.RequiredClaim, provider.AdminClaim }.All(name => name.Length == 0 || claims.Has(name)))
        {
            // Few providers send no new token. Then a claim that is not there may have been taken away, or may only ever be in the token.
            logger.LogInformation("{Provider} does not say enough about {User} to go by, so their session gets a fixed end", link.Provider, link.Username);
            return new ProviderAnswer(DirectoryAccountStatus.Unknown);
        }
        return provider.MayEnter(claims)
            ? new ProviderAnswer(DirectoryAccountStatus.Active, provider.IsSiteAdmin(claims, link.Username))
            : new ProviderAnswer(DirectoryAccountStatus.Disabled);
    }

    public async Task<bool> RevokeAsync(string encryptedRefreshToken)
    {
        try
        {
            var address = (await ConfigurationAsync()).RevocationEndpoint;
            if (!string.IsNullOrEmpty(address) && crypto.TryDecrypt(encryptedRefreshToken, out var refreshToken, out _))
            {
                using var response = await PostAsync(address, new() { ["token"] = refreshToken, ["token_type_hint"] = "refresh_token" });
                if (!response.IsSuccessStatusCode)
                {
                    logger.LogInformation("The provider did not revoke a sign-in that has ended: {Status}", (int)response.StatusCode);
                }
            }
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.LogInformation("A sign-in that has ended could not be revoked at the provider: {Error}", Explain(ex));
            return !IsUnreachable(ex);
        }
    }

    /// <summary>Where somebody ends their session at the provider; null if it has no such page, or cannot be asked.</summary>
    public async Task<string?> SignOutAddressAsync()
    {
        try
        {
            var address = (await ConfigurationAsync()).EndSessionEndpoint;
            return !Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http") ? null
                : $"{address}{(uri.Query.Length > 0 ? '&' : '?')}client_id={Uri.EscapeDataString(provider.ClientId)}";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    // Not the caller's token, which stops everything when the site shuts down: an answer that
    // is on its way may hold the only refresh token that still works. The client has a time limit.
    private Task<OpenIdConnectConfiguration> ConfigurationAsync() => Options.ConfigurationManager!.GetConfigurationAsync(CancellationToken.None);

    private Task<HttpResponseMessage> PostAsync(string address, Dictionary<string, string> form)
    {
        form["client_id"] = provider.ClientId;
        form["client_secret"] = provider.ClientSecret;
        return Options.Backchannel.PostAsync(address, new FormUrlEncodedContent(form));
    }

    private async Task<ProviderClaims> UserInfoAsync(string address, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, address) { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", accessToken) } };
        using var response = await Options.Backchannel.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return response.Content.Headers.ContentType?.MediaType == "application/jwt" // over the same connection as everything else, so not checked again
            ? new ProviderClaims().Add(new JsonWebToken(await response.Content.ReadAsStringAsync()).Claims)
            : new ProviderClaims().Add(await JsonAsync(response));
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response)
    {
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            return document.RootElement.Clone();
        }
        catch (JsonException) when (!response.IsSuccessStatusCode)
        {
            return default; // a proxy's own page, perhaps
        }
    }

    private static string? Text(JsonElement answer, string name) =>
        answer.ValueKind == JsonValueKind.Object && answer.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>What went wrong, for the log: the cause, without what the libraries wrap around it. Holds no token or secret.</summary>
    internal static string Explain(Exception? ex)
    {
        while (ex?.InnerException is { } inner)
        {
            ex = inner;
        }
        return ex?.Data[HttpDocumentRetriever.StatusCode] is { } status ? $"it answered {(int)(HttpStatusCode)status}"
            : ex?.Message.ReplaceLineEndings(" ") ?? "no reason given";
    }

    /// <summary>No connection, or no answer in time. The library that reads the provider's description wraps it.</summary>
    internal static bool IsUnreachable(Exception? ex) => ex switch
    {
        null => false,
        HttpRequestException { StatusCode: null } or TaskCanceledException or TimeoutException => true,
        _ => IsUnreachable(ex.InnerException),
    };
}
