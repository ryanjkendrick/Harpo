using Harpo.Data;
using Harpo.Security;

namespace Harpo.Services;

/// <summary>What the provider said when asked again about someone who is signed in.</summary>
/// <param name="Status">As from a directory; <see cref="DirectoryAccountStatus.Unknown"/> if it does not say enough to go by.</param>
/// <param name="EncryptedRefreshToken">The one to ask with next time, if it is another one. It counts whatever the status: the old one may be used up.</param>
/// <param name="IsDown">It could not be reached at all, so there is no point in asking about the next person.</param>
public sealed record ProviderAnswer(
    DirectoryAccountStatus Status, bool IsSiteAdmin = false, string? EncryptedRefreshToken = null, bool IsDown = false);

/// <summary>Asks an OpenID Connect provider about the sessions it opened.</summary>
public interface IProviderSessions
{
    /// <summary>Stands for the settings that say who may enter and as what. A session opened under others ends.</summary>
    string SettingsStamp { get; }

    /// <summary>Whether the person with this link may stay. Trouble is reported as <see cref="DirectoryAccountStatus.Unavailable"/>, not thrown.</summary>
    Task<ProviderAnswer> RecheckAsync(SignInLink link, string encryptedRefreshToken);

    /// <summary>Makes a refresh token worthless, where the provider allows that. False if the provider could not be reached.</summary>
    Task<bool> RevokeAsync(string encryptedRefreshToken);
}
