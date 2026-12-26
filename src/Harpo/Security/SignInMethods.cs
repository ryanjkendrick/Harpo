namespace Harpo.Security;

/// <summary>Who can sign in at this site, from <c>Auth:Mode</c> and <c>Auth:LocalAccounts</c>.</summary>
/// <param name="Provider">People from an OpenID Connect provider; see <see cref="OidcOptions"/>.</param>
/// <param name="ProofOnly">
/// <c>Auth:Ldap:PasswordSignIn=false</c>: a directory password opens nothing by itself, and only says who
/// somebody is the first time they come through the provider.
/// </param>
public sealed record SignInMethods(bool Directory, bool LocalAccounts, bool Development = false, bool Provider = false, bool ProofOnly = false)
{
    /// <summary>Local accounts and nothing else: the site needs one of its own before anybody can sign in.</summary>
    public bool OnlyLocalAccounts => LocalAccounts && !Directory && !Provider;

    /// <summary>Whether a username and a password can let anybody in.</summary>
    public bool Passwords => DirectoryPasswords || LocalAccounts || Development;

    /// <summary>Whether a directory password can.</summary>
    public bool DirectoryPasswords => Directory && !ProofOnly;

    /// <summary>
    /// The provider lets people in, and the directory says who they are, whether they are still there
    /// and who is a site admin. Without a directory, the provider says all of that.
    /// </summary>
    public bool ProviderWithDirectory => Provider && Directory;

    public static SignInMethods Resolve(IConfiguration configuration)
    {
        var mode = configuration["Auth:Mode"]?.Trim() ?? "";
        var provider = OidcOptions.Read(configuration).IsSet;
        if (mode.Length == 0)
        {
            // A site that names a server means to use it. One that names neither
            // did not start at all before local accounts, so this changes nobody's.
            mode = !string.IsNullOrWhiteSpace(configuration["Auth:Ldap:Server"]) ? "Ldap" : provider ? "Oidc" : "Local";
        }
        var ldap = mode.Equals("Ldap", StringComparison.OrdinalIgnoreCase);
        if (provider && !ldap && !mode.Equals("Oidc", StringComparison.OrdinalIgnoreCase))
        {
            // Nobody should believe that single sign-on is in force when it is not.
            throw new InvalidOperationException(
                $"Auth:Oidc is set, but Auth:Mode is '{mode}', which does not use it. Set Auth:Mode to Oidc, or to Ldap to use it together with Active Directory, or take the Auth:Oidc settings out.");
        }
        if (provider && ldap && string.IsNullOrWhiteSpace(configuration["Auth:Ldap:ServiceUser"]))
        {
            throw new InvalidOperationException(
                "Auth:Ldap:ServiceUser is missing. With single sign-on, Harpo gets no password to ask Active Directory with, so it needs an account of its own that may read there.");
        }
        var proofOnly = !configuration.GetValue("Auth:Ldap:PasswordSignIn", true);
        if (proofOnly && !(provider && ldap))
        {
            throw new InvalidOperationException(
                "Auth:Ldap:PasswordSignIn is false, which needs both Active Directory and a provider: Auth:Mode set to Ldap, and the Auth:Oidc settings. Without them nobody from Active Directory could sign in.");
        }
        return mode.ToLowerInvariant() switch
        {
            "oidc" => new SignInMethods(Directory: false, LocalAccounts: configuration.GetValue("Auth:LocalAccounts", false), Provider: true),
            "local" => new SignInMethods(Directory: false, LocalAccounts: true),
            "ldap" => new SignInMethods(Directory: true, LocalAccounts: configuration.GetValue("Auth:LocalAccounts", false), Provider: provider, ProofOnly: proofOnly),
            "development" => new SignInMethods(Directory: false, LocalAccounts: false, Development: true),
            _ => throw new InvalidOperationException(
                $"Auth:Mode is '{mode}', which Harpo does not know. Use Local, Ldap, Oidc or Development."),
        };
    }
}
