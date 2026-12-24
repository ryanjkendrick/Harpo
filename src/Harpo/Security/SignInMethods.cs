namespace Harpo.Security;

/// <summary>Who can sign in at this site, from <c>Auth:Mode</c> and <c>Auth:LocalAccounts</c>.</summary>
/// <param name="Provider">People from an OpenID Connect provider; see <see cref="OidcOptions"/>.</param>
public sealed record SignInMethods(bool Directory, bool LocalAccounts, bool Development = false, bool Provider = false)
{
    /// <summary>Local accounts and nothing else: the site needs one of its own before anybody can sign in.</summary>
    public bool OnlyLocalAccounts => LocalAccounts && !Directory && !Provider;

    /// <summary>Whether a username and a password can let anybody in.</summary>
    public bool Passwords => Directory || LocalAccounts || Development;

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
        if (provider && !mode.Equals("Oidc", StringComparison.OrdinalIgnoreCase))
        {
            // Nobody should believe that single sign-on is in force when it is not.
            throw new InvalidOperationException(mode.Equals("Ldap", StringComparison.OrdinalIgnoreCase)
                ? "Auth:Oidc is set, but this version cannot use a provider together with Active Directory. Set Auth:Mode to Oidc, or take the Auth:Oidc settings out."
                : $"Auth:Oidc is set, but Auth:Mode is '{mode}', which does not use it. Set Auth:Mode to Oidc, or take the Auth:Oidc settings out.");
        }
        return mode.ToLowerInvariant() switch
        {
            "oidc" => new SignInMethods(Directory: false, LocalAccounts: configuration.GetValue("Auth:LocalAccounts", false), Provider: true),
            "local" => new SignInMethods(Directory: false, LocalAccounts: true),
            "ldap" => new SignInMethods(Directory: true, LocalAccounts: configuration.GetValue("Auth:LocalAccounts", false)),
            "development" => new SignInMethods(Directory: false, LocalAccounts: false, Development: true),
            _ => throw new InvalidOperationException(
                $"Auth:Mode is '{mode}', which Harpo does not know. Use Local, Ldap, Oidc or Development."),
        };
    }
}
