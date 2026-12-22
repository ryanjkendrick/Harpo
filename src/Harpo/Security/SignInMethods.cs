namespace Harpo.Security;

/// <summary>Who can sign in at this site, from <c>Auth:Mode</c> and <c>Auth:LocalAccounts</c>.</summary>
public sealed record SignInMethods(bool Directory, bool LocalAccounts, bool Development = false)
{
    /// <summary>Local accounts and nothing else: the site needs one of its own before anybody can sign in.</summary>
    public bool OnlyLocalAccounts => LocalAccounts && !Directory;

    public static SignInMethods Resolve(IConfiguration configuration)
    {
        var mode = configuration["Auth:Mode"]?.Trim() ?? "";
        if (mode.Length == 0)
        {
            // A site that names a server means to use it. One that names neither
            // did not start at all before local accounts, so this changes nobody's.
            mode = string.IsNullOrWhiteSpace(configuration["Auth:Ldap:Server"]) ? "Local" : "Ldap";
        }
        return mode.ToLowerInvariant() switch
        {
            "local" => new SignInMethods(Directory: false, LocalAccounts: true),
            "ldap" => new SignInMethods(Directory: true, LocalAccounts: configuration.GetValue("Auth:LocalAccounts", false)),
            "development" => new SignInMethods(Directory: false, LocalAccounts: false, Development: true),
            _ => throw new InvalidOperationException(
                $"Auth:Mode is '{mode}', which Harpo does not know. Use Local, Ldap or Development."),
        };
    }
}
