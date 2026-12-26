using System.Security.Cryptography;
using System.Text;
using Harpo.Services;

namespace Harpo.Security;

/// <summary>The OpenID Connect provider people sign in with (bound from <c>Auth:Oidc</c>). See docs/oidc-design.md.</summary>
public sealed class OidcOptions
{
    public const string Section = "Auth:Oidc";

    /// <summary>Where the provider sends people back to, after <see cref="PublicUrl"/>.</summary>
    public const string CallbackPath = "/signin-oidc";

    private const string DefaultScopes = "openid profile email";

    /// <summary>The provider's address, as it calls itself.</summary>
    public string Authority { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";

    /// <summary>Where people open Harpo. Asked for, as a request does not say it reliably behind a proxy.</summary>
    public string PublicUrl { get; set; } = "";

    /// <summary>What a new person is called in Harpo. Looked at the first time only.</summary>
    public string UsernameClaim { get; set; } = "";

    /// <summary>Their permanent id. Empty: <c>oid</c> for Entra ID, which gives every application another <c>sub</c>, or else <c>sub</c>.</summary>
    public string SubjectClaim { get; set; } = "";

    public string AdminClaim { get; set; } = "";
    public string AdminValue { get; set; } = "";
    /// <summary>Site admins by username in Harpo, with commas between them.</summary>
    public string AdminUsers { get; set; } = "";

    /// <summary>Who may sign in at all. Empty: everybody the provider lets in.</summary>
    public string RequiredClaim { get; set; } = "";
    public string RequiredValue { get; set; } = "";

    /// <summary>With spaces between them. Empty: the usual ones, and <c>offline_access</c> if the provider lists it.</summary>
    public string Scopes { get; set; } = "";

    /// <summary>What the button calls the provider.</summary>
    public string Name { get; set; } = "";

    /// <summary>
    /// Active Directory decides who is who and who is a site admin, and the provider only lets people in.
    /// What this class says about usernames and admins does not count then.
    /// </summary>
    public bool WithDirectory { get; init; }

    /// <summary>The settings that are there, but do nothing beside a directory.</summary>
    public IReadOnlyList<string> Unused => !WithDirectory ? []
        : new[] { (nameof(UsernameClaim), UsernameClaim), (nameof(AdminClaim), AdminClaim), (nameof(AdminValue), AdminValue), (nameof(AdminUsers), AdminUsers) }
            .Where(s => s.Item2.Length > 0).Select(s => $"{Section}:{s.Item1}").ToList();

    /// <summary>Whether anything says that this site means to use a provider.</summary>
    public bool IsSet => Authority.Length > 0 || ClientId.Length > 0;

    public string DisplayName => Name.Length > 0 ? Name : "single sign-on";
    public string Subject => SubjectClaim.Length > 0 ? SubjectClaim : IsEntra ? "oid" : "sub";
    public IReadOnlyList<string> ScopeList => Words(Scopes.Length > 0 ? Scopes : DefaultScopes);
    public IReadOnlyList<string> AdminList => WithDirectory ? [] : Words(AdminUsers.ToLowerInvariant());
    public bool CanHaveAdmins => WithDirectory || AdminClaim.Length > 0 || AdminList.Count > 0;

    /// <summary>The address behind the button. Always this one, as the browser has to come back to the one it left.</summary>
    public string StartUrl(string? returnUrl) => PublicUrl + ProviderSignIn.StartPath
        + (string.IsNullOrEmpty(returnUrl) ? "" : $"?ReturnUrl={Uri.EscapeDataString(returnUrl)}");

    private static List<string> Words(string text) => text.Split([' ', ',', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).ToList();

    private Uri? AuthorityUri => Uri.TryCreate(Authority, UriKind.Absolute, out var uri) ? uri : null;

    private bool IsEntra => AuthorityUri is { } uri
        && (uri.Host.EndsWith(".microsoftonline.com", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".microsoftonline.us", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".partner.microsoftonline.cn", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".ciamlogin.com", StringComparison.OrdinalIgnoreCase)
            || uri.Host.ToLowerInvariant() is "sts.windows.net" or "login.windows.net" or "login.microsoft.com");

    // For everybody with a Microsoft account. The last is the tenant that all personal ones belong to.
    private static readonly string[] EntraForEverybody = ["", "common", "organizations", "consumers", "9188040d-6c67-4c5b-b112-36a304b66dad"];

    // Claims that go to another person sooner or later, or that people change themselves.
    private static readonly string[] NotPermanent =
    [
        "email", "email_verified", "preferred_username", "upn", "unique_name", "username", "user_name", "login", "name", "nickname",
        "given_name", "family_name", "phone_number", "samaccountname", "onpremisessamaccountname", "groups", "roles",
        "mail", "emails", "email_address", "emailaddress", "primary_email", "verified_primary_email", "proxyaddresses",
    ];

    // Some claims have an address for a name, whose last part says what they are.
    private static bool IsPermanent(string claim) => !NotPermanent.Contains(claim.ToLowerInvariant().Split('/')[^1]);

    // Anybody can have an account with these. Not a complete list, but the ones somebody may well try.
    private static readonly string[] OpenToEverybody =
        ["accounts.google.com", "gitlab.com", "appleid.apple.com", "www.facebook.com", "www.linkedin.com", "slack.com", "api.login.yahoo.com"];

    /// <summary>Reads the settings, without the slips that are easily made. Checks nothing: see <see cref="Problems"/>.</summary>
    public static OidcOptions Read(IConfiguration configuration, bool withDirectory = false)
    {
        var section = configuration.GetSection(Section);
        var options = new OidcOptions { WithDirectory = withDirectory };
        var settings = typeof(OidcOptions).GetProperties().Where(p => p.PropertyType == typeof(string) && p.CanWrite).ToList();
        foreach (var text in settings)
        {
            text.SetValue(options, (section[text.Name] ?? "").Trim());
        }
        options._misread =
        [
            .. section.GetChildren().Where(s => !settings.Any(p => p.Name.Equals(s.Key, StringComparison.OrdinalIgnoreCase)))
                .Select(s => $"{Section}:{s.Key} is not a setting. Check how it is spelt."),
            .. section.GetChildren().Where(s => s.GetChildren().Any(c => !c.Key.Equals("File", StringComparison.OrdinalIgnoreCase)))
                .Select(s => $"{Section}:{s.Key} must be a single value."),
            // Auth__Oidc_RequiredClaim, with one underscore too few, is no part of the section.
            .. configuration.GetSection("Auth").GetChildren().Where(s => s.Key.StartsWith("Oidc", StringComparison.OrdinalIgnoreCase) && s.Key.Length > 4)
                .Select(s => $"Auth:{s.Key} is not a setting. Write Auth__Oidc__ with two underscores on both sides."),
        ];
        const string Document = "/.well-known/openid-configuration";
        if (options.Authority.EndsWith(Document, StringComparison.OrdinalIgnoreCase))
        {
            options.Authority = options.Authority[..^Document.Length];
        }
        options.PublicUrl = options.PublicUrl.TrimEnd('/');
        return options;
    }

    // Not passed over in silence: a RequiredClaim that is misspelt would let everybody in.
    private IReadOnlyList<string> _misread = [];

    /// <summary>
    /// Stands for the settings that say who may enter, who they are and who is a site admin. After
    /// a change everybody signs in again: not all can be asked about at the provider.
    /// </summary>
    public string SettingsStamp => _stamp ??= "sso " + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
        Authority, ClientId, Subject, AdminClaim, AdminValue, string.Join(' ', AdminList), RequiredClaim, RequiredValue, WithDirectory)))[..8]);
    private string? _stamp;

    /// <summary>Everything that keeps this from working, each with what to do about it.</summary>
    public IReadOnlyList<string> Problems()
    {
        var problems = new List<string>(_misread);
        void Need(string value, string name, string what)
        {
            if (value.Length == 0)
            {
                problems.Add($"{Section}:{name} is missing: {what}.");
            }
        }

        Need(Authority, nameof(Authority), "the address of the provider");
        Need(ClientId, nameof(ClientId), "the id the provider gave Harpo");
        Need(ClientSecret, nameof(ClientSecret), "the secret that belongs to the client id");
        Need(PublicUrl, nameof(PublicUrl), "the address at which people open Harpo, such as https://harpo.example.com");
        if (!WithDirectory)
        {
            Need(UsernameClaim, nameof(UsernameClaim), "the claim with the username, such as preferred_username");
        }
        if (Authority.Length > 0 && !IsSafeAddress(Authority))
        {
            problems.Add($"{Section}:Authority must be an https:// address.");
        }
        if (PublicUrl.Length > 0 && (!IsSafeAddress(PublicUrl) || new Uri(PublicUrl) is not { AbsolutePath: "/", Query: "", Fragment: "", UserInfo: "" }))
        {
            problems.Add($"{Section}:PublicUrl must be an https:// address without a path. Only localhost may use http://.");
        }
        if (!WithDirectory && (AdminClaim.Length > 0) != (AdminValue.Length > 0))
        {
            problems.Add($"{Section}:AdminClaim and {Section}:AdminValue belong together: set both or neither.");
        }
        if ((RequiredClaim.Length > 0) != (RequiredValue.Length > 0))
        {
            problems.Add($"{Section}:RequiredClaim and {Section}:RequiredValue belong together: set both or neither.");
        }
        if (!IsPermanent(SubjectClaim)
            || (SubjectClaim.Length > 0 && SubjectClaim == UsernameClaim && SubjectClaim is not ("sub" or "oid")))
        {
            problems.Add($"{Section}:SubjectClaim must be an id that the provider never changes and never gives to anybody else. "
                + $"With '{SubjectClaim}', the next person to get it would get the first one's passwords. Leave it out unless you need another than {new OidcOptions { Authority = Authority }.Subject}.");
        }
        if (!ScopeList.Contains("openid"))
        {
            problems.Add($"{Section}:Scopes must include openid.");
        }
        if (AuthorityUri is { } uri)
        {
            if (IsEntra && EntraForEverybody.Contains(uri.AbsolutePath.Split('/')[1].ToLowerInvariant()))
            {
                problems.Add($"{Section}:Authority lets in people of every organization. Use the address with your own tenant id: "
                    + "https://login.microsoftonline.com/<tenant-id>/v2.0.");
            }
            if (OpenToEverybody.Contains(uri.Host.ToLowerInvariant()) && RequiredClaim.Length == 0)
            {
                problems.Add($"Anybody can have an account at {uri.Host}. Set {Section}:RequiredClaim and {Section}:RequiredValue to say who may "
                    + "sign in: for Google Workspace, hd and your domain.");
            }
        }
        return problems;
    }

    private static bool IsSafeAddress(string address) => Uri.TryCreate(address, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    // ---- what the claims say about somebody ----

    public bool MayEnter(ProviderClaims claims) => RequiredClaim.Length == 0 || claims.Has(RequiredClaim, RequiredValue);

    public bool IsSiteAdmin(ProviderClaims claims, string username) => !WithDirectory
        && ((AdminClaim.Length > 0 && claims.Has(AdminClaim, AdminValue)) || AdminList.Contains(username));

    /// <summary>Whether the name is an address that the provider says is not known to be theirs.</summary>
    public bool IsUnverified(ProviderClaims claims) =>
        !WithDirectory && UsernameClaim == "email" && claims.First("email_verified") is { } verified && !verified.Equals("true", StringComparison.OrdinalIgnoreCase);

    /// <summary>The person the claims are about; null if their permanent id is not among them.</summary>
    public ProviderPerson? PersonOf(string issuer, ProviderClaims claims)
    {
        var subject = claims.First(Subject);
        return string.IsNullOrEmpty(subject) || issuer.Length == 0 ? null : new ProviderPerson(
            issuer, subject, IsUnverified(claims) ? "" : (WithDirectory
                ? claims.First("preferred_username") ?? claims.First("email") // only for a site admin to know them by
                : claims.First(UsernameClaim)) ?? "",
            claims.First("name") ?? $"{claims.First("given_name")} {claims.First("family_name")}".Trim());
    }
}
