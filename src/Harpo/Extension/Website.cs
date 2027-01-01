using Harpo.Services;

namespace Harpo.Extension;

/// <summary>How the website an entry was saved for relates to the one somebody is on. Only the first two can be filled in.</summary>
public enum WebsiteMatch
{
    None,
    Same,

    /// <summary>The page's address is below the saved one, as login.example.com is below example.com. Asks first.</summary>
    Similar,

    /// <summary>The same address, but saved with https and opened without: the password would travel unencrypted.</summary>
    NotEncrypted,

    /// <summary>The same address with another port, which can be another program.</summary>
    OtherPort,
}

/// <summary>What a browser calls an origin: scheme, host and port.</summary>
public sealed record Website
{
    private readonly string _scheme, _host;
    private readonly int _port;
    private readonly bool _isName, _isDefaultPort;

    private Website(Uri uri, string host)
    {
        (_scheme, _host, _port, _isDefaultPort) = (uri.Scheme, host, uri.Port, uri.IsDefaultPort);
        _isName = uri.HostNameType is UriHostNameType.Dns or UriHostNameType.Basic;
    }

    public override string ToString() => $"{_scheme}://{_host}{(_isDefaultPort ? "" : $":{_port}")}";

    /// <summary>The website of an entry, whose address is a line of free text. Null if it has none.</summary>
    public static Website? OfEntry(string url) => Parse(VaultService.NormalizeUrl(url))?.Website;

    /// <summary>What the extension names: the origin and nothing more. Null if it is something else.</summary>
    public static Website? OfPage(string? origin) =>
        origin is { Length: <= 300 } && Parse(origin) is ({ UserInfo: "", PathAndQuery: "/", Fragment: "" }, var website) ? website : null;

    private static (Uri Uri, Website Website)? Parse(string address)
    {
        try
        {
            return Uri.TryCreate(address, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
                && (uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6
                    // Not good names for a host, but browsers take them: _test.example.com
                    || (uri.HostNameType == UriHostNameType.Basic && uri.Host.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')))
                // As browsers write names in other alphabets: xn--…
                && (uri.HostNameType == UriHostNameType.Dns ? uri.IdnHost : uri.Host).ToLowerInvariant() is { Length: > 0 } host
                ? (uri, new Website(uri, host)) : null;
        }
        catch (UriFormatException)
        {
            // Some names that TryCreate lets through cannot be written like that, such as one with an invisible
            // character in it. Anybody can save one, and it must not get in the way of the other entries.
            return null;
        }
    }

    /// <summary>For an entry saved for this website: whether it is for the page.</summary>
    public WebsiteMatch Match(Website page)
    {
        var same = WithoutWww == page.WithoutWww;
        // One way only. A name without a dot is a whole top-level domain, or a device on the network. With www. it
        // stands for itself: www.gov.uk is not for everything below gov.uk, which belongs to many.
        if (!same && !(_isName && page._isName && _host.Contains('.') && page._host.EndsWith("." + _host, StringComparison.Ordinal)))
        {
            return WebsiteMatch.None;
        }
        if (_scheme == Uri.UriSchemeHttps && page._scheme == Uri.UriSchemeHttp)
        {
            return same ? WebsiteMatch.NotEncrypted : WebsiteMatch.None;
        }
        // Saved without https long ago, and the website has it now: that is only better.
        if (_port != page._port && !(_isDefaultPort && page._isDefaultPort))
        {
            return same ? WebsiteMatch.OtherPort : WebsiteMatch.None;
        }
        return same ? WebsiteMatch.Same : WebsiteMatch.Similar;
    }

    private string WithoutWww => _isName && _host.StartsWith("www.", StringComparison.Ordinal) && _host.IndexOf('.', 4) > 0 ? _host[4..] : _host;
}

/// <summary>What the extension wants a password or code for.</summary>
/// <param name="Page">The website it is filled in at; null if it is copied.</param>
/// <param name="SimilarToo">The person has been asked about a similar address, and agreed.</param>
public sealed record ExtensionUse(Website? Page = null, bool SimilarToo = false)
{
    /// <summary>For the audit trail. Throws <see cref="OtherWebsiteException"/> if the entry was saved for another website.</summary>
    /// <param name="isPersonal">In a personal vault: site administrators read the trail, and which website it is stays with the owner.</param>
    public string Check(string url, bool isPersonal)
    {
        if (Page is null)
        {
            return "with the browser extension";
        }
        var saved = Website.OfEntry(url);
        var match = saved?.Match(Page) ?? WebsiteMatch.None;
        return match == WebsiteMatch.Same || (match == WebsiteMatch.Similar && SimilarToo)
            ? isPersonal ? "filled in with the browser extension"
                : $"filled in at {Page}{(match == WebsiteMatch.Similar ? $", saved for {saved}" : "")}, with the browser extension"
            : throw new OtherWebsiteException(match, saved);
    }
}

/// <summary>A password is not filled in, as its entry was saved for another website or a similar one that nobody was asked about.</summary>
public sealed class OtherWebsiteException(WebsiteMatch match, Website? saved)
    : Exception(saved is null ? "This entry has no website." : $"This entry was saved for {saved}.")
{
    public WebsiteMatch Match { get; } = match;
    public Website? Saved { get; } = saved;
}
