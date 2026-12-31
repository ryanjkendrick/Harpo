using System.Text.RegularExpressions;

namespace Harpo.Extension;

/// <summary>The browser extension (<c>Harpo:Extension</c>).</summary>
public class ExtensionOptions
{
    /// <summary>Whether it can be connected. Off also ends the connections there are.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>For extensions that people build themselves: their ids, separated by commas, spaces or line breaks. Removing an id also ends the connections of that extension.</summary>
    public string AllowedIds { get; set; } = "";
}

/// <summary>
/// Where a code for the extension may be sent. Browsers keep these addresses for one extension each:
/// nothing is ever loaded from them, and no website can have one.
/// </summary>
public sealed partial record ExtensionAddress(string Id, string Origin, string Browser)
{
    /// <summary>Harpo's own. None yet: the stores give out the ids.</summary>
    internal static readonly string[] Official = [];

    public bool IsOfficial => Official.Contains(Id);

    /// <summary>The extension that receives what is sent to <paramref name="address"/>; null if that is not an extension's.</summary>
    public static ExtensionAddress? Of(string? address) =>
        address is null ? null
        : Chromium().Match(address) is { Success: true } chromium ? new(chromium.Groups[1].Value, address[..address.LastIndexOf('/')], "Chrome, Edge or a similar browser")
        : Firefox().Match(address) is { Success: true } firefox ? new(firefox.Groups[1].Value, address[..address.LastIndexOf('/')], "Firefox")
        : null;

    public static bool IsId(string id) => Of($"https://{id}.chromiumapp.org/") is not null || Of($"https://{id}.extensions.allizom.org/") is not null;

    [GeneratedRegex(@"\Ahttps://([a-p]{32})\.chromiumapp\.org/[A-Za-z0-9_-]{0,40}\z")]
    private static partial Regex Chromium();

    [GeneratedRegex(@"\Ahttps://([0-9a-f]{40})\.extensions\.allizom\.org/[A-Za-z0-9_-]{0,40}\z")]
    private static partial Regex Firefox();
}
