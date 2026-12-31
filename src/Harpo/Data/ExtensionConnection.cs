namespace Harpo.Data;

/// <summary>
/// The browser extension of somebody who is signed in. It counts only while their session
/// (<see cref="UserSession"/>) is there, and there is one for each. Like the session it belongs to
/// this site and is never replicated.
/// </summary>
public class ExtensionConnection
{
    public Guid Id { get; set; }
    public string SessionId { get; set; } = "";
    /// <summary>SHA-256 of the token, which only the extension has. It is random, so there is nothing to guess.</summary>
    public string TokenHash { get; set; } = "";
    /// <summary>Which extension it is: it stops working when the site no longer allows that one.</summary>
    public string ExtensionId { get; set; } = "";
    /// <summary>For people to tell their browsers apart.</summary>
    public string Browser { get; set; } = "";
    public DateTime ConnectedAtUtc { get; set; }
    /// <summary>Updated at most once a minute.</summary>
    public DateTime LastUsedAtUtc { get; set; }
}
