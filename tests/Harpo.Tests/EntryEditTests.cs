using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Tests;

/// <summary>Two people with the same entry open in the editor (VaultService.UpdateEntryAsync with <c>seen</c>).</summary>
public class EntryEditTests : IDisposable
{
    private const string Secret = "JBSWY3DPEHPK3PXP", OtherSecret = "GEZDGNBVGY3TQOJQ";
    private readonly TestSite _site = new("alpha");
    private static readonly UserContext Alice = TestSite.User("alice"), Bob = TestSite.User("bob");

    public void Dispose() => _site.Dispose();

    private async Task<EntryView> OpenAsync(string icon = "🛠️", string totp = "")
    {
        var group = await _site.Groups.CreateGroupAsync(Alice, "Infra", "");
        await _site.Groups.AddMemberAsync(Alice, group.Id, "bob", "Bob", GroupRole.Member);
        var entry = await _site.Vault.CreateEntryAsync(Alice, group.Id, "Router", icon, "router.example", "root", "rack 4", "pw", totp);
        return await _site.Vault.GetEntryAsync(Alice, entry.Id);
    }

    /// <summary>Saves the dialog of somebody who opened it at <paramref name="seen"/> and changed only what is given.</summary>
    private Task SaveAsync(UserContext user, EntryView seen, string? name = null, string? icon = null, string? url = null,
        string? username = null, string? notes = null, string totp = "", bool removeTotp = false) =>
        _site.Vault.UpdateEntryAsync(user, seen.Entry.Id, name ?? seen.Entry.Name, icon ?? (seen.Entry.Icon.Length == 0 ? "🔐" : seen.Entry.Icon),
            url ?? seen.Entry.Url, username ?? seen.Entry.Username, notes ?? seen.Notes, totp, removeTotp, seen: seen);

    private async Task<EntryFields> StoredAsync(EntryView view)
    {
        var now = await _site.Vault.GetEntryAsync(Alice, view.Entry.Id);
        return new(now.Entry.Name, now.Entry.Icon, now.Entry.Url, now.Entry.Username, now.Notes);
    }

    [Fact]
    public async Task Changes_to_different_fields_are_all_kept()
    {
        var seen = await OpenAsync();
        await SaveAsync(Bob, seen, name: "Core router", icon: "🌐", username: "admin", notes: "recovery codes 1 2 3");

        await SaveAsync(Alice, seen, url: "https://10.0.0.1");

        Assert.Equal(new EntryFields("Core router", "🌐", "https://10.0.0.1", "admin", "recovery codes 1 2 3"), await StoredAsync(seen));
    }

    [Theory]
    [InlineData("name")]
    [InlineData("icon")]
    [InlineData("url")]
    [InlineData("username")]
    [InlineData("notes")]
    public async Task If_both_changed_the_same_field_nothing_is_saved_until_they_have_seen_it(string field)
    {
        var seen = await OpenAsync();
        string? In(string f, string value) => f == field ? value : null;
        await SaveAsync(Bob, seen, In("name", "bobs"), In("icon", "🐘"), In("url", "https://bobs"), In("username", "bobs"), In("notes", "bobs"));
        // Bob has changed another field as well, which Alice has not.
        var bobs = await _site.Vault.GetEntryAsync(Bob, seen.Entry.Id);
        await SaveAsync(Bob, bobs, username: field == "username" ? null : "root2", notes: field == "username" ? "rack 5" : null);
        var before = await StoredAsync(seen);

        var refused = await Assert.ThrowsAsync<EntryChangedException>(() => SaveAsync(Alice, seen,
            In("name", "mine"), In("icon", "🐇"), In("url", "https://mine"), In("username", "mine"), In("notes", "mine")));

        Assert.Equal([field], refused.Fields);
        Assert.StartsWith("bob changed this entry", refused.Message);
        Assert.Equal(before, await StoredAsync(seen));

        // The dialog now holds that, and she saves again: hers in the one field, his in the other.
        var m = refused.Merged;
        await _site.Vault.UpdateEntryAsync(Alice, seen.Entry.Id, m.Name, m.Icon, m.Url, m.Username, m.Notes, seen: refused.Now);
        Assert.Equal(new EntryFields(
            In("name", "mine") ?? before.Name, In("icon", "🐇") ?? before.Icon, In("url", "https://mine") ?? before.Url,
            In("username", "mine") ?? before.Username, In("notes", "mine") ?? before.Notes), await StoredAsync(seen));
        Assert.NotEqual("rack 4 and root", $"{before.Notes} and {before.Username}");
    }

    [Fact]
    public async Task The_same_change_twice_is_no_clash_and_notes_can_still_be_emptied()
    {
        var seen = await OpenAsync(icon: "");
        await SaveAsync(Bob, seen, notes: "rack 5");
        await SaveAsync(Alice, seen, notes: "rack 5 ");
        Assert.Equal("rack 5", (await StoredAsync(seen)).Notes);

        await SaveAsync(Alice, await _site.Vault.GetEntryAsync(Alice, seen.Entry.Id), notes: "");
        Assert.Equal("", (await StoredAsync(seen)).Notes);
    }

    [Theory]
    [InlineData("https://10.0.0.1")]
    [InlineData("")]
    public async Task A_url_stored_without_a_scheme_can_be_changed(string url)
    {
        var opened = await OpenAsync();
        await using (var db = _site.Db.CreateDbContext())
        {
            (await db.PasswordEntries.SingleAsync()).Url = "router.local"; // as 0.1.0 stored it
            await db.SaveChangesAsync();
        }
        var seen = await _site.Vault.GetEntryAsync(Alice, opened.Entry.Id);

        await SaveAsync(Alice, seen, name: "Core router");
        await SaveAsync(Alice, seen, url: url);

        Assert.Equal(url, (await StoredAsync(seen)).Url);
    }

    [Fact]
    public async Task Saving_gives_a_url_stored_without_a_scheme_its_scheme()
    {
        var opened = await OpenAsync();
        await using (var db = _site.Db.CreateDbContext())
        {
            (await db.PasswordEntries.SingleAsync()).Url = "router.local";
            await db.SaveChangesAsync();
        }
        await SaveAsync(Alice, await _site.Vault.GetEntryAsync(Alice, opened.Entry.Id), url: "https://router.local");
        Assert.Equal("https://router.local", (await StoredAsync(opened)).Url);
    }

    [Fact]
    public async Task A_new_password_is_saved_with_the_fields_or_not_at_all()
    {
        var seen = await OpenAsync();
        await SaveAsync(Bob, seen, notes: "bobs");

        Task SaveWithPassword(string notes, EntryView from) => _site.Vault.UpdateEntryAsync(Alice, seen.Entry.Id, seen.Entry.Name,
            seen.Entry.Icon, seen.Entry.Url, seen.Entry.Username, notes, seen: from, newPassword: "new");

        var refused = await Assert.ThrowsAsync<EntryChangedException>(() => SaveWithPassword("mine", seen));
        Assert.Equal("pw", await _site.Vault.RevealPasswordAsync(Alice, seen.Entry.Id));

        await SaveWithPassword("mine", refused.Now);
        Assert.Equal("new", await _site.Vault.RevealPasswordAsync(Alice, seen.Entry.Id));
        Assert.Equal("mine", (await StoredAsync(seen)).Notes);
        await using var db = _site.Db.CreateDbContext();
        Assert.Equal(2, await db.PasswordRevisions.CountAsync());
    }

    [Fact]
    public async Task Removing_a_two_factor_secret_twice_is_no_clash()
    {
        var seen = await OpenAsync(totp: Secret);
        await SaveAsync(Bob, seen, removeTotp: true);
        await SaveAsync(Alice, seen, name: "Core router", removeTotp: true);
        Assert.Equal("Core router", (await StoredAsync(seen)).Name);
    }

    [Fact]
    public async Task A_changed_two_factor_secret_is_not_replaced_or_removed_unseen()
    {
        var seen = await OpenAsync(totp: Secret);
        await SaveAsync(Bob, seen, totp: OtherSecret);

        await SaveAsync(Alice, seen, name: "Core router"); // a blank field keeps his
        Assert.Equal(["totp"], (await Assert.ThrowsAsync<EntryChangedException>(() => SaveAsync(Alice, seen, removeTotp: true))).Fields);
        var refused = await Assert.ThrowsAsync<EntryChangedException>(() => SaveAsync(Alice, seen, totp: Secret));
        await using (var db = _site.Db.CreateDbContext())
        {
            Assert.Equal(OtherSecret, _site.Crypto.Decrypt((await db.PasswordEntries.SingleAsync()).EncryptedTotpSecret!));
        }

        await SaveAsync(Alice, refused.Now, removeTotp: true);
        Assert.Null((await _site.Vault.GetEntryAsync(Alice, seen.Entry.Id)).Entry.EncryptedTotpSecret);
    }

    [Fact]
    public async Task Notes_this_site_cannot_read_stay_unless_they_are_replaced_knowingly()
    {
        var seen = await OpenAsync();
        var foreign = ProtectedNotes.Marker + new CryptoService("another key").Encrypt("theirs");
        await using (var db = _site.Db.CreateDbContext())
        {
            (await db.PasswordEntries.SingleAsync()).EncryptedNotes = foreign;
            await db.SaveChangesAsync();
        }

        await SaveAsync(Alice, seen, name: "Core router");
        var refused = await Assert.ThrowsAsync<EntryChangedException>(() => SaveAsync(Alice, seen, notes: "mine"));
        Assert.Equal(["notes"], refused.Fields);
        Assert.True(refused.Now.NotesUnreadable);
        await using (var db = _site.Db.CreateDbContext())
        {
            Assert.Equal(foreign, (await db.PasswordEntries.SingleAsync()).EncryptedNotes);
        }
        await SaveAsync(Alice, refused.Now, notes: "mine");
        Assert.Equal("mine", (await StoredAsync(seen)).Notes);
    }

    [Fact]
    public async Task Opening_an_entry_needs_the_same_rights_as_the_vault()
    {
        var seen = await OpenAsync();
        await Assert.ThrowsAsync<VaultAccessDeniedException>(() => _site.Vault.GetEntryAsync(TestSite.User("carol"), seen.Entry.Id));
        await _site.Vault.DeleteEntryAsync(Bob, seen.Entry.Id);
        await Assert.ThrowsAsync<VaultNotFoundException>(() => _site.Vault.GetEntryAsync(Alice, seen.Entry.Id));
    }
}
