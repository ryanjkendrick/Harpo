using Harpo.Data;
using Harpo.Replication;
using Harpo.Security;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace Harpo.Tests;

/// <summary>The account tables between sites: merging, sites on a version without them, and the master key.</summary>
public class AccountReplicationTests : IDisposable
{
    private static readonly UserContext Root = TestSite.User("root", siteAdmin: true);

    private readonly ManualTime _clock = new();
    private readonly TestSite _hq;
    private readonly TestSite _branch;

    public AccountReplicationTests()
    {
        _hq = new TestSite("hq", _clock);
        _branch = new TestSite("branch", _clock);
    }

    public void Dispose()
    {
        _hq.Dispose();
        _branch.Dispose();
    }

    private static async Task<Guid> AddAccountAsync(TestSite site, string username, bool siteAdmin = false)
    {
        var id = Guid.NewGuid();
        await using var db = site.Db.CreateDbContext();
        db.Accounts.Add(new Account { Id = id, Username = username, DisplayName = username, IsSiteAdmin = siteAdmin });
        db.AccountPasswords.Add(new AccountPassword { Id = id, EncryptedHash = site.Crypto.Encrypt($"hash of {username}") });
        db.SecondFactors.Add(new SecondFactor
        {
            Id = DeterministicGuid.For("second-factor", username), Username = username,
            EncryptedSecret = site.Crypto.Encrypt($"secret of {username}"), KeyId = Guid.NewGuid(),
        });
        db.RecoveryCodeSets.Add(new RecoveryCodeSet { Id = Guid.NewGuid(), Username = username, Hashes = "a\nb" });
        db.UsedRecoveryCodes.Add(new UsedRecoveryCode { Id = Guid.NewGuid(), Username = username });
        db.CodeRemovals.Add(new CodeRemoval { Id = Guid.NewGuid(), Username = username, RemovedBy = "ada", RemovedAtUtc = site.Time.GetUtcNow().UtcDateTime });
        await db.SaveChangesAsync();
        return id;
    }

    private static async Task EditAsync(TestSite site, Func<HarpoDbContext, Task> edit)
    {
        await using var db = site.Db.CreateDbContext();
        await edit(db);
        await db.SaveChangesAsync();
    }

    private static Task SetDisabledAsync(TestSite site, Guid id, bool disabled) => EditAsync(site, async db =>
    {
        var state = await db.AccountStates.SingleOrDefaultAsync(x => x.Id == id);
        if (state is null)
        {
            db.AccountStates.Add(state = new AccountState { Id = id });
        }
        state.IsDisabled = disabled;
    });

    /// <summary>Everything about the accounts a site holds, stamps included, for comparing two sites.</summary>
    private static async Task<List<string>> DumpAsync(TestSite site)
    {
        await using var db = site.Db.CreateDbContext();
        var rows = new List<IReplicatedRow>();
        rows.AddRange(await db.Accounts.ToListAsync());
        rows.AddRange(await db.AccountStates.ToListAsync());
        rows.AddRange(await db.AccountPasswords.ToListAsync());
        rows.AddRange(await db.SecondFactors.ToListAsync());
        rows.AddRange(await db.RecoveryCodeSets.ToListAsync());
        rows.AddRange(await db.UsedRecoveryCodes.ToListAsync());
        rows.AddRange(await db.CodeRemovals.ToListAsync());
        return rows.Select(r => r.GetType().Name + System.Text.Json.JsonSerializer.Serialize(r, r.GetType())).Order().ToList();
    }

    private static async Task<int> CountAsync(TestSite site)
    {
        await using var db = site.Db.CreateDbContext();
        return await db.Accounts.CountAsync();
    }

    /// <summary>A pull as a site on 0.9 makes it: it does not mention accounts and drops what it does not know.</summary>
    private static async Task<PullResponse> PullAsOldVersionAsync(TestSite old, TestSite source)
    {
        var response = await source.Engine.BuildResponseAsync(
            new PullRequest { SiteId = old.SiteId, Vector = await old.Engine.GetVectorAsync() });
        await old.Engine.ApplyAsync(response);
        return response;
    }

    [Fact]
    public async Task Every_account_table_arrives_whole_and_a_second_pull_brings_nothing()
    {
        var id = await AddAccountAsync(_hq, "ann", siteAdmin: true);
        await SetDisabledAsync(_hq, id, true);

        await _branch.PullFromAsync(_hq, viaJson: true);

        var held = await DumpAsync(_branch);
        Assert.Equal(7, held.Count);
        Assert.Equal(await DumpAsync(_hq), held);
        Assert.Equal(0, (await _hq.Engine.BuildResponseAsync(await _branch.Engine.BuildRequestAsync())).RowCount);
    }

    [Fact]
    public async Task Disabling_survives_a_later_password_change_and_a_later_loss_of_admin_rights_elsewhere()
    {
        var id = await AddAccountAsync(_hq, "ann", siteAdmin: true);
        await _branch.PullFromAsync(_hq);

        await SetDisabledAsync(_hq, id, true);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await EditAsync(_branch, async db =>
        {
            (await db.AccountPasswords.SingleAsync()).EncryptedHash = _branch.Crypto.Encrypt("new hash");
            (await db.Accounts.SingleAsync()).IsSiteAdmin = false;
        });
        await _branch.PullFromAsync(_hq);
        await _hq.PullFromAsync(_branch);

        foreach (var site in new[] { _hq, _branch })
        {
            await using var db = site.Db.CreateDbContext();
            Assert.True((await db.AccountStates.SingleAsync()).IsDisabled);
            Assert.False((await db.Accounts.SingleAsync()).IsSiteAdmin);
            Assert.Equal("new hash", site.Crypto.Decrypt((await db.AccountPasswords.SingleAsync()).EncryptedHash));
        }
        Assert.Equal(await DumpAsync(_hq), await DumpAsync(_branch));
    }

    [Fact]
    public async Task The_newest_of_two_changes_to_one_row_wins_on_both_sites()
    {
        var id = await AddAccountAsync(_hq, "ann");
        await _branch.PullFromAsync(_hq);
        await SetDisabledAsync(_hq, id, true);
        _clock.Advance(TimeSpan.FromSeconds(1));
        await SetDisabledAsync(_branch, id, false);

        await _hq.PullFromAsync(_branch);
        await _branch.PullFromAsync(_hq);

        Assert.Equal(await DumpAsync(_hq), await DumpAsync(_branch));
        await using var db = _hq.Db.CreateDbContext();
        Assert.False((await db.AccountStates.SingleAsync()).IsDisabled);
    }

    [Fact]
    public async Task The_same_name_made_on_two_sites_keeps_both_accounts()
    {
        await AddAccountAsync(_hq, "sam");
        await AddAccountAsync(_branch, "sam");

        await _hq.PullFromAsync(_branch);
        await _branch.PullFromAsync(_hq);

        Assert.Equal(2, await CountAsync(_hq));
        Assert.Equal(await DumpAsync(_hq), await DumpAsync(_branch));
    }

    [Fact]
    public async Task A_site_without_accounts_is_sent_none_and_is_known_by_that()
    {
        await AddAccountAsync(_hq, "ann");
        await _hq.Groups.CreateGroupAsync(Root, "Ops", "");

        var response = await PullAsOldVersionAsync(_branch, _hq);

        Assert.NotEmpty(response.Groups);
        Assert.Empty(response.Accounts);
        Assert.Empty(response.AccountPasswords);
        Assert.Empty(response.SecondFactors);
        Assert.True(response.KnowsAccounts);
        Assert.False(System.Text.Json.JsonSerializer.Deserialize<PullResponse>("""{"SiteId":"old","Groups":[]}""")!.KnowsAccounts);
    }

    [Fact]
    public async Task Accounts_reach_a_site_through_one_that_was_upgraded_later()
    {
        // hq - middle - branch. The middle is on 0.9: rows pass through it, accounts do not.
        using var middle = new TestSite("middle", _clock);
        await AddAccountAsync(_hq, "ann");
        await _hq.Groups.CreateGroupAsync(Root, "Ops", "");
        await PullAsOldVersionAsync(middle, _hq);
        await _branch.PullFromAsync(middle);
        await using (var db = _branch.Db.CreateDbContext())
        {
            Assert.Equal(1, await db.Groups.CountAsync()); // so the branch counts hq's rows as received past the account
            Assert.Equal(0, await db.Accounts.CountAsync());
        }

        // Upgraded, and asked before it has any accounts itself: nothing may be skipped for that.
        await _branch.PullFromAsync(middle);
        await middle.PullFromAsync(_hq);
        await _branch.PullFromAsync(middle);

        Assert.Equal(await DumpAsync(_hq), await DumpAsync(_branch));
        Assert.Equal(6, (await DumpAsync(_branch)).Count);
    }

    [Fact]
    public async Task More_rows_than_fit_one_batch_all_arrive()
    {
        for (var i = 0; i < 70; i++) // 210 rows; a test site's batch is 100
        {
            await AddAccountAsync(_hq, $"user{i}");
        }
        var first = await _hq.Engine.BuildResponseAsync(await _branch.Engine.BuildRequestAsync());
        Assert.True(first.HasMore);

        await _branch.PullFromAsync(_hq);

        Assert.Equal(await DumpAsync(_hq), await DumpAsync(_branch));
    }

    [Fact]
    public async Task A_site_rebuilt_from_nothing_gets_its_own_accounts_back_and_never_reuses_their_numbers()
    {
        await AddAccountAsync(_hq, "ann");
        await _hq.Groups.CreateGroupAsync(Root, "Ops", "");
        await _branch.PullFromAsync(_hq);
        await AddAccountAsync(_hq, "bob"); // after the group, so the highest number of all
        await _branch.PullFromAsync(_hq);

        using var rebuilt = new TestSite("hq", _clock);
        // First from a peer that only passes on the other tables, as one on 0.9 would.
        await PullAsOldVersionAsync(rebuilt, _branch);
        await rebuilt.PullFromAsync(_branch);
        await _branch.PullFromAsync(rebuilt); // sent again under a new name: see OwnRows
        Assert.Equal(await DumpAsync(_branch), await DumpAsync(rebuilt));

        await AddAccountAsync(rebuilt, "cat");
        await _branch.PullFromAsync(rebuilt);
        Assert.Equal(3, await CountAsync(_branch));
        Assert.Equal(await DumpAsync(rebuilt), await DumpAsync(_branch));
    }

    [Fact]
    public async Task An_account_dated_far_in_the_future_is_refused()
    {
        await AddAccountAsync(_hq, "ann");
        var response = await _hq.Engine.BuildResponseAsync(await _branch.Engine.BuildRequestAsync());
        response.Accounts[0].UpdatedAtUtc = DateTime.UtcNow.AddDays(1);

        await Assert.ThrowsAsync<InvalidOperationException>(() => _branch.Engine.ApplyAsync(response));
        Assert.Equal(0, await CountAsync(_branch));
    }

    // ---- master key ----

    private static Task EnsureKeyAsync(TestSite site, CryptoService crypto) =>
        KeyRotation.EnsureMasterKeyStateAsync(site.Db, crypto, site.Audit, NullLogger.Instance);

    /// <summary>Leaves only one kind of secret, so that the other cannot stand in for it.</summary>
    private static async Task AddOneSecretAsync(TestSite site, bool password)
    {
        await AddAccountAsync(site, "ann");
        await EditAsync(site, async db =>
        {
            if (password)
            {
                db.SecondFactors.Remove(await db.SecondFactors.SingleAsync());
            }
            else
            {
                db.AccountPasswords.Remove(await db.AccountPasswords.SingleAsync());
            }
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_wrong_master_key_is_refused_at_startup_with_nothing_but_accounts_stored(bool password)
    {
        await AddOneSecretAsync(_hq, password);

        await Assert.ThrowsAsync<InvalidOperationException>(() => EnsureKeyAsync(_hq, new CryptoService("another key")));
        await EnsureKeyAsync(_hq, _hq.Crypto);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_new_site_with_the_wrong_master_key_does_not_take_accounts(bool password)
    {
        await AddOneSecretAsync(_hq, password);
        using var wrong = new TestSite("wrong", _clock, "another key");

        await Assert.ThrowsAsync<InvalidOperationException>(() => wrong.PullFromAsync(_hq));
        Assert.Equal(0, await CountAsync(wrong));
    }

    [Fact]
    public async Task Rotating_the_master_key_re_encrypts_sign_in_secrets_without_replicating_them()
    {
        await AddAccountAsync(_hq, "ann");
        await EnsureKeyAsync(_hq, _hq.Crypto);
        await _branch.PullFromAsync(_hq);

        await EnsureKeyAsync(_hq, new CryptoService("rotated", [TestSite.MasterKey]));

        var rotated = new CryptoService("rotated"); // the old key is gone
        await using (var db = _hq.Db.CreateDbContext())
        {
            Assert.Equal("hash of ann", rotated.Decrypt((await db.AccountPasswords.SingleAsync()).EncryptedHash));
            Assert.Equal("secret of ann", rotated.Decrypt((await db.SecondFactors.SingleAsync()).EncryptedSecret));
        }
        var response = await _hq.Engine.BuildResponseAsync(await _branch.Engine.BuildRequestAsync());
        Assert.Empty(response.AccountPasswords);
        Assert.Empty(response.SecondFactors);
    }

    [Fact]
    public async Task Secrets_from_a_site_still_on_the_old_key_are_re_encrypted_as_they_arrive()
    {
        await AddAccountAsync(_hq, "ann");
        using var ahead = new TestSite("ahead", _clock, "rotated", [TestSite.MasterKey]);

        await ahead.PullFromAsync(_hq);

        var rotated = new CryptoService("rotated");
        await using var db = ahead.Db.CreateDbContext();
        Assert.Equal("hash of ann", rotated.Decrypt((await db.AccountPasswords.SingleAsync()).EncryptedHash));
        Assert.Equal("secret of ann", rotated.Decrypt((await db.SecondFactors.SingleAsync()).EncryptedSecret));
    }
}
