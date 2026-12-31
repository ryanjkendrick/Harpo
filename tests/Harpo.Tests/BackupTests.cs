using Harpo.Backups;
using Harpo.Data;
using Harpo.Security;
using Harpo.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>
/// Backups made by the running site: that they hold everything and open with the master key alone,
/// that a failed one leaves nothing that looks like a backup and costs none of the older ones, when
/// they are due, and which are kept.
/// </summary>
public class BackupTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("harpo-backup-").FullName;
    private readonly ManualTime _time = new();
    private readonly List<string> _log = [];

    /// <summary>What tells the test's database from others in the names of its backups.</summary>
    private const string Id = "7f3a9c";

    private string DbPath => Path.Combine(_dir, "harpo.db");
    private string BackupDir => Path.Combine(_dir, "backups");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private sealed class ListLogger<T>(List<string> lines) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> text)
        {
            lock (lines)
            {
                lines.Add($"{level}: {text(state, ex)}");
            }
        }
    }

    private BackupService Service(
        BackupOptions? options = null, string? databaseKey = null, string masterKey = TestSite.MasterKey, string site = "london",
        string[]? previousKeys = null) =>
        new(new BackupSettings(options ?? new BackupOptions(), DbPath, databaseKey), new CryptoService(masterKey, previousKeys),
            Options.Create(new SiteOptions { SiteId = site }), _time, new ListLogger<BackupService>(_log))
        {
            FreeSpace = _ => null, // the disk of whoever runs the tests may be nearly full
        };

    /// <summary>A database as the running site has it, with a password, a one-time code secret and a note in it.</summary>
    private async Task SeedAsync(string? databaseKey = null)
    {
        await using var db = Context(DbPath, databaseKey);
        await db.Database.MigrateAsync(TestContext.Current.CancellationToken);
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL", TestContext.Current.CancellationToken);
        db.SiteSettings.Add(new SiteSetting { Id = BackupService.DatabaseIdSetting, Value = Id });
        await AddEntryAsync(db, "router");
    }

    private static async Task AddEntryAsync(HarpoDbContext db, string title, string masterKey = TestSite.MasterKey)
    {
        var crypto = new CryptoService(masterKey);
        var entry = new PasswordEntry
        {
            Id = Guid.NewGuid(), Name = title, EncryptedNotes = ProtectedNotes.Protect(crypto, "a note"), EncryptedTotpSecret = crypto.Encrypt("JBSWY3DP"),
        };
        db.PasswordEntries.Add(entry);
        db.PasswordRevisions.Add(new PasswordRevision { Id = Guid.NewGuid(), EntryId = entry.Id, EncryptedPassword = crypto.Encrypt("s3cret") });
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private HarpoDbContext Context(string path, string? key) => new(
        new DbContextOptionsBuilder<HarpoDbContext>()
            .UseSqlite(DbEncryption.KeyedConnectionString(path, key, b => b.Pooling = false)).Options,
        _time, Options.Create(new SiteOptions { SiteId = "london" }));

    private HarpoDbContext Open(BackupFile file, string masterKey = TestSite.MasterKey) =>
        Context(Path.Combine(BackupDir, file.Name), new CryptoService(masterKey).BackupKey);

    private string[] Files(string? folder = null) =>
        Directory.Exists(folder ?? BackupDir) ? Directory.GetFiles(folder ?? BackupDir).Select(f => Path.GetFileName(f)).Order().ToArray() : [];

    private void NothingLeftBehind()
    {
        Assert.DoesNotContain(Files(_dir), f => f.Contains("backup-tmp"));
        Assert.DoesNotContain(Files(), f => f.EndsWith(".part"));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- making one ----

    [Theory]
    [InlineData(null)]
    [InlineData("the site's own database key")]
    public async Task A_backup_holds_everything_and_opens_with_the_master_key_alone(string? databaseKey)
    {
        await SeedAsync(databaseKey);

        var file = await Service(databaseKey: databaseKey).MakeAsync(ct: Ct);

        Assert.Equal("harpo-london-7f3a9c-20260101T000000Z.backup", file.Name);
        Assert.Equal([file.Name], Files());
        NothingLeftBehind();
        Assert.False(await DbEncryption.IsPlaintextAsync(Path.Combine(BackupDir, file.Name)));
        await using var backup = Open(file);
        Assert.Equal("router", (await backup.PasswordEntries.SingleAsync(Ct)).Name);
        Assert.Equal("s3cret", new CryptoService(TestSite.MasterKey).Decrypt((await backup.PasswordRevisions.SingleAsync(Ct)).EncryptedPassword));
        Assert.Empty(await backup.Database.GetPendingMigrationsAsync(Ct));
        Assert.Equal("london", await backup.Database.SqlQueryRaw<string>("SELECT Value FROM HarpoBackup WHERE Name = 'site'").SingleAsync(Ct));

        await using var other = Open(file, "another master key");
        Assert.Equal(26, (await Assert.ThrowsAsync<SqliteException>(() => other.PasswordEntries.CountAsync(Ct))).SqliteErrorCode);
        if (databaseKey is not null)
        {
            await using var withDatabaseKey = Context(Path.Combine(BackupDir, file.Name), databaseKey);
            await Assert.ThrowsAsync<SqliteException>(() => withDatabaseKey.PasswordEntries.CountAsync(Ct));
        }
    }

    /// <summary>How the key follows from the master key is part of the format: changing it would lock people out of their backups.</summary>
    [Fact]
    public void The_key_of_a_backup_never_changes()
    {
        // printf %s Harpo.Backup.v1 | openssl dgst -sha256 -mac HMAC -macopt hexkey:$(printf '%064d' 0)
        Assert.Equal("raw:8549df39d7f18e08d0f9cbd34a06e9d79a808ad32b42fa60842eab84ce4545e3", new CryptoService(Convert.ToBase64String(new byte[32])).BackupKey, ignoreCase: true);
    }

    [Fact]
    public async Task People_go_on_working_while_a_backup_is_made()
    {
        await SeedAsync();
        await using var site = Context(DbPath, null);
        // Big enough for people to get something done while it is copied.
        await site.Database.ExecuteSqlRawAsync(
            "CREATE TABLE Filler (x); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) INSERT INTO Filler SELECT randomblob(2000) FROM n", Ct);
        using var stop = new CancellationTokenSource();
        int written = 0, before = 0;
        var during = new List<int>();
        var writing = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await AddEntryAsync(site, $"entry {written}");
                Interlocked.Increment(ref written);
            }
        }, Ct);

        var made = new List<BackupFile>();
        for (var i = 0; i < 5; i++)
        {
            var service = Service();
            service.Reached = step =>
            {
                if (step == "copying")
                {
                    before = Volatile.Read(ref written);
                }
                else if (step == "copied")
                {
                    during.Add(Volatile.Read(ref written) - before);
                }
            };
            made.Add(await service.MakeAsync(ct: Ct));
        }
        await stop.CancelAsync();
        await writing;

        // One or two could have been on their way already, or just before the copy ends.
        Assert.True(during.Max() > 3, $"While the database was being copied, only this many entries were saved: {string.Join(", ", during)}.");
        Assert.Equal(made.Count, made.Select(m => m.Name).Distinct().Count()); // although all in the same second
        foreach (var file in made)
        {
            await using var backup = Open(file);
            // Each entry was saved together with its password.
            Assert.Equal(await backup.PasswordEntries.CountAsync(Ct), await backup.PasswordRevisions.CountAsync(Ct));
        }
    }

    /// <summary>A column added later must be looked at too, or a backup would be called good with secrets in it that nobody can read.</summary>
    [Fact]
    public void Every_encrypted_column_is_checked()
    {
        using var db = Context(":memory:", null);
        var encrypted = db.Model.GetEntityTypes().SelectMany(t => t.GetProperties()
            .Where(p => p.Name.StartsWith("Encrypted", StringComparison.Ordinal)).Select(p => (t.GetTableName()!, p.GetColumnName())));

        // A session is not needed after restoring.
        Assert.Equal(encrypted.Where(c => c.Item1 != "UserSessions").Order(), BackupContents.Secrets.Order());
    }

    [Fact]
    public async Task What_nobody_can_read_in_the_database_does_not_stop_backups_but_is_pointed_out()
    {
        await SeedAsync();
        await using (var db = Context(DbPath, null))
        {
            await AddEntryAsync(db, "from a site with another key", "another master key");
        }

        await Service().MakeAsync(ct: Ct);

        Assert.Single(Files());
        Assert.Contains(_log, l => l.StartsWith("Warning: 3 secrets in the backup"));
    }

    /// <summary>
    /// Its file opens with the new key, but what is in it needs the old one until the start has
    /// re-encrypted the database, which it does after the backup that comes before an upgrade.
    /// </summary>
    [Fact]
    public async Task A_backup_made_while_the_master_key_is_being_changed_says_that_it_needs_both()
    {
        await SeedAsync();
        var file = await Service(masterKey: "the new key", previousKeys: [TestSite.MasterKey]).MakeAsync(ct: Ct);
        await using var backup = Open(file, "the new key");
        Assert.Equal("yes", await backup.Database.SqlQueryRaw<string>("SELECT Value FROM HarpoBackup WHERE Name = 'needs-previous-key'").SingleAsync(Ct));
        Assert.Contains(_log, l => l.StartsWith("Warning") && l.Contains("takes the previous master key"));

        _log.Clear();
        await Service().MakeAsync(ct: Ct);
        Assert.DoesNotContain(_log, l => l.StartsWith("Warning"));
    }

    // ---- when it does not work ----

    [Fact]
    public async Task With_the_wrong_master_key_there_is_no_backup()
    {
        await SeedAsync();
        await using (var db = Context(DbPath, null))
        {
            db.SiteSettings.Add(new SiteSetting { Id = KeyRotation.CanaryId, Value = new CryptoService(TestSite.MasterKey).Encrypt(KeyRotation.CanaryPlaintext) });
            await db.SaveChangesAsync(Ct);
        }

        var ex = await Assert.ThrowsAsync<BackupException>(() => Service(masterKey: "not the key").MakeAsync(ct: Ct));

        Assert.Contains("does not match", ex.Message);
        Assert.Empty(Files());
        NothingLeftBehind();
    }

    /// <summary>Stopped at any step, there is no file that looks like a backup, the older ones are all there, and the next one works.</summary>
    [Theory]
    [InlineData("copied")]
    [InlineData("checked")]
    [InlineData("written")]
    public async Task A_backup_that_fails_halfway_costs_nothing(string step)
    {
        await SeedAsync();
        var old = await Service().MakeAsync(ct: Ct);
        _time.Advance(TimeSpan.FromDays(100)); // long past its time

        var failing = Service();
        failing.Reached = reached =>
        {
            if (reached == step)
            {
                throw new IOException("stopped here");
            }
        };
        await Assert.ThrowsAnyAsync<Exception>(() => failing.MakeAsync(ct: Ct));

        Assert.Equal([old.Name], Files());
        NothingLeftBehind();
        var made = await Service().MakeAsync(ct: Ct);
        Assert.Equal(new[] { old.Name, made.Name }.Order(), Files());
    }

    [Fact]
    public async Task What_a_killed_harpo_left_is_removed_and_other_files_are_not()
    {
        await SeedAsync();
        Directory.CreateDirectory(BackupDir);
        await File.WriteAllTextAsync(DbPath + ".backup-tmp", "half a copy", Ct);
        string[] others =
        [
            "harpo-paris-7f3a9c-20250101T000000Z.backup", "harpo-paris-7f3a9c-20250101T000000Z.backup.part", "notes.txt", "harpo-london-old.backup",
            "harpo-london-000000-20250101T000000Z.backup", "harpo-london-000000-20250101T000000Z.backup.part", // the same name, but not the same Harpo
        ];
        foreach (var name in others.Append("harpo-london-7f3a9c-20250101T000000Z.backup.part"))
        {
            await File.WriteAllTextAsync(Path.Combine(BackupDir, name), "x", Ct);
        }

        var made = await Service().MakeAsync(ct: Ct);

        Assert.Equal(others.Append(made.Name).Order(), Files());
        Assert.False(File.Exists(DbPath + ".backup-tmp"));
    }

    [Fact]
    public async Task A_copy_that_is_damaged_does_not_become_a_backup()
    {
        await SeedAsync();
        var service = Service();
        service.Reached = step =>
        {
            if (step == "copied")
            {
                using var temp = new FileStream(DbPath + ".backup-tmp", FileMode.Open, FileAccess.ReadWrite);
                temp.Seek(-2000, SeekOrigin.End);
                var there = temp.ReadByte();
                temp.Seek(-1, SeekOrigin.Current);
                temp.WriteByte((byte)~there);
            }
        };

        await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct));

        Assert.Empty(Files());
        NothingLeftBehind();
    }

    [Fact]
    public async Task What_does_not_read_back_as_it_was_written_does_not_become_a_backup()
    {
        await SeedAsync();
        var service = Service();
        service.Reached = step =>
        {
            if (step == "written")
            {
                File.AppendAllText(Directory.GetFiles(BackupDir, "*.part").Single(), "x");
            }
        };

        var ex = await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct));

        Assert.Contains("reads back differently", ex.Message);
        Assert.Empty(Files());
    }

    [Fact]
    public async Task A_folder_that_was_named_has_to_exist()
    {
        await SeedAsync();
        var missing = Path.Combine(_dir, "not mounted");

        var ex = await Assert.ThrowsAsync<BackupException>(() => Service(new BackupOptions { Path = missing }).MakeAsync(ct: Ct));

        Assert.Contains("check that the share is mounted", ex.Message);
        Assert.False(Directory.Exists(missing));

        // Harpo's own folder may be named too.
        await Service(new BackupOptions { Path = BackupDir + "/" }).MakeAsync(ct: Ct);
        Assert.Single(Files());
    }

    private const long Spare = 20 * 1024 * 1024;

    /// <summary>Harpo's own folder shares the volume with the database, which then holds two copies for a moment.</summary>
    [Fact]
    public async Task A_backup_does_not_take_the_last_of_the_disk()
    {
        await SeedAsync();
        await Service().MakeAsync(ct: Ct);
        var size = new FileInfo(Path.Combine(BackupDir, Files().Single())).Length;

        foreach (var (free, enough) in new[] { (Spare, false), (Spare + size * 3 / 2, false), (Spare + size * 5 / 2, true) })
        {
            var before = Files();
            var service = Service();
            service.FreeSpace = _ => free;
            if (enough)
            {
                await service.MakeAsync(ct: Ct);
                Assert.Equal(before.Length + 1, Files().Length);
                continue;
            }
            Assert.Contains("not enough free disk space", (await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct))).Message);
            Assert.Equal(before, Files());
        }
    }

    /// <summary>A folder that was named may be on the database's volume too, where the first copy has taken its share by now.</summary>
    [Fact]
    public async Task There_has_to_be_room_for_the_second_copy_once_the_first_is_there()
    {
        await SeedAsync();
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "mine")).FullName;
        var service = Service(new BackupOptions { Path = folder });
        service.FreeSpace = _ => File.Exists(DbPath + ".backup-tmp") ? Spare : Spare + 1024 * 1024;

        var ex = await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct));

        Assert.Contains("not enough free disk space", ex.Message);
        Assert.Empty(Files(folder));
        NothingLeftBehind();
    }

    [Fact]
    public async Task Backups_past_their_time_make_room_for_the_next()
    {
        await SeedAsync();
        for (var i = 0; i < 6; i++)
        {
            await Service(new BackupOptions { KeepDays = 30 }).MakeAsync(ct: Ct);
            _time.Advance(TimeSpan.FromDays(1));
        }
        Assert.Equal(6, Files().Length);
        var service = Service(new BackupOptions { KeepDays = 1, KeepWeeks = 0 });
        service.FreeSpace = _ => Files().Length > 3 ? 0 : null;

        await service.MakeAsync(ct: Ct);

        Assert.Equal(3, Files().Length);
        Assert.Contains(Files(), f => f.Contains("20260107T"));
    }

    [Fact]
    public async Task A_folder_that_does_not_answer_is_given_up_on()
    {
        await SeedAsync();
        using var answer = new ManualResetEventSlim();
        var service = Service();
        service.FolderPatience = TimeSpan.FromMilliseconds(200);
        service.FreeSpace = _ => { answer.Wait(); return null; };

        Assert.Contains("does not answer", (await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct))).Message);
        // Trying again does not leave another call waiting.
        service.FolderPatience = TimeSpan.FromMinutes(5);
        Assert.Contains("does not answer", (await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct))).Message);

        answer.Set();
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (true)
        {
            try
            {
                await service.MakeAsync(ct: Ct);
                break;
            }
            catch (BackupException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, Ct);
            }
        }
        Assert.Single(Files());
    }

    /// <summary>What was given up on comes back later, and must not turn into a backup that nobody knows of.</summary>
    [Fact]
    public async Task What_was_given_up_on_leaves_nothing_when_the_folder_answers_again()
    {
        await SeedAsync();
        using var answer = new ManualResetEventSlim();
        var service = Service();
        service.FolderPatience = TimeSpan.FromSeconds(1);
        service.Reached = step =>
        {
            if (step == "written")
            {
                answer.Wait();
            }
        };
        Assert.Contains("does not answer", (await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct))).Message);
        Assert.EndsWith(".part", Files().Single());

        answer.Set();
        for (var i = 0; i < 600 && Files().Any(f => f.EndsWith(".part")); i++)
        {
            await Task.Delay(50, Ct);
        }
        Assert.Empty(Files());
    }

    /// <summary>However long it takes in all. Only a start does not wait for that.</summary>
    [Fact]
    public async Task A_slow_folder_gets_the_time_it_needs_but_does_not_hold_up_a_start()
    {
        await SeedAsync();
        await using (var db = Context(DbPath, null))
        {
            await db.Database.ExecuteSqlRawAsync("CREATE TABLE Filler (x); INSERT INTO Filler VALUES (randomblob(1500000))", Ct);
        }
        var service = Service();
        service.FolderPatience = TimeSpan.FromSeconds(2);
        service.Reached = step =>
        {
            if (step == "writing") // a dozen times, so far longer than two seconds in all: a busy computer may notice late
            {
                Thread.Sleep(500);
            }
        };

        var ex = await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync("20260101000000", Ct));
        Assert.Contains("When Harpo starts, it waits 2 seconds", ex.Message);
        for (var i = 0; i < 600 && Files().Length > 0; i++)
        {
            await Task.Delay(50, Ct); // for what was given up on
        }

        var watch = System.Diagnostics.Stopwatch.StartNew();
        await service.MakeAsync(ct: Ct);
        Assert.True(watch.Elapsed > service.FolderPatience, "The folder was not slow enough to show anything.");
        Assert.Single(Files());
    }

    [Fact]
    public async Task A_database_with_nothing_in_it_is_no_backup()
    {
        await File.WriteAllBytesAsync(DbPath, [], Ct);
        Assert.Contains("nothing of Harpo's", (await Assert.ThrowsAsync<BackupException>(() => Service().MakeAsync(ct: Ct))).Message);
        Assert.Empty(Files());
    }

    // ---- several databases, and one put back ----

    [Fact]
    public async Task Two_harpos_with_the_same_name_can_share_a_folder()
    {
        await SeedAsync();
        await using (var db = Context(DbPath, null))
        {
            await db.SiteSettings.Where(s => s.Id == BackupService.DatabaseIdSetting).ExecuteDeleteAsync(Ct);
        }
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "share")).FullName;
        var other = Path.Combine(_dir, "other.db");
        File.Copy(DbPath, other);
        var options = new BackupOptions { Path = folder };
        BackupService Other() => new(new BackupSettings(options, other, null), new CryptoService(TestSite.MasterKey),
            Options.Create(new SiteOptions { SiteId = "london" }), _time, new ListLogger<BackupService>(_log)) { FreeSpace = _ => null };

        for (var day = 0; day < 3; day++)
        {
            await Scheduler(Service(options)).MakeIfDueAsync(Ct); // each time as after a restart
            await Scheduler(Other()).MakeIfDueAsync(Ct);
            _time.Advance(TimeSpan.FromDays(1));
        }

        Assert.Equal(6, Files(folder).Length);
        var ours = (await Service(options).ListAsync(Ct)).Select(f => f.Name).ToList();
        Assert.Equal(3, ours.Count);
        Assert.Empty(ours.Intersect((await Other().ListAsync(Ct)).Select(f => f.Name)));
    }

    [Fact]
    public async Task A_new_database_gets_one_id_however_many_ask_at_once()
    {
        await SeedAsync();
        for (var round = 0; round < 10; round++)
        {
            await using (var db = Context(DbPath, null))
            {
                await db.SiteSettings.Where(s => s.Id == BackupService.DatabaseIdSetting).ExecuteDeleteAsync(Ct);
            }
            var one = Service();
            await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Task.Run(() => (i % 2 == 0 ? one : Service()).ListAsync(Ct))));

            await one.MakeAsync(ct: Ct);
            Assert.Equal(round + 1, Files().Length);
            Assert.Single(await Service().ListAsync(Ct));
        }
    }

    [Fact]
    public async Task A_site_that_gets_another_name_still_has_its_backups()
    {
        await SeedAsync();
        await Service().MakeAsync(ct: Ct);
        _time.Advance(TimeSpan.FromHours(1));

        var renamed = Service(site: "paris");
        await Scheduler(renamed).MakeIfDueAsync(Ct); // the other could be a copy's

        Assert.Equal([false, true], (await renamed.ListAsync(Ct)).Select(f => f.OtherSite));
        for (var day = 0; day < 28; day++)
        {
            Assert.Contains(Files(), f => f.StartsWith("harpo-london"));
            _time.Advance(TimeSpan.FromDays(1));
            await Scheduler(renamed).MakeIfDueAsync(Ct);
        }
        Assert.DoesNotContain(Files(), f => f.StartsWith("harpo-london"));
    }

    /// <summary>With any SQLCipher tool, without Harpo's own command.</summary>
    [Fact]
    public async Task A_database_put_back_by_hand_goes_on_with_the_same_backups()
    {
        await SeedAsync();
        var file = await Service().MakeAsync(ct: Ct);
        SqliteConnection.ClearAllPools();
        File.Delete(DbPath + "-wal");
        File.Delete(DbPath + "-shm");
        File.Copy(Path.Combine(BackupDir, file.Name), DbPath, overwrite: true);
        _time.Advance(TimeSpan.FromDays(1));

        var next = await Service(databaseKey: new CryptoService(TestSite.MasterKey).BackupKey).MakeAsync(ct: Ct);

        Assert.StartsWith("harpo-london-7f3a9c-", next.Name);
        await using var backup = Open(next);
        Assert.StartsWith("2026-01-02", await backup.Database.SqlQueryRaw<string>("SELECT Value FROM HarpoBackup WHERE Name = 'made-at'").SingleAsync(Ct));
    }

    // ---- before an upgrade ----

    private sealed class Factory(Func<HarpoDbContext> create) : IDbContextFactory<HarpoDbContext>
    {
        public HarpoDbContext CreateDbContext() => create();
    }

    private void CopyFixture(string name)
    {
        foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Fixtures", "net10", name)))
        {
            File.Copy(file, DbPath + Path.GetFileName(file)["harpo.db".Length..]);
        }
    }

    /// <summary>The database of 0.7 that is in the fixture has no passwords; this adds one, and what proves the master key.</summary>
    private async Task AddOldPasswordAsync(string? key, bool canary)
    {
        var crypto = new CryptoService(TestSite.MasterKey);
        await using var db = Context(DbPath, key);
        await db.Database.ExecuteSqlAsync(
            $"INSERT INTO PasswordRevisions (Id, EntryId, EncryptedPassword, CreatedBy, CreatedAtUtc, UpdatedAtUtc, OriginSiteId, OriginSeq, IsDeleted) VALUES ({Guid.NewGuid()}, {Guid.NewGuid()}, {crypto.Encrypt("s3cret")}, 'x', '2026-01-01', '2026-01-01', 'x', 1, 0)", Ct);
        if (canary)
        {
            await db.Database.ExecuteSqlAsync($"INSERT INTO SiteSettings (Id, Value) VALUES ({KeyRotation.CanaryId}, {crypto.Encrypt(KeyRotation.CanaryPlaintext)})", Ct);
        }
    }

    [Theory]
    [InlineData("plain", null)]
    [InlineData("encrypted-wal", "net10-fixture-database-key")]
    public async Task Before_an_upgrade_the_database_is_backed_up_as_the_version_before_had_it(string fixture, string? key)
    {
        CopyFixture(fixture);
        await AddOldPasswordAsync(key, canary: true);
        var factory = new Factory(() => Context(DbPath, key));
        string last;
        await using (var before = Context(DbPath, key))
        {
            last = (await before.Database.GetAppliedMigrationsAsync(Ct)).Last();
        }

        await Service(databaseKey: key).BeforeUpgradeAsync(factory, Ct);

        var file = Assert.Single(await Service(databaseKey: key).ListAsync(Ct));
        Assert.Equal(last.Split('_')[0], file.UpgradedFrom);
        await using (var backup = Open(file))
        {
            Assert.Equal(last, (await backup.Database.GetAppliedMigrationsAsync(Ct)).Last());
        }

        // Once upgraded there is nothing to do.
        await using (var db = Context(DbPath, key))
        {
            await db.Database.MigrateAsync(Ct);
        }
        await Service(databaseKey: key).BeforeUpgradeAsync(factory, Ct);
        Assert.Single(Files());
    }

    /// <summary>
    /// The start would stop at the key anyway, but after the upgrade: too late to go back, and with the
    /// right key there is nothing left to back up before.
    /// </summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task With_the_wrong_master_key_an_upgrade_does_not_begin(bool canary, bool backups)
    {
        CopyFixture("plain");
        await AddOldPasswordAsync(null, canary);
        SqliteConnection.ClearAllPools();
        var before = await File.ReadAllBytesAsync(DbPath, Ct);
        var factory = new Factory(() => Context(DbPath, null));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Service(new BackupOptions { Enabled = backups }, masterKey: "mistyped").BeforeUpgradeAsync(factory, Ct));

        Assert.Contains("Harpo:MasterKey does not match", ex.Message);
        Assert.Equal(before, await File.ReadAllBytesAsync(DbPath, Ct));
        Assert.Empty(Files());
        if (backups)
        {
            await Service().BeforeUpgradeAsync(factory, Ct);
            Assert.Single(Files());
        }
    }

    /// <summary>The start goes by the newest passwords. What it would not notice must not keep a site from starting either.</summary>
    [Fact]
    public async Task What_the_start_does_not_mind_does_not_stop_an_upgrade()
    {
        CopyFixture("plain");
        await using (var db = Context(DbPath, null))
        {
            var note = ProtectedNotes.Protect(new CryptoService("another master key"), "a note");
            await db.Database.ExecuteSqlAsync(
                $"INSERT INTO PasswordEntries (Id, GroupId, Name, Icon, Url, Username, Notes, CreatedBy, CreatedAtUtc, UpdatedBy, OriginSiteId, OriginSeq, UpdatedAtUtc, IsDeleted) VALUES ({Guid.NewGuid()}, {Guid.NewGuid()}, 'router', '', '', '', {note}, 'x', '2026-01-01', 'x', 'x', 1, '2026-01-01', 0)", Ct);
        }
        var factory = new Factory(() => Context(DbPath, null));

        await Service().BeforeUpgradeAsync(factory, Ct);

        Assert.Single(Files());
        Assert.Contains(_log, l => l.StartsWith("Warning") && l.Contains("cannot be decrypted with the master key"));
        await using (var db = Context(DbPath, null))
        {
            await db.Database.MigrateAsync(Ct);
        }
        Assert.Null(await Record.ExceptionAsync(() => KeyRotation.EnsureMasterKeyStateAsync(
            factory, new CryptoService(TestSite.MasterKey), null!, new ListLogger<BackupService>(_log), Ct)));
    }

    /// <summary>Its table for such things came later. The name the backup got has to be the one the database keeps.</summary>
    [Fact]
    public async Task A_database_too_old_to_keep_its_id_gets_it_after_the_upgrade()
    {
        await using (var db = Context(DbPath, null))
        {
            await Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions
                .GetService<Microsoft.EntityFrameworkCore.Migrations.IMigrator>(db.Database).MigrateAsync("AddTotp", Ct);
        }
        var service = Service();
        await service.BeforeUpgradeAsync(new Factory(() => Context(DbPath, null)), Ct);
        await using (var db = Context(DbPath, null))
        {
            await db.Database.MigrateAsync(Ct);
        }
        await service.MakeAsync(ct: Ct);

        Assert.Equal(2, (await Service().ListAsync(Ct)).Count); // by a Harpo started later
    }

    [Fact]
    public async Task An_upgrade_goes_ahead_without_a_backup_if_it_has_to()
    {
        CopyFixture("plain");
        var service = Service(new BackupOptions { Path = Path.Combine(_dir, "not mounted") });

        await service.BeforeUpgradeAsync(new Factory(() => Context(DbPath, null)), Ct);

        Assert.Contains(_log, l => l.StartsWith("Warning: There is no backup from before this upgrade") && l.EndsWith("Starting anyway."));

        // The page and the audit log say so too, once the database has them.
        Assert.Contains("not mounted", service.Status.UpgradeProblem);
        await using (var db = Context(DbPath, null))
        {
            await db.Database.MigrateAsync(Ct);
        }
        var scheduler = Scheduler(service);
        await scheduler.MakeIfDueAsync(Ct);
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Equal(["server backup.failure backup before the upgrade", "server backup.failure backup"], await AuditedAsync());
    }

    [Fact]
    public async Task A_new_site_has_nothing_to_back_up_before_its_first_start()
    {
        await Service().BeforeUpgradeAsync(new Factory(() => Context(DbPath, null)), Ct);
        Assert.False(File.Exists(DbPath));
        Assert.Empty(_log);
    }

    // ---- names ----

    [Theory]
    [InlineData("london")]
    [InlineData("a-7f3a9c")]
    [InlineData("a-7f3a9c-20260101T000000Z")]
    [InlineData("Zürich / HQ")]
    [InlineData("../../etc")]
    public void A_name_says_whose_backup_it_is_and_when_it_was_made(string site)
    {
        var at = new DateTime(2026, 12, 30, 2, 0, 0, DateTimeKind.Utc);
        foreach (var from in new[] { null, "20261225050740" })
        {
            var file = BackupFile.For(site, Id, at.AddMilliseconds(5), from);
            Assert.Equal(new BackupFile(file.Name, at, from), BackupFile.Parse(file.Name, site, Id));
            Assert.Null(BackupFile.Parse(file.Name, site, "7f3a9d"));
            Assert.Equal(new BackupFile(file.Name, at, from, OtherSite: true), BackupFile.Parse(file.Name, "a", Id));
            Assert.True(BackupFile.Parse(file.Name, "Zurich / HQ", Id)!.OtherSite);
            Assert.Null(BackupFile.Parse(file.Name + ".part", site, Id));
            Assert.Equal(file.Name, Path.GetFileName(file.Name));
        }
    }

    // ---- which are kept ----

    private static readonly TimeZoneInfo London = TimeZoneInfo.FindSystemTimeZoneById("Europe/London");

    /// <summary>Runs a schedule for some days, as the site would, and returns what is there at the end.</summary>
    private static List<BackupFile> After(int days, BackupOptions options, TimeZoneInfo zone, Action<List<BackupFile>, DateTime>? each = null)
    {
        var files = new List<BackupFile>();
        var now = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var end = now.AddDays(days);
        while ((now = BackupSchedule.Next(options, now, zone)) < end)
        {
            files.Add(BackupFile.For("x", Id, now, null));
            files.RemoveAll(BackupFile.Expired(files, options, now, zone).Contains);
            each?.Invoke(files, now);
        }
        return files;
    }

    [Fact]
    public void Seven_days_and_four_weeks_are_kept_and_nothing_longer()
    {
        // Over the end of summer time, a year's end and a February.
        After(200, new BackupOptions(), London, (files, now) =>
        {
            if (now < new DateTime(2026, 10, 15, 0, 0, 0, DateTimeKind.Utc))
            {
                return; // still filling up
            }
            Assert.InRange(files.Count, 10, 11);
            var ages = files.Select(f => (int)Math.Round((now - f.MadeAtUtc).TotalDays)).Order().ToList();
            Assert.InRange(ages[^1], 22, 28); // the purge dialog goes by this
            Assert.Equal([0, 1, 2, 3, 4, 5, 6], ages.Take(7));
            // Going back further, there is one for each week.
            Assert.All(ages.Skip(6).Zip(ages.Skip(7)), pair => Assert.InRange(pair.Second - pair.First, 1, 7));
        });
    }

    [Fact]
    public void Several_a_day_are_all_kept_for_a_day()
    {
        var options = new BackupOptions { EveryHours = 6 };
        var files = After(60, options, TimeZoneInfo.Utc);
        var last = files.Max(f => f.MadeAtUtc);
        Assert.Equal(4, files.Count(f => f.MadeAtUtc > last.AddHours(-24)));
        Assert.InRange(files.Count, 12, 14);
    }

    [Fact]
    public void A_wrong_clock_does_not_cost_all_of_them()
    {
        var options = new BackupOptions();
        var files = After(60, options, TimeZoneInfo.Utc);
        var real = files.OrderByDescending(f => f.MadeAtUtc).ToList();

        // Ten years ahead for one night.
        var wrong = real[0].MadeAtUtc.AddYears(10);
        files.Add(BackupFile.For("x", Id, wrong, null));
        files.RemoveAll(BackupFile.Expired(files, options, wrong, TimeZoneInfo.Utc).Contains);
        Assert.Equal(real.Take(2), files.OrderByDescending(f => f.MadeAtUtc).Skip(1));

        // Once it is right, the one from the future does not take the place of a real one.
        var soon = real[0].MadeAtUtc.AddDays(1);
        Assert.Empty(BackupFile.Expired([.. files, BackupFile.For("x", Id, soon, null)], options, soon, TimeZoneInfo.Utc));
        var next = real[0].MadeAtUtc.AddDays(100);
        files.Add(BackupFile.For("x", Id, next, null));
        Assert.Equal([wrong], BackupFile.Expired(files, options, next, TimeZoneInfo.Utc).Select(f => f.MadeAtUtc));
        files.RemoveAll(f => f.MadeAtUtc == wrong);
        files.Add(BackupFile.For("x", Id, next.AddDays(1), null));
        Assert.Equal([real[1]], BackupFile.Expired(files, options, next.AddDays(1), TimeZoneInfo.Utc));
    }

    /// <summary>Or a purged password would stay in them for good.</summary>
    [Theory]
    [InlineData(7, 4)]
    [InlineData(1, 0)]
    [InlineData(40, 1)]
    public void Backups_from_the_future_go_once_the_clock_has_been_right_for_as_long_as_backups_are_kept(int days, int weeks)
    {
        var options = new BackupOptions { KeepDays = days, KeepWeeks = weeks };
        var files = Enumerable.Range(0, 60).Select(d => BackupFile.For("x", Id, Night(3650 + d), d == 9 ? "20260101000000" : null)).ToList();
        var gone = 0;
        for (var night = 0; gone == 0; night++)
        {
            files.Add(BackupFile.For("x", Id, Night(night), null));
            files.RemoveAll(BackupFile.Expired(files, options, Night(night), TimeZoneInfo.Utc).Contains);
            var left = files.Count(f => f.MadeAtUtc > Night(night));
            Assert.True(left is 60 or 0);
            gone = left == 0 ? night : 0;
        }
        Assert.InRange(gone, Math.Max(2, Math.Max(days - 1, 7 * weeks - 6)), Math.Max(2, Math.Max(days, 7 * weeks)));
    }

    /// <summary>A clock that starts again in the past, as without a battery, makes all of them look as if they came from the future.</summary>
    [Fact]
    public void A_clock_that_is_behind_costs_nothing_for_weeks()
    {
        var options = new BackupOptions();
        var real = After(60, options, TimeZoneInfo.Utc);
        var files = real.ToList();
        for (var night = 0; night < 21; night++)
        {
            files.Add(BackupFile.For("x", Id, Night(night - 3000), null));
            files.RemoveAll(BackupFile.Expired(files, options, Night(night - 3000), TimeZoneInfo.Utc).Contains);
        }
        Assert.Empty(real.Except(files));
    }

    /// <summary>A copy of a whole site that got a name of its own may share the folder. It leaves the other's alone while they are of use.</summary>
    [Fact]
    public void Backups_with_another_sites_name_go_only_when_they_are_past_any_time()
    {
        var options = new BackupOptions();
        List<BackupFile> ours = [], theirs = [];
        for (var night = 0; night < 100; night++)
        {
            var now = Night(night);
            ours.Add(BackupFile.For("x", Id, now, null));
            var expired = BackupFile.Expired([.. ours, .. theirs.Select(f => f with { OtherSite = true })], options, now, TimeZoneInfo.Utc);
            ours.RemoveAll(expired.Contains);
            // The other is a minute later, and would remove no fewer itself.
            theirs.Add(BackupFile.For("y", Id, now.AddMinutes(1), null));
            var theirOwn = BackupFile.Expired(theirs, options, now.AddMinutes(1), TimeZoneInfo.Utc);
            Assert.Empty(expired.Where(f => f.OtherSite).Select(f => f.Name).Except(theirOwn.Select(f => f.Name)));
            theirs.RemoveAll(theirOwn.Contains);
        }
    }

    private static DateTime Night(int number) => new DateTime(2026, 12, 30, 2, 0, 0, DateTimeKind.Utc).AddDays(number);

    [Fact]
    public void Those_from_before_an_upgrade_stay_for_four_weeks_the_newest_of_each_version()
    {
        var now = new DateTime(2026, 12, 30, 2, 0, 0, DateTimeKind.Utc);
        BackupFile Before(double daysAgo, string from) => BackupFile.For("x", Id, now.AddDays(-daysAgo), from);
        BackupFile first = Before(13, "20260101000000"), again = Before(12.9, "20260101000000"), halfway = Before(12.8, "20260202000000"),
            old = Before(29, "20250101000000");
        var nights = Enumerable.Range(0, 4).Select(d => BackupFile.For("x", Id, now.AddDays(-d), null));

        var expired = BackupFile.Expired([first, again, halfway, old, .. nights], new BackupOptions(), now, TimeZoneInfo.Utc);

        Assert.Equal([first, old], expired);
    }

    // ---- when they are due ----

    [Fact]
    public void Backups_are_due_at_the_same_times_every_day_also_when_the_clocks_change()
    {
        static DateTime Utc(int month, int day, int hour, int minute = 0) => new(2026, month, day, hour, minute, 0, DateTimeKind.Utc);
        var nightly = new BackupOptions { At = "01:30" };
        Assert.Equal(Utc(7, 1, 0, 30), BackupSchedule.Latest(nightly, Utc(7, 1, 12), London)); // summer time
        Assert.Equal(Utc(1, 1, 1, 30), BackupSchedule.Latest(nightly, Utc(1, 1, 1, 30), London));
        Assert.Equal(Utc(1, 2, 1, 30), BackupSchedule.Next(nightly, Utc(1, 1, 1, 30), London));

        // 29 March has no 01:30, and 25 October has it twice.
        Assert.Equal(Utc(3, 29, 1, 30), BackupSchedule.Next(nightly, Utc(3, 28, 12), London));
        var october = BackupSchedule.Next(nightly, Utc(10, 24, 12), London);
        Assert.Equal(25, october.Day);
        Assert.Equal(26, BackupSchedule.Next(nightly, october, London).Day);

        var often = new BackupOptions { At = "20:00", EveryHours = 6 };
        Assert.Equal(Utc(1, 1, 14), BackupSchedule.Next(often, Utc(1, 1, 9), TimeZoneInfo.Utc));
        Assert.Equal(Utc(1, 1, 8), BackupSchedule.Latest(often, Utc(1, 1, 9), TimeZoneInfo.Utc));
        Assert.Equal(Utc(1, 2, 2), BackupSchedule.Next(often, Utc(1, 1, 20), TimeZoneInfo.Utc));
    }

    /// <summary>The one place whose clocks leave out two hours.</summary>
    [Fact]
    public void Two_hours_can_be_left_out()
    {
        var troll = TimeZoneInfo.FindSystemTimeZoneById("Antarctica/Troll");
        var at = BackupSchedule.Next(new BackupOptions { At = "01:30" }, new DateTime(2026, 3, 28, 12, 0, 0, DateTimeKind.Utc), troll);
        Assert.Equal(new DateTime(2026, 3, 29, 1, 30, 0, DateTimeKind.Utc), at);
    }

    [Fact]
    public async Task Backups_go_on_when_the_clock_was_ahead_and_is_put_right()
    {
        await SeedAsync();
        _time.Advance(TimeSpan.FromDays(300));
        var scheduler = Scheduler(Service());
        await scheduler.MakeIfDueAsync(Ct);
        _time.Advance(TimeSpan.FromDays(-300));

        await scheduler.MakeIfDueAsync(Ct); // still running
        Assert.Equal(2, Files().Length);
        _time.Advance(TimeSpan.FromDays(1));
        await Scheduler(Service()).MakeIfDueAsync(Ct); // started again, and going by the folder
        Assert.Equal(3, Files().Length);
        await Scheduler(Service()).MakeIfDueAsync(Ct); // and once more: today's is there
        Assert.Equal(3, Files().Length);
    }

    private BackupScheduler Scheduler(BackupService service) => new(service, Audit(), _time, new ListLogger<BackupScheduler>(_log));

    private AuditService Audit() => new(new TestDbFactory(
        new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(DbEncryption.KeyedConnectionString(DbPath, null, b => b.Pooling = false)).Options, _time, "london"),
        Options.Create(new AuditOptions()), _time, new ListLogger<AuditService>(_log), Sessions());

    private SessionService Sessions() => new(new TestDbFactory(
        new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(DbEncryption.KeyedConnectionString(DbPath, null, b => b.Pooling = false)).Options, _time, "london"),
        new DevAuthenticator(Options.Create(new DevAuthOptions())), new SignInMethods(Directory: false, LocalAccounts: false, Development: true),
        Options.Create(new AuthSessionOptions()), _time, new ListLogger<SessionService>(_log));

    private BackupAdministration Administration(BackupService service) =>
        new(service, Audit(), Sessions(), new ListLogger<BackupAdministration>(_log));

    /// <summary>What the audit log says about backups, the oldest first.</summary>
    private async Task<string[]> AuditedAsync()
    {
        await using var db = Context(DbPath, null);
        return (await db.AuditEvents.Where(e => e.Action.StartsWith("backup.")).ToListAsync(Ct)).OrderBy(e => e.OriginSeq)
            .Select(e => $"{e.Username} {e.Action} {e.Target}").ToArray();
    }

    [Fact]
    public async Task A_missed_backup_is_made_up_for_and_one_that_is_there_is_not_made_again()
    {
        await SeedAsync();
        var scheduler = Scheduler(Service());

        await scheduler.MakeIfDueAsync(Ct); // none yet
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Single(Files());

        await Scheduler(Service()).MakeIfDueAsync(Ct); // after a restart
        Assert.Single(Files());

        _time.Advance(TimeSpan.FromHours(26)); // off over night
        await Scheduler(Service()).MakeIfDueAsync(Ct);
        Assert.Equal(2, Files().Length);
    }

    [Fact]
    public async Task A_backup_from_before_an_upgrade_does_not_stand_in_for_the_nightly_one()
    {
        await SeedAsync();
        await Service().MakeAsync("20260101000000", Ct);
        await Scheduler(Service()).MakeIfDueAsync(Ct);
        Assert.Equal(2, Files().Length);
    }

    [Fact]
    public async Task A_failed_backup_is_tried_again_less_and_less_often()
    {
        await SeedAsync();
        var folder = Path.Combine(_dir, "share");
        var scheduler = Scheduler(Service(new BackupOptions { Path = folder }));

        for (var minute = 0; minute < 12 * 60; minute++)
        {
            await scheduler.MakeIfDueAsync(Ct);
            _time.Advance(TimeSpan.FromMinutes(1));
        }
        // At 0, 15, 45, 105, 225 and 465 minutes; the next would be at 705.
        Assert.Equal(7, _log.Count(l => l.StartsWith("Warning: The backup failed")));

        Directory.CreateDirectory(folder); // the share is back
        _time.Advance(TimeSpan.FromHours(4));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Single(Files(folder));
    }

    // ---- noticing when it does not work ----

    [Fact]
    public async Task A_failure_shows_until_a_backup_has_worked_again_and_is_audited_once()
    {
        await SeedAsync();
        var folder = Path.Combine(_dir, "share");
        var service = Service(new BackupOptions { Path = folder });
        var scheduler = Scheduler(service);
        Assert.True(service.Status.IsWell); // nothing was due yet

        await scheduler.MakeIfDueAsync(Ct);
        Assert.False(service.Status.IsWell);
        Assert.Contains("check that the share is mounted", service.Status.Problem);
        Assert.Equal(_time.GetUtcNow().UtcDateTime.AddMinutes(15), service.Status.Failure!.NextTryUtc);
        _time.Advance(TimeSpan.FromMinutes(15));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Equal(["server backup.failure backup"], await AuditedAsync()); // not again for each try
        var next = service.Status.Failure!.NextTryUtc;
        await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct)); // with the button
        Assert.Equal(next, service.Status.Failure!.NextTryUtc); // which does not change when Harpo tries it

        Directory.CreateDirectory(folder);
        Assert.False(service.Status.IsWell);
        _time.Advance(TimeSpan.FromMinutes(30));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.True(service.Status.IsWell);
        Assert.Null(service.Status.Problem);
        Assert.Equal(_time.GetUtcNow().UtcDateTime, service.Status.LastUtc);

        // It counts as a new failure from here on.
        Directory.Delete(folder, recursive: true);
        _time.Advance(TimeSpan.FromHours(1));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Equal(2, (await AuditedAsync()).Length);
    }

    [Fact]
    public async Task A_folder_that_is_gone_is_noticed_within_the_hour_and_files_that_are_gone_are_made_up_for()
    {
        await SeedAsync();
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "share")).FullName;
        var service = Service(new BackupOptions { Path = folder });
        var scheduler = Scheduler(service);
        await scheduler.MakeIfDueAsync(Ct);

        File.Delete(Path.Combine(folder, Files(folder).Single()));
        _time.Advance(TimeSpan.FromMinutes(59));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Empty(Files(folder));
        _time.Advance(TimeSpan.FromMinutes(1));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Single(Files(folder));

        Directory.Move(folder, folder + "-away");
        _time.Advance(TimeSpan.FromHours(1));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.False(service.Status.IsWell);
    }

    [Theory]
    [InlineData(24, 48)]
    [InlineData(1, 24)] // a big database can take longer than two hours
    public async Task Harpo_not_getting_round_to_it_at_all_shows(int everyHours, int hours)
    {
        await SeedAsync();
        var service = Service(new BackupOptions { EveryHours = everyHours });
        var scheduler = Scheduler(service);
        await scheduler.MakeIfDueAsync(Ct);

        _time.SetClock(TimeSpan.FromDays(30)); // set, or the virtual machine was paused
        Assert.True(service.Status.IsWell);
        _time.Advance(TimeSpan.FromHours(hours));
        Assert.True(service.Status.IsWell);
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.False(service.Status.IsWell);
        Assert.Contains("restart it", service.Status.Problem);

        await scheduler.MakeIfDueAsync(Ct);
        Assert.True(service.Status.IsWell);
    }

    [Fact]
    public async Task Making_up_for_deleted_files_is_no_problem()
    {
        await SeedAsync();
        var service = Service();
        var scheduler = Scheduler(service);
        for (var hour = 0; hour < 240; hour++)
        {
            await scheduler.MakeIfDueAsync(Ct);
            _time.Advance(TimeSpan.FromHours(1));
        }
        Directory.Delete(BackupDir, recursive: true);

        await service.LookAsync(Ct); // the page may notice first
        Assert.True(service.Status.IsWell);
        var meanwhile = new List<string?>();
        service.Reached = _ => meanwhile.Add(service.Status.Problem);
        await scheduler.MakeIfDueAsync(Ct);

        Assert.NotEmpty(meanwhile);
        Assert.All(meanwhile, Assert.Null);
        Assert.Single(Files());
    }

    /// <summary>Harpo waits longer and longer after its own failures. One that worked meanwhile ends that.</summary>
    [Fact]
    public async Task After_the_button_worked_harpo_does_not_go_on_waiting()
    {
        await SeedAsync();
        var folder = Path.Combine(_dir, "share");
        var service = Service(new BackupOptions { Path = folder });
        var scheduler = Scheduler(service);
        for (var minute = 0; minute < 6 * 60; minute++) // the next try would be hours away
        {
            await scheduler.MakeIfDueAsync(Ct);
            _time.Advance(TimeSpan.FromMinutes(1));
        }
        Directory.CreateDirectory(folder);
        await Administration(service).MakeNowAsync(TestSite.User("alice", siteAdmin: true));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.Single(Files(folder));

        Directory.Move(folder, folder + "-away");
        _time.Advance(TimeSpan.FromHours(1));
        await scheduler.MakeIfDueAsync(Ct);

        Assert.False(service.Status.IsWell);
        Assert.Equal(_time.GetUtcNow().UtcDateTime.AddMinutes(15), service.Status.Failure!.NextTryUtc);
        Assert.Equal(2, (await AuditedAsync()).Count(a => a == "server backup.failure backup"));
    }

    [Fact]
    public async Task Harpo_makes_none_of_its_own_while_the_button_is_making_one()
    {
        await SeedAsync();
        var service = Service();
        var scheduler = Scheduler(service);
        Task? own = null;
        service.Reached = step => own ??= step == "copied" ? scheduler.MakeIfDueAsync(Ct) : null;

        await service.MakeAsync(ct: Ct);
        await own!;

        Assert.Single(Files());
    }

    [Fact]
    public async Task Only_the_button_shows_that_somebody_is_there_and_not_the_page_looking_by_itself()
    {
        await SeedAsync();
        var sessions = Sessions();
        var id = await sessions.CreateAsync(new AuthResult("alice", "Alice", true), ct: Ct);
        var alice = TestSite.User("alice", siteAdmin: true) with { SessionId = id };
        var administration = Administration(Service());
        async Task<DateTime> SeenAsync()
        {
            await using var db = Context(DbPath, null);
            return (await db.UserSessions.SingleAsync(Ct)).LastSeenAtUtc;
        }
        var signedIn = await SeenAsync();
        _time.Advance(TimeSpan.FromHours(1));

        await administration.LookAsync(alice, Ct);
        Assert.Equal(signedIn, await SeenAsync());
        await administration.MakeNowAsync(alice);
        Assert.Equal(_time.GetUtcNow().UtcDateTime, await SeenAsync());
    }

    [Theory]
    [InlineData("/data/backups", true)]
    [InlineData("/data/named", true)]
    [InlineData("/other-volume", true)] // of Docker's, on the same disk
    [InlineData("/data/backups-elsewhere/x", false)]
    [InlineData("/data/backups-elsewhere", false)]
    [InlineData("/data/back", true)]
    [InlineData("/mnt/my share/harpo", false)]
    [InlineData("/our share/harpo", true)]
    [InlineData("/database", false)] // not in /data
    [InlineData("/not mounted", false)] // inside the container
    [InlineData("/twice", false)]
    public void Folders_on_one_disk_are_told_from_others(string folder, bool same)
    {
        string[] mounts =
        [
            "374 285 0:84 / / rw,relatime - overlay overlay rw",
            "383 374 254:1 /docker/volumes/a/_data /data rw,relatime master:1 - ext4 /dev/vda1 rw",
            "384 374 254:1 /docker/volumes/b/_data /other-volume rw,relatime master:1 - ext4 /dev/vda1 rw",
            "385 383 8:17 / /data/backups-elsewhere rw,relatime - ext4 /dev/sdb1 rw",
            @"386 374 0:97 / /mnt/my\040share rw,relatime - nfs4 nas:/x rw",
            @"389 374 254:1 / /our\040share rw,relatime - ext4 /dev/vda1 rw",
            "387 374 254:1 / /twice rw,relatime - ext4 /dev/vda1 rw",
            "388 387 0:99 / /twice rw,relatime - nfs4 nas:/y rw",
        ];
        Assert.Equal(same, Disks.DiskOf(mounts, folder) == Disks.DiskOf(mounts, "/data"));
        Assert.True(Disks.AreSame(_dir, _dir)); // whatever this runs on
    }

    [Fact]
    public void Turned_off_is_no_problem_but_monitoring_hears_of_it()
    {
        var service = Service(new BackupOptions { Enabled = false });
        Assert.Null(service.Status.Problem);
        Assert.False(service.Status.IsWell);
    }

    [Fact]
    public async Task A_backup_from_before_an_upgrade_neither_counts_as_the_last_nor_ends_a_failure()
    {
        await SeedAsync();
        var service = Service();
        service.Status.Failed("the disk is full");

        await service.MakeAsync("20260101000000", Ct);
        Assert.Null(service.Status.LastUtc);
        Assert.Equal("the disk is full", service.Status.Problem);

        await service.LookAsync(Ct);
        Assert.Null(service.Status.LastUtc);
    }

    [Fact]
    public async Task The_button_makes_one_and_says_who_wanted_it()
    {
        await SeedAsync();
        var service = Service();
        var administration = Administration(service);
        service.Reached = _ => Assert.True(administration.IsRunning);

        var file = await administration.MakeNowAsync(TestSite.User("alice", siteAdmin: true));

        Assert.False(administration.IsRunning);
        var stored = Assert.Single(await administration.LookAsync(TestSite.User("alice", siteAdmin: true), Ct));
        Assert.Equal((file, new FileInfo(Path.Combine(BackupDir, file.Name)).Length), (stored.File, stored.Bytes));
        Assert.Equal(["alice backup.make " + file.Name], await AuditedAsync());
        await Scheduler(service).MakeIfDueAsync(Ct);
        Assert.Equal(["alice backup.make " + file.Name], await AuditedAsync()); // Harpo's own are not recorded
    }

    [Fact]
    public async Task A_failed_try_with_the_button_shows_and_harpo_tries_it_again_itself()
    {
        await SeedAsync();
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "share")).FullName;
        var service = Service(new BackupOptions { Path = folder });
        var scheduler = Scheduler(service);
        await scheduler.MakeIfDueAsync(Ct); // last night's is there
        Directory.Move(folder, folder + "-away");

        await Assert.ThrowsAsync<BackupException>(() => Administration(service).MakeNowAsync(TestSite.User("alice", siteAdmin: true)));

        Assert.False(service.Status.IsWell);
        Assert.Equal(["alice backup.failure backup"], await AuditedAsync());
        Directory.Move(folder + "-away", folder);
        _time.Advance(TimeSpan.FromHours(1));
        await scheduler.MakeIfDueAsync(Ct);
        Assert.True(service.Status.IsWell);
        Assert.Equal(2, Files(folder).Length);
    }

    [Fact]
    public async Task Only_a_site_admin_who_is_signed_in_sees_and_makes_backups()
    {
        await SeedAsync();
        var administration = Administration(Service());
        foreach (var user in new[] { TestSite.User("bob"), TestSite.User("alice", siteAdmin: true) with { SessionId = "ended" } })
        {
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => administration.MakeNowAsync(user));
            await Assert.ThrowsAsync<VaultAccessDeniedException>(() => administration.LookAsync(user, Ct));
        }
        Assert.Empty(Files());
        Assert.Empty(await AuditedAsync());
    }

    [Fact]
    public async Task A_second_one_at_the_same_time_is_not_made()
    {
        await SeedAsync();
        var service = Service();
        Task? second = null;
        service.Reached = step => second ??= step == "copied" ? Administration(service).MakeNowAsync(TestSite.User("alice", siteAdmin: true)) : null;

        await service.MakeAsync(ct: Ct);

        Assert.Contains("already", (await Assert.ThrowsAsync<BackupException>(() => second!)).Message);
        Assert.Single(Files());
        Assert.True(service.Status.IsWell);
    }

    /// <summary>What the dialog for purging promises: whatever was in a backup when it was purged is in none by that day's end.</summary>
    [Theory]
    [InlineData(7, 4, 24, "UTC")]
    [InlineData(7, 4, 6, "Pacific/Auckland")]
    [InlineData(1, 0, 24, "UTC")]
    [InlineData(45, 4, 24, "America/New_York")]
    [InlineData(1, 1, 1, "Europe/Berlin")]
    public void By_the_day_that_is_named_no_backup_from_before_a_purge_is_left(int days, int weeks, int hours, string zoneId)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById(zoneId);
        var options = new BackupOptions { KeepDays = days, KeepWeeks = weeks, EveryHours = hours };
        var start = new DateTime(2026, 2, 20, 0, 0, 0, DateTimeKind.Utc);
        var latest = 0;
        for (var weekday = 0; weekday < 7; weekday++)
        {
            var purged = start.AddDays(weekday).AddHours(20);
            var upgrade = BackupFile.For("london", Id, purged.AddHours(-1), "20260101000000");
            var files = new List<BackupFile>();
            for (var now = BackupSchedule.Next(options, start.AddDays(-10), zone); ; now = BackupSchedule.Next(options, now, zone))
            {
                files.Add(BackupFile.For("london", Id, now, null));
                if (now > purged && files.Count(f => f.MadeAtUtc > purged) == 1)
                {
                    files.Add(upgrade);
                }
                files = files.Except(BackupFile.Expired(files, options, now, zone)).ToList();
                if (now > purged && files.All(f => f.MadeAtUtc > purged))
                {
                    var gone = DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(now, zone));
                    var named = BackupFile.GoneBy(options, purged, zone);
                    Assert.True(gone <= named, $"Purged {purged:O}: named {named}, gone {gone}");
                    latest = Math.Max(latest, gone.DayNumber - named.DayNumber + 100);
                    break;
                }
            }
        }
        Assert.InRange(latest, 98, 100); // and not much later than it has to be
    }

    // ---- settings ----

    private static BackupSettings Configure(params (string Name, string Value)[] values) => BackupSettings.FromConfiguration(
        new ConfigurationBuilder().AddInMemoryCollection(values.ToDictionary(v => "Harpo:Backup:" + v.Name, v => (string?)v.Value)).Build(),
        "Data Source=/data/harpo.db", new DbEncryptionOptions("key", null, false));

    [Fact]
    public void Nothing_has_to_be_set()
    {
        var settings = Configure();
        Assert.True(settings.Enabled);
        Assert.Equal(Path.GetFullPath("/data/backups"), settings.Folder);
        Assert.True(settings.MayCreateFolder);
        Assert.Equal("key", settings.DatabaseKey);
        Assert.False(Configure(("Path", "/backups")).MayCreateFolder);
        Assert.False(Configure(("Enabled", "false"), ("At", "nonsense")).Enabled);
        Assert.False(new BackupSettings(new BackupOptions(), ":memory:", null).Enabled);
    }

    [Theory]
    [InlineData("Path", "backups")]
    [InlineData("At", "25:00")]
    [InlineData("At", "")]
    [InlineData("EveryHours", "5")]
    [InlineData("EveryHours", "0")]
    [InlineData("KeepDays", "0")]
    [InlineData("KeepWeeks", "-1")]
    public void A_setting_that_makes_no_sense_stops_the_start_and_is_named(string name, string value) =>
        Assert.Contains($"Harpo:Backup:{name} is", Assert.Throws<InvalidOperationException>(() => Configure((name, value))).Message);
}
