using Harpo.Backups;
using Harpo.Data;
using Harpo.Security;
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

        Assert.Equal("harpo-london-20260101T000000Z.backup", file.Name);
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
        using var stop = new CancellationTokenSource();
        var written = 0;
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
            made.Add(await Service().MakeAsync(ct: Ct));
        }
        await stop.CancelAsync();
        await writing;

        Assert.True(written > 0);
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

    [Fact]
    public async Task While_the_master_key_is_being_changed_backups_work_and_have_the_new_key()
    {
        await SeedAsync();
        var file = await Service(masterKey: "the new key", previousKeys: [TestSite.MasterKey]).MakeAsync(ct: Ct);
        await using var backup = Open(file, "the new key");
        Assert.Equal(1, await backup.PasswordEntries.CountAsync(Ct));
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
        Assert.Equal([made.Name], Files());
    }

    [Fact]
    public async Task What_a_killed_harpo_left_is_removed_and_other_files_are_not()
    {
        await SeedAsync();
        Directory.CreateDirectory(BackupDir);
        await File.WriteAllTextAsync(DbPath + ".backup-tmp", "half a copy", Ct);
        string[] others = ["harpo-paris-20250101T000000Z.backup", "harpo-paris-20250101T000000Z.backup.part", "notes.txt", "harpo-london-old.backup"];
        foreach (var name in others.Append("harpo-london-20250101T000000Z.backup.part"))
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

    [Fact]
    public async Task A_backup_does_not_take_the_last_of_the_disk()
    {
        await SeedAsync();
        var service = Service();
        service.FreeSpace = _ => 20 * 1024 * 1024;

        var ex = await Assert.ThrowsAsync<BackupException>(() => service.MakeAsync(ct: Ct));

        Assert.Contains("not enough free disk space", ex.Message);
        Assert.Empty(Files());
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

    [Theory]
    [InlineData("plain", null)]
    [InlineData("encrypted-wal", "net10-fixture-database-key")]
    public async Task Before_an_upgrade_the_database_is_backed_up_as_the_version_before_had_it(string fixture, string? key)
    {
        CopyFixture(fixture);
        var factory = new Factory(() => Context(DbPath, key));
        string last;
        await using (var before = Context(DbPath, key))
        {
            last = (await before.Database.GetAppliedMigrationsAsync(Ct)).Last();
        }

        await Service(databaseKey: key, masterKey: "whatever it was").BeforeUpgradeAsync(factory, Ct);

        var file = Assert.Single(Service().List());
        Assert.Equal(last.Split('_')[0], file.UpgradedFrom);
        await using (var backup = Open(file, "whatever it was"))
        {
            Assert.Equal(last, (await backup.Database.GetAppliedMigrationsAsync(Ct)).Last());
        }

        // Once upgraded there is nothing to do.
        await using (var db = Context(DbPath, key))
        {
            await db.Database.MigrateAsync(Ct);
        }
        await Service(databaseKey: key, masterKey: "whatever it was").BeforeUpgradeAsync(factory, Ct);
        Assert.Single(Files());
    }

    [Fact]
    public async Task An_upgrade_goes_ahead_without_a_backup_if_it_has_to()
    {
        CopyFixture("plain");
        var service = Service(new BackupOptions { Path = Path.Combine(_dir, "not mounted") });

        await service.BeforeUpgradeAsync(new Factory(() => Context(DbPath, null)), Ct);

        Assert.Contains(_log, l => l.StartsWith("Warning: There is no backup from before this upgrade") && l.EndsWith("Starting anyway."));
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
    [InlineData("a-20260101T000000Z")]
    [InlineData("Zürich / HQ")]
    [InlineData("../../etc")]
    public void A_name_says_whose_backup_it_is_and_when_it_was_made(string site)
    {
        var at = new DateTime(2026, 12, 30, 2, 0, 0, DateTimeKind.Utc);
        foreach (var from in new[] { null, "20261225050740" })
        {
            var file = BackupFile.For(site, at.AddMilliseconds(5), from);
            Assert.Equal(new BackupFile(file.Name, at, from), BackupFile.Parse(file.Name, site));
            Assert.Null(BackupFile.Parse(file.Name, "a"));
            Assert.Null(BackupFile.Parse(file.Name, "Zurich / HQ"));
            Assert.Null(BackupFile.Parse(file.Name + ".part", site));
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
            files.Add(BackupFile.For("x", now, null));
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
    public void The_newest_stays_however_old_it_is()
    {
        var old = BackupFile.For("x", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc), null);
        var older = BackupFile.For("x", new DateTime(2019, 1, 1, 0, 0, 0, DateTimeKind.Utc), null);
        Assert.Equal([older], BackupFile.Expired([older, old], new BackupOptions(), DateTime.UtcNow, TimeZoneInfo.Utc));
    }

    [Fact]
    public void Those_from_before_an_upgrade_stay_for_four_weeks_the_newest_of_each_version()
    {
        var now = new DateTime(2026, 12, 30, 2, 0, 0, DateTimeKind.Utc);
        BackupFile Before(double daysAgo, string from) => BackupFile.For("x", now.AddDays(-daysAgo), from);
        BackupFile first = Before(3, "20260101000000"), again = Before(2.9, "20260101000000"), halfway = Before(2.8, "20260202000000"),
            old = Before(29, "20250101000000"), nightly = BackupFile.For("x", now, null);

        var expired = BackupFile.Expired([first, again, halfway, old, nightly], new BackupOptions(), now, TimeZoneInfo.Utc);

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

    private BackupScheduler Scheduler(BackupService service) => new(service, _time, new ListLogger<BackupScheduler>(_log));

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
