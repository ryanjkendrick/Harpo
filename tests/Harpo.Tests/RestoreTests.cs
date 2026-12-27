using Harpo.Backups;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>
/// The commands that list, check and restore backups: that a restored site has what the backup has and nobody signed in,
/// that whatever goes wrong leaves the current database as it was, and which backups are refused.
/// </summary>
public sealed class RestoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("harpo-restore-cmd-").FullName;
    private readonly ManualTime _time = new();

    private string DbPath => Path.Combine(_dir, "harpo.db");
    private string BackupDir => Path.Combine(_dir, "backups");
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private HarpoDbContext Context(string path, string? key) => new(
        new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(DbEncryption.KeyedConnectionString(path, key, b => b.Pooling = false)).Options,
        _time, Options.Create(new SiteOptions { SiteId = "london" }));

    /// <summary>Starts a site's database, or goes on with it, and adds a group and somebody signed in.</summary>
    private async Task WriteAsync(string group, string? databaseKey = null, string masterKey = TestSite.MasterKey)
    {
        await using var db = Context(DbPath, databaseKey);
        await db.Database.MigrateAsync(Ct);
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL", Ct);
        db.Groups.Add(new Group { Id = Guid.NewGuid(), Name = group });
        db.UserSessions.Add(new UserSession { Id = group, Username = "alice" });
        if (!await db.SiteSettings.AnyAsync(s => s.Id == KeyRotation.CanaryId, Ct))
        {
            db.SiteSettings.Add(new SiteSetting { Id = KeyRotation.CanaryId, Value = new CryptoService(masterKey).Encrypt(KeyRotation.CanaryPlaintext) });
        }
        await db.SaveChangesAsync(Ct);
    }

    private async Task<string> BackUpAsync(string? databaseKey = null, string masterKey = TestSite.MasterKey, string[]? previous = null, string site = "london")
    {
        var service = new BackupService(new BackupSettings(new BackupOptions(), DbPath, databaseKey), new CryptoService(masterKey, previous),
            Options.Create(new SiteOptions { SiteId = site }), _time, NullLogger<BackupService>.Instance) { FreeSpace = _ => null };
        return Path.Combine(BackupDir, (await service.MakeAsync(ct: Ct)).Name);
    }

    private BackupRestore Restore(string? databaseKey = null, string masterKey = TestSite.MasterKey, string[]? previous = null, string site = "london") =>
        new(new BackupSettings(new BackupOptions(), DbPath, databaseKey), new CryptoService(masterKey, previous), site, _time, NullLogger.Instance)
        {
            WaitSeconds = 0,
        };

    private async Task<string> GroupsAsync(string path, string? key = null)
    {
        await using var db = Context(path, key);
        return string.Join(",", (await db.Groups.Select(g => g.Name).ToListAsync(Ct)).Order());
    }

    private string[] Files() => Directory.GetFiles(_dir).Select(f => Path.GetFileName(f)).Where(f => f != "harpo.db.lock").Order().ToArray();

    /// <summary>What is in the folder, byte for byte.</summary>
    private Dictionary<string, string> Snapshot() => Directory.GetFiles(_dir, "*", SearchOption.AllDirectories)
        .Where(f => !f.EndsWith(".lock") && !f.EndsWith("-shm")).ToDictionary(f => f, f => Convert.ToHexString(File.ReadAllBytes(f)));

    // ---- what it does ----

    [Theory]
    [InlineData(null, null)]
    [InlineData("database key", "database key")]
    [InlineData(null, "set since")]
    [InlineData("lost since", null)]
    public async Task A_restored_site_has_what_the_backup_has_and_nobody_signed_in(string? then, string? now)
    {
        await WriteAsync("before", then);
        var backup = await BackUpAsync(then);
        await WriteAsync("after", then);

        var restored = await Restore(now).RestoreAsync(backup, Ct);

        Assert.Equal((1, "london", _time.GetUtcNow().UtcDateTime), (restored.Backup.Groups, restored.Backup.Site, restored.Backup.MadeAtUtc));
        Assert.Equal(now is null, await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal("before", await GroupsAsync(DbPath, now));
        await using (var db = Context(DbPath, now))
        {
            Assert.Empty(await db.UserSessions.ToListAsync(Ct));
            Assert.False(await DbInitializer.TableExistsAsync(db, "HarpoBackup"));
        }
        Assert.Equal([DbPath + ".before-restore-20260101T000000Z"], restored.SetAside);
        Assert.Equal(then is not null, restored.WasEncrypted);
        Assert.Equal("after,before", await GroupsAsync(restored.SetAside[0], then));
        Assert.DoesNotContain("harpo.db.restoring", Files());
        Assert.Single(Directory.GetFiles(BackupDir)); // nothing was written beside the backup

        // A second one, in the same second, keeps both.
        var again = await Restore(now).RestoreAsync(backup, Ct);
        Assert.Equal([DbPath + ".before-restore-20260101T000001Z"], again.SetAside);
        Assert.Equal("after,before", await GroupsAsync(restored.SetAside[0], then));
    }

    /// <summary>The backup opens with the old key. The start then re-encrypts what is in it, as for any other change of the key.</summary>
    [Fact]
    public async Task After_the_master_key_was_changed_a_backup_needs_the_previous_one()
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();

        var ex = await Assert.ThrowsAsync<BackupException>(() => Restore(masterKey: "new").RestoreAsync(backup, Ct));
        Assert.Contains("Harpo:PreviousMasterKeys", ex.Message);

        var restored = await Restore(masterKey: "new", previous: ["another", TestSite.MasterKey]).RestoreAsync(backup, Ct);
        Assert.True(restored.Backup.Contents.NeedsPreviousKey);
        Assert.Equal("before", await GroupsAsync(DbPath));
    }

    [Fact]
    public async Task A_backup_made_while_the_master_key_was_being_changed_says_which_key_is_missing()
    {
        await WriteAsync("before");
        var backup = await BackUpAsync(masterKey: "new", previous: [TestSite.MasterKey]);

        var ex = await Assert.ThrowsAsync<BackupException>(() => Restore(masterKey: "new").CheckAsync(backup, Ct));

        Assert.Contains("needs both", ex.Message);
        Assert.Equal(1, (await Restore(masterKey: "new", previous: [TestSite.MasterKey]).CheckAsync(backup, Ct)).Groups);
    }

    // ---- when the current database is broken, which is when it is needed ----

    [Theory]
    [InlineData("missing")]
    [InlineData("empty")]
    [InlineData("damaged")]
    [InlineData("other key")]
    public async Task A_database_that_does_not_open_is_replaced_too(string how)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        SqliteConnection.ClearAllPools();
        var garbage = Enumerable.Repeat((byte)7, 5000).ToArray();
        switch (how)
        {
            case "missing":
                File.Delete(DbPath);
                break;
            case "empty":
                await File.WriteAllBytesAsync(DbPath, [], Ct);
                break;
            case "damaged":
                await File.WriteAllBytesAsync(DbPath, [.. (await File.ReadAllBytesAsync(DbPath, Ct))[..100], .. garbage], Ct);
                break;
            default:
                File.Delete(DbPath);
                await WriteAsync("x", "a key nobody has any more");
                break;
        }
        // What SQLite would otherwise apply to the new database, or try to.
        await File.WriteAllBytesAsync(DbPath + "-wal", garbage, Ct);
        await File.WriteAllBytesAsync(DbPath + "-journal", garbage, Ct);

        var restored = await Restore().RestoreAsync(backup, Ct);

        Assert.Equal("before", await GroupsAsync(DbPath));
        Assert.Equal(how == "missing", !restored.SetAside.Contains(DbPath + ".before-restore-20260101T000000Z"));
        Assert.Contains("harpo.db.before-restore-20260101T000000Z-wal", Files());
        Assert.DoesNotContain("harpo.db-journal", Files());
    }

    // ---- what goes wrong ----

    [Theory]
    [InlineData("copied")]
    [InlineData("opened")]
    [InlineData("set aside")]
    [InlineData("replacing")]
    public async Task Whatever_goes_wrong_leaves_the_current_database(string step)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        await WriteAsync("after");
        SqliteConnection.ClearAllPools();
        var files = Files().Where(f => !f.EndsWith("-wal") && !f.EndsWith("-shm")).ToArray();
        var restore = Restore();
        restore.Reached = reached =>
        {
            if (reached == step)
            {
                throw new IOException("stopped here");
            }
        };

        Assert.Contains("stopped here", (await Assert.ThrowsAsync<BackupException>(() => restore.RestoreAsync(backup, Ct))).Message);

        Assert.Equal(files, Files().Where(f => !f.EndsWith("-wal") && !f.EndsWith("-shm")));
        Assert.Equal("after,before", await GroupsAsync(DbPath));
    }

    /// <summary>A database that does not open, with what was done last still in its WAL. SQLite deletes that when it is opened.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_was_done_last_is_set_aside_with_a_database_that_does_not_open(bool works)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        SqliteConnection.ClearAllPools();
        await File.WriteAllBytesAsync(DbPath, [.. (await File.ReadAllBytesAsync(DbPath, Ct))[..16], .. new byte[5000]], Ct);
        var wal = Enumerable.Range(0, 5000).Select(i => (byte)i).ToArray();
        await File.WriteAllBytesAsync(DbPath + "-wal", wal, Ct);
        var restore = Restore();
        restore.Reached = step =>
        {
            if (step == "opened")
            {
                var path = Path.Combine(AsItIs(step), "harpo.db");
                BackupRestore.UndoInterrupted(path, NullLogger.Instance);
                Assert.Equal(wal, File.ReadAllBytes(path + "-wal"));
            }
            if (step == "replacing" && !works)
            {
                throw new IOException("stopped here");
            }
        };

        if (works)
        {
            var restored = await restore.RestoreAsync(backup, Ct);
            Assert.Equal(wal, await File.ReadAllBytesAsync(restored.SetAside[1], Ct));
            Assert.Equal("before", await GroupsAsync(DbPath));
            return;
        }
        await Assert.ThrowsAsync<BackupException>(() => restore.RestoreAsync(backup, Ct));
        Assert.Equal(wal, await File.ReadAllBytesAsync(DbPath + "-wal", Ct));
        Assert.Equal(["harpo.db", "harpo.db-wal"], Files());
    }

    /// <summary>
    /// A healthy database, and what a killed Harpo left in its WAL, but settings that don't open it. The files as they are at
    /// every step are what a restore killed there would leave.
    /// </summary>
    [Theory]
    [InlineData("a mistyped key", true)]
    [InlineData("a mistyped key", false)]
    [InlineData("the right key", true)]
    [InlineData("the right key", false)]
    public async Task Killed_at_any_step_the_latest_changes_are_there_after_the_next_start(string key, bool secondNames)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        File.Delete(DbPath);
        await WriteAsync("first", "the right key");
        SqliteConnection.ClearAllPools();
        await using (var db = Context(DbPath, "the right key"))
        {
            await db.Database.OpenConnectionAsync(Ct);
            db.Groups.Add(new Group { Id = Guid.NewGuid(), Name = "latest" });
            await db.SaveChangesAsync(Ct);
            foreach (var file in new[] { "", "-wal" })
            {
                File.Copy(DbPath + file, Path.Combine(_dir, "crashed" + file));
            }
        }
        foreach (var file in new[] { "", "-wal" })
        {
            File.Move(Path.Combine(_dir, "crashed" + file), DbPath + file, overwrite: true);
        }
        var restore = Restore(key);
        if (!secondNames)
        {
            restore.Link = (_, _) => throw new IOException("not supported here");
        }
        var killed = new List<string>();
        restore.Reached = step =>
        {
            killed.Add(AsItIs(step));
        };

        var restored = await restore.RestoreAsync(backup, Ct);

        Assert.Equal(key == "the right key" ? 1 : 2, restored.SetAside.Count); // then there is nothing left in the WAL
        Assert.Equal("first,latest", await GroupsAsync(restored.SetAside[0], "the right key"));
        Assert.Equal(4, killed.Count);
        foreach (var there in killed)
        {
            var path = Path.Combine(there, "harpo.db");
            BackupRestore.UndoInterrupted(path, NullLogger.Instance);
            Assert.Equal("first,latest", await GroupsAsync(path, "the right key"));
            Assert.DoesNotContain(Directory.GetFiles(there), f => f.Contains("before-restore") || f.EndsWith(".restoring"));
        }

        // One that went on without knowing, such as an older Harpo, is not given the old WAL.
        var late = Path.Combine(killed[^1], "harpo.db");
        await File.WriteAllTextAsync(late + ".restoring", "harpo.db.before-restore-x\n1 1\n", Ct);
        await File.WriteAllTextAsync(late + ".before-restore-x-wal", "old", Ct);
        BackupRestore.UndoInterrupted(late, NullLogger.Instance);
        Assert.Equal("first,latest", await GroupsAsync(late, "the right key"));
        Assert.False(File.Exists(late + ".restoring"));
        Assert.True(File.Exists(late + ".before-restore-x-wal"));
    }

    /// <summary>The files beside the database as a Harpo killed now would leave them, in a folder of their own.</summary>
    private string AsItIs(string step)
    {
        var there = Directory.CreateDirectory(Path.Combine(_dir, "killed at " + step)).FullName;
        foreach (var file in Directory.GetFiles(_dir, "harpo.db*").Where(f => !f.EndsWith(".lock")))
        {
            var copy = Path.Combine(there, Path.GetFileName(file));
            File.Copy(file, copy);
            File.SetLastWriteTimeUtc(copy, File.GetLastWriteTimeUtc(file));
        }
        return there;
    }

    [Theory]
    [InlineData("", "the latest")] // SQLite has just deleted it, or emptied it
    [InlineData("in use", "in use")]
    public async Task Undoing_does_not_put_an_older_wal_over_one_that_is_there(string there, string after)
    {
        await File.WriteAllTextAsync(DbPath, "a database", Ct);
        await File.WriteAllTextAsync(DbPath + "-wal", there, Ct);
        await File.WriteAllTextAsync(DbPath + ".before-restore-x-wal", "the latest", Ct);
        await File.WriteAllTextAsync(DbPath + ".restoring", $"harpo.db.before-restore-x\n10 {File.GetLastWriteTimeUtc(DbPath).Ticks}\n", Ct);

        BackupRestore.UndoInterrupted(DbPath, NullLogger.Instance);

        Assert.Equal(["harpo.db", "harpo.db-wal"], Files());
        Assert.Equal(after, await File.ReadAllTextAsync(DbPath + "-wal", Ct));
    }

    /// <summary>As when a failing disk becomes read-only in the middle of it.</summary>
    [Fact]
    public async Task If_undoing_fails_too_it_says_so_and_the_next_try_does_it()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        await WriteAsync("before");
        var backup = await BackUpAsync();
        SqliteConnection.ClearAllPools();
        await File.WriteAllBytesAsync(DbPath, [.. (await File.ReadAllBytesAsync(DbPath, Ct))[..16], .. new byte[5000]], Ct);
        await File.WriteAllTextAsync(DbPath + "-wal", "the latest", Ct);
        var writable = File.GetUnixFileMode(_dir);
        var restore = Restore();
        restore.Reached = step =>
        {
            if (step == "replacing")
            {
                File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            }
        };
        try
        {
            var ex = await Assert.ThrowsAsync<RestoreUnfinishedException>(() => restore.RestoreAsync(backup, Ct));
            Assert.Contains("Nothing is lost", ex.Message);
            Assert.False(File.Exists(DbPath + "-wal"));
            Assert.Throws<InvalidOperationException>(() => BackupRestore.UndoInterrupted(DbPath, NullLogger.Instance)); // a start does not go on
        }
        finally
        {
            File.SetUnixFileMode(_dir, writable);
        }

        BackupRestore.UndoInterrupted(DbPath, NullLogger.Instance);
        Assert.Equal("the latest", await File.ReadAllTextAsync(DbPath + "-wal", Ct));
        Assert.DoesNotContain(Files(), f => f.Contains("before-restore") || f.EndsWith(".restoring"));
    }

    [Theory]
    [InlineData("the key", null, "WARNING: the file is NOT encrypted, as no Harpo:DatabaseKey is set. The one before was")]
    [InlineData(null, "", "WARNING: the file is NOT encrypted. Harpo:DatabaseKey was given, but is blank")]
    [InlineData("the key", "the key", "The file is encrypted with Harpo:DatabaseKey.")]
    public async Task It_says_whether_the_new_database_is_encrypted(string? then, string? now, string says)
    {
        await WriteAsync("before", then);
        var backup = await BackUpAsync(then);

        var (code, output, _) = await RunWithAsync(now, "restore", backup);

        Assert.Equal(0, code);
        Assert.Contains(says, output);
        Assert.Equal(says.StartsWith("WARNING"), output.Contains("set the key before you start Harpo"));
    }

    /// <summary>At every moment there is a whole database under the usual name, or a start would begin an empty one.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task There_is_a_database_at_every_step(bool secondNames)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        await WriteAsync("after");
        var restore = Restore();
        if (!secondNames)
        {
            restore.Link = (_, _) => throw new IOException("not supported here");
        }
        var steps = new List<string>();
        restore.Reached = step =>
        {
            steps.Add(step);
            var copy = Path.Combine(_dir, "as it is now");
            File.Copy(DbPath, copy, overwrite: true); // without what is beside it
            Assert.Equal("after,before", GroupsAsync(copy).GetAwaiter().GetResult());
            File.Delete(copy);
            if (step == "replacing")
            {
                Assert.Equal("after,before", GroupsAsync(Directory.GetFiles(_dir, "*.before-restore-*Z").Single()).GetAwaiter().GetResult());
            }
        };

        await restore.RestoreAsync(backup, Ct);

        Assert.Equal(["copied", "opened", "set aside", "replacing"], steps);
        Assert.Equal("before", await GroupsAsync(DbPath));
    }

    [Theory]
    [InlineData(true)] // one that is only just starting has nothing but this
    [InlineData(false)] // one from before Harpo had the lock file
    public async Task Not_while_harpo_is_running(bool lockFile)
    {
        await WriteAsync("before");
        var backup = await BackUpAsync();
        await using var site = Context(DbPath, null);
        if (!lockFile)
        {
            await site.Database.OpenConnectionAsync(Ct);
            await site.Groups.CountAsync(Ct);
        }
        using var held = lockFile ? await DbFileLock.AcquireAsync($"Data Source={DbPath}", NullLogger.Instance, 0) : null;

        var ex = await Assert.ThrowsAsync<BackupException>(() => Restore().RestoreAsync(backup, Ct));

        Assert.Contains("still running", ex.Message);
        Assert.DoesNotContain(Files(), f => f.Contains("before-restore") || f.Contains("recrypt"));
        Assert.Equal(1, (await Restore().CheckAsync(backup, Ct)).Groups); // but checking is fine
    }

    [Fact]
    public async Task What_cannot_be_restored_is_refused_and_nothing_changes()
    {
        await WriteAsync("before");
        var good = await BackUpAsync();
        var key = new CryptoService(TestSite.MasterKey).BackupKey;
        SqliteConnection.ClearAllPools();

        async Task<string> Changed(string name, string sql)
        {
            var path = Path.Combine(_dir, name);
            File.Copy(good, path);
            await using var db = Context(path, key);
            await db.Database.ExecuteSqlRawAsync(sql, Ct);
            return path;
        }
        string Written(string name, byte[] content)
        {
            var path = Path.Combine(_dir, name);
            File.WriteAllBytes(path, content);
            return path;
        }
        var bytes = await File.ReadAllBytesAsync(good, Ct);
        var bad = (byte[])bytes.Clone();
        bad[^2000] ^= 1;
        (string File, string Says)[] refused =
        [
            (await Changed("newer", "INSERT INTO __EFMigrationsHistory VALUES ('29990101000000_Later', '99')"), "newer version of Harpo"),
            (await Changed("elsewhere", "UPDATE HarpoBackup SET Value = 'paris' WHERE Name = 'site'"), "of the site 'paris', and this one is 'london'"),
            (await Changed("by hand", "DROP TABLE HarpoBackup"), "not a backup that Harpo made"),
            (Written("damaged", bad), "damaged"),
            (Written("half", bytes[..(bytes.Length / 2)]), ""),
            (Written("first page", [.. new byte[100], .. bytes[100..]]), "does not open"),
            (Written("nothing", []), "it is empty"),
            (DbPath, "not encrypted"),
            (Path.Combine(_dir, "not there"), "could not be read"),
        ];
        SqliteConnection.ClearAllPools();
        var before = Snapshot();

        foreach (var (file, says) in refused)
        {
            Assert.Contains(says, (await Assert.ThrowsAsync<BackupException>(() => Restore().RestoreAsync(file, Ct))).Message);
            Assert.Contains(says, (await Assert.ThrowsAsync<BackupException>(() => Restore().CheckAsync(file, Ct))).Message);
            Assert.Equal(before, Snapshot());
        }
    }

    // ---- the commands themselves ----

    private Task<(int Code, string Output, string Errors)> RunAsync(params string[] args) => RunWithAsync(null, args);

    private async Task<(int Code, string Output, string Errors)> RunWithAsync(string? databaseKey, params string[] args)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Harpo"] = $"Data Source={DbPath}", ["Harpo:MasterKey"] = TestSite.MasterKey, ["Harpo:SiteId"] = "london",
        }).AddInMemoryCollection(databaseKey is null ? [] : new Dictionary<string, string?> { ["Harpo:DatabaseKey"] = databaseKey }).Build();
        StringWriter output = new(), errors = new();
        return (await BackupCommands.RunAsync(args, configuration, output, errors, _time), output.ToString(), errors.ToString());
    }

    [Fact]
    public async Task The_commands_say_what_there_is_and_what_they_did()
    {
        Assert.Contains("There is no folder", (await RunAsync("backups")).Output);
        await WriteAsync("before");
        var name = Path.GetFileName(await BackUpAsync());
        await File.WriteAllTextAsync(Path.Combine(BackupDir, "harpo-paris-abcdef-20250101T000000Z-before-upgrade-20240101000000.backup"), "x", Ct);
        await File.WriteAllTextAsync(Path.Combine(BackupDir, "notes.txt"), "x", Ct);
        SqliteConnection.ClearAllPools();

        var list = await RunAsync("backups");
        Assert.Equal(0, list.Code);
        Assert.Matches($@"(?s)2026-01-01 00:00:00 UTC +0\.\d MB  {name}\r?\n.*2025.*from before an upgrade\)  \(site: paris\)", list.Output);
        Assert.DoesNotContain("notes.txt", list.Output);

        var check = await RunAsync("check", name); // by its name alone
        Assert.Equal((0, ""), (check.Code, check.Errors));
        Assert.Contains("site 'london' from 2026-01-01 00:00:00 UTC, with 1 group and 0 passwords", check.Output);
        Assert.Contains("The backup is good.", check.Output);

        var restore = await RunAsync("restore", Path.Combine(BackupDir, name));
        Assert.Equal((0, ""), (restore.Code, restore.Errors));
        Assert.Contains("harpo.db.before-restore-20260101T000000Z'. Harpo never deletes it", restore.Output);
        Assert.Contains("The file is not encrypted, as no", restore.Output);

        // Somebody's volume may be missing.
        File.Delete(DbPath);
        Assert.Contains("There was no database at", (await RunAsync("restore", name)).Output);

        var none = await RunAsync("restore", "nothing.backup");
        Assert.Equal(1, none.Code);
        Assert.Contains(Path.Combine(BackupDir, "nothing.backup"), none.Errors);
        Assert.Contains("has not been changed", none.Errors);
    }

    [Theory]
    [InlineData("resotre", "x")]
    [InlineData("restore")]
    [InlineData("backups", "x")]
    [InlineData("restore", "x", "--dry-run")]
    public async Task What_is_not_a_command_is_explained(params string[] args)
    {
        var (code, output, errors) = await RunAsync(args);
        Assert.Equal((2, ""), (code, output));
        Assert.Contains("restore <file>", errors);
    }

    [Fact]
    public void Settings_as_arguments_still_start_the_site()
    {
        Assert.Null(BackupCommands.In([]));
        Assert.Null(BackupCommands.In([""]));
        Assert.Null(BackupCommands.In(["--urls", "http://+:80"]));
        Assert.Null(BackupCommands.In(["/urls", "http://+:80"]));
        Assert.Null(BackupCommands.In(["Harpo:SiteId=london", "--Harpo:Backup:KeepDays=5"]));
        Assert.Null(BackupCommands.In(["--Harpo:SiteId", "backups"])); // called that
    }

    /// <summary>With settings around it, or dashes in front, a command is still one, and must not start a site.</summary>
    [Theory]
    [InlineData("restore x", "restore", "x")]
    [InlineData("restore /x", "restore", "/x")]
    [InlineData("--restore x", "restore", "x")]
    [InlineData("--Harpo:Backup:KeepDays=5 restore x", "restore", "x")]
    [InlineData("--Harpo:SiteId london restore Harpo:Backup:KeepDays=5 x", "restore", "x")]
    [InlineData("--help", "help")]
    [InlineData("-h", "h")]
    [InlineData("resotre x", "resotre", "x")]
    [InlineData("restore x --dry-run", "restore", "x", "--dry-run")] // which Harpo does not have
    [InlineData("--dry-run restore x", "x", "--dry-run")]
    [InlineData("/data/backups/x.backup", "/data/backups/x.backup")]
    public void A_command_is_found_among_the_arguments(string args, params string[] command) =>
        Assert.Equal(command, BackupCommands.In(args.Split(' ')));

    /// <summary>A backup from before an upgrade goes back in the format it has, so that the version before can go on with it.</summary>
    [Fact]
    public async Task One_from_before_an_upgrade_is_restored_as_the_version_before_had_it()
    {
        foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Fixtures", "net10", "plain")))
        {
            File.Copy(file, DbPath + Path.GetFileName(file)["harpo.db".Length..]);
        }
        List<string> then;
        await using (var db = Context(DbPath, null))
        {
            then = (await db.Database.GetAppliedMigrationsAsync(Ct)).ToList();
        }
        var backup = await BackUpAsync();
        await WriteAsync("after the upgrade");

        var restored = await RunAsync("restore", backup);

        Assert.Equal(0, restored.Code);
        Assert.Contains("format of an earlier version", restored.Output);
        await using var now = Context(DbPath, null);
        Assert.Equal(then, await now.Database.GetAppliedMigrationsAsync(Ct));
    }
}
