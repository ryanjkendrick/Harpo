using Harpo.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Harpo.Tests;

/// <summary>
/// Exercises the optional full-file encryption lifecycle (SQLCipher 4 format, written
/// by SQLite3 Multiple Ciphers) against real temp files: fresh-encrypted creation,
/// in-place encryption of an existing plaintext database, fail-fast on wrong/missing
/// keys, key rotation, explicit decryption, and files written by Harpo 0.7.
/// </summary>
public class DbEncryptionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("harpo-dbenc-").FullName;

    private string DbPath => Path.Combine(_dir, "test.db");
    private string RawCs => new SqliteConnectionStringBuilder { DataSource = DbPath }.ToString();

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private static HarpoDbContext CreateContext(string connectionString)
    {
        var options = new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(connectionString).Options;
        return new HarpoDbContext(options, new ManualTime(), Options.Create(new SiteOptions { SiteId = "enc-test" }));
    }

    private static async Task SeedAsync(string connectionString)
    {
        await using var db = CreateContext(connectionString);
        await db.Database.EnsureCreatedAsync();
        db.Groups.Add(new Group { Id = Guid.NewGuid(), Name = "Secret Group" });
        await db.SaveChangesAsync();
        SqliteConnection.ClearAllPools();
    }

    private static async Task<int> CountGroupsAsync(string connectionString)
    {
        await using var db = CreateContext(connectionString);
        var count = await db.Groups.CountAsync();
        SqliteConnection.ClearAllPools();
        return count;
    }

    private async Task<DbEncryptionOptions> EncryptedSeedAsync(string key, bool wal = true)
    {
        await SeedAsync(RawCs);
        var options = new DbEncryptionOptions(key, null, false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);
        if (wal)
        {
            // The export leaves the file in DELETE mode; DbInitializer then sets WAL, so
            // a running site, and so any later rotation or decrypt, always starts from WAL.
            await ExecuteAsync(DbEncryption.ApplyKey(RawCs, options), "PRAGMA journal_mode=WAL");
        }
        return options;
    }

    private static async Task ExecuteAsync(string connectionString, string sql)
    {
        await using var connection = new SqliteConnection(connectionString);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
        await connection.CloseAsync();
        SqliteConnection.ClearAllPools();
    }

    /// <summary>
    /// Leaves test.db as a killed site does: committed rows that are only in the WAL,
    /// with nothing holding the file. Returns how many groups it holds.
    /// </summary>
    private async Task<int> KilledWithRowsInWalAsync(string? key)
    {
        var live = Path.Combine(_dir, "live.db");
        var liveCs = DbEncryption.KeyedConnectionString(live, key);
        await SeedAsync(liveCs);
        await ExecuteAsync(liveCs, "PRAGMA journal_mode=WAL");

        // Held open so that the last close cannot fold the WAL in.
        await using (var holder = new SqliteConnection(liveCs))
        {
            await holder.OpenAsync();
            // SQLite opens the file only to read it. Without this, a test running at the same time
            // that clears the connection pools could make the last close happen before the copies.
            await using (var read = holder.CreateCommand())
            {
                read.CommandText = "SELECT COUNT(*) FROM Groups";
                await read.ExecuteScalarAsync();
            }
            await using (var db = CreateContext(liveCs))
            {
                db.Groups.AddRange(Enumerable.Range(0, 300).Select(i => new Group { Id = Guid.NewGuid(), Name = $"Group {i}" }));
                await db.SaveChangesAsync();
            }
            File.Copy(live, DbPath);
            File.Copy(live + "-wal", DbPath + "-wal");
            File.Copy(live + "-shm", DbPath + "-shm");
        }
        SqliteConnection.ClearAllPools();
        Assert.True(new FileInfo(DbPath + "-wal").Length > 0);
        return 301;
    }

    /// <summary>Leaves test.db as an interrupted write does: encrypted, in DELETE mode, with a hot journal.</summary>
    private async Task KilledWithHotJournalAsync(string key)
    {
        var live = Path.Combine(_dir, "live.db");
        var liveCs = DbEncryption.KeyedConnectionString(live, key);
        await SeedAsync(liveCs);
        await ExecuteAsync(liveCs, "PRAGMA journal_mode=DELETE");
        await ExecuteAsync(liveCs, "CREATE TABLE Filler (x)");

        // Copied before the write: .NET cannot read the file while SQLite holds it, and
        // the journal is hot whichever of its pages had reached the file.
        File.Copy(live, DbPath);
        await using (var writer = new SqliteConnection(liveCs))
        {
            await writer.OpenAsync();
            await using var command = writer.CreateCommand();
            // A small cache makes SQLite spill to the file, and sync the journal first.
            command.CommandText = """
                PRAGMA cache_size = 2;
                BEGIN IMMEDIATE;
                WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
                INSERT INTO Filler SELECT randomblob(1000) FROM n;
                """;
            await command.ExecuteNonQueryAsync();
            File.Copy(live + "-journal", DbPath + "-journal");
        }
        SqliteConnection.ClearAllPools();
        Assert.True(new FileInfo(DbPath + "-journal").Length > 0);
    }

    [Fact]
    public async Task Fresh_database_created_with_key_is_encrypted_on_disk()
    {
        var options = new DbEncryptionOptions("key-1", null, false);
        var keyedCs = DbEncryption.ApplyKey(RawCs, options);
        Assert.NotEqual(RawCs, keyedCs);

        await SeedAsync(keyedCs);

        Assert.False(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(keyedCs));
    }

    [Fact]
    public async Task Existing_plaintext_database_is_encrypted_in_place()
    {
        await SeedAsync(RawCs);
        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));

        var options = new DbEncryptionOptions("key-1", null, false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.False(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
        await Assert.ThrowsAnyAsync<SqliteException>(() => CountGroupsAsync(RawCs));
        Assert.False(File.Exists(DbPath + ".recrypt-tmp"));
    }

    [Fact]
    public async Task Missing_key_on_encrypted_database_fails_fast()
    {
        await EncryptedSeedAsync("key-1");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(null, null, false), NullLogger.Instance));
        Assert.Contains("Harpo:DatabaseKey is not configured", ex.Message);
    }

    [Fact]
    public async Task Wrong_key_fails_fast_with_rotation_hint()
    {
        await EncryptedSeedAsync("key-1");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("wrong", null, false), NullLogger.Instance));
        Assert.Contains("PreviousDatabaseKey", ex.Message);
    }

    [Fact]
    public async Task Key_rotation_via_previous_key()
    {
        await EncryptedSeedAsync("key-1");

        var rotated = new DbEncryptionOptions("key-2", "key-1", false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, rotated, NullLogger.Instance);

        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, rotated)));
        await Assert.ThrowsAnyAsync<SqliteException>(() => CountGroupsAsync(
            DbEncryption.ApplyKey(RawCs, new DbEncryptionOptions("key-1", null, false))));
    }

    [Fact]
    public async Task Explicit_decrypt_flag_restores_plaintext()
    {
        await EncryptedSeedAsync("key-1");

        var removal = new DbEncryptionOptions("key-1", null, true);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, removal, NullLogger.Instance);

        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));
        // With RemoveEncryption set, ApplyKey must not add a password.
        Assert.Equal(RawCs, DbEncryption.ApplyKey(RawCs, removal));
        Assert.Equal(1, await CountGroupsAsync(RawCs));
    }

    [Fact]
    public async Task Idempotent_when_state_already_matches()
    {
        var options = await EncryptedSeedAsync("key-1");

        // Running again with the same key is a no-op, not an error.
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Fact]
    public async Task Reports_what_the_file_on_disk_is()
    {
        Assert.Null(await DbEncryption.IsEncryptedAsync(RawCs)); // no file yet
        Assert.Null(await DbEncryption.IsEncryptedAsync("Data Source=:memory:"));

        await SeedAsync(RawCs);
        Assert.False(await DbEncryption.IsEncryptedAsync(RawCs));

        // Asked with the raw connection string, as the app does: the key plays no part.
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, false), NullLogger.Instance);
        Assert.True(await DbEncryption.IsEncryptedAsync(RawCs));
    }

    [Fact]
    public async Task Start_log_says_whether_the_file_is_encrypted()
    {
        var unknown = new RecordingLogger();
        var status = new DbEncryptionStatus();
        await DbEncryption.ReportStateAsync(RawCs, new DbEncryptionOptions(null, null, false), status, unknown);
        var line = Assert.Single(unknown.Lines);
        Assert.Equal(LogLevel.Warning, line.Level);
        Assert.Contains("Could not tell", line.Message);
        Assert.Null(status.IsEncrypted);

        await SeedAsync(RawCs);
        var plain = new RecordingLogger();
        await DbEncryption.ReportStateAsync(RawCs, new DbEncryptionOptions(null, null, false), status, plain);
        line = Assert.Single(plain.Lines);
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Contains("not encrypted (Harpo:DatabaseKey is not set)", line.Message);
        Assert.False(status.IsEncrypted);

        var blank = new RecordingLogger();
        await DbEncryption.ReportStateAsync(RawCs, new DbEncryptionOptions(null, null, false, KeyLeftBlank: true), status, blank);
        line = Assert.Single(blank.Lines);
        Assert.Equal(LogLevel.Warning, line.Level);
        Assert.Contains("NOT encrypted", line.Message);
        Assert.Contains("blank", line.Message);

        var options = new DbEncryptionOptions("key-1", null, false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);
        var encrypted = new RecordingLogger();
        await DbEncryption.ReportStateAsync(RawCs, options, status, encrypted);
        line = Assert.Single(encrypted.Lines);
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Contains("is encrypted", line.Message);
        Assert.True(status.IsEncrypted);
    }

    [Fact]
    public async Task The_file_is_only_read_with_every_connection_closed()
    {
        // Reading it with one open would cancel SQLite's locks on it. A pooled connection
        // keeps the WAL in place, and closing the last one removes it, which shows here
        // that the pool really was emptied before the read.
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, "PRAGMA journal_mode=WAL");
        await CountGroupsWithoutClearingAsync();
        Assert.True(File.Exists(DbPath + "-wal"));

        await DbEncryption.ReportStateAsync(RawCs, new DbEncryptionOptions(null, null, false), new DbEncryptionStatus(), NullLogger.Instance);

        Assert.False(File.Exists(DbPath + "-wal"));
    }

    private async Task CountGroupsWithoutClearingAsync()
    {
        await using var db = CreateContext(RawCs);
        await db.Groups.CountAsync();
    }

    [Fact]
    public void A_key_counts_as_left_blank_only_when_someone_supplied_it()
    {
        // The blank that appsettings.json ships with is not a mistake.
        File.WriteAllText(Path.Combine(_dir, "appsettings.json"), """{ "Harpo": { "DatabaseKey": "" } }""");
        ConfigurationBuilder Shipped() => (ConfigurationBuilder)new ConfigurationBuilder()
            .SetBasePath(_dir)
            .AddJsonFile("appsettings.json");
        static Dictionary<string, string?> Setting(string key, string? value) => new() { [key] = value };

        Assert.False(DbEncryptionOptions.FromConfiguration(Shipped().Build()).KeyLeftBlank);
        Assert.False(DbEncryptionOptions.FromConfiguration(
            Shipped().AddInMemoryCollection(Setting("Harpo:DatabaseKey", "key-1")).Build()).KeyLeftBlank);

        // Anything else that supplies it blank; an empty secret file ends up as this too.
        Assert.True(DbEncryptionOptions.FromConfiguration(
            Shipped().AddInMemoryCollection(Setting("Harpo:DatabaseKey", "")).Build()).KeyLeftBlank);
        Assert.True(DbEncryptionOptions.FromConfiguration(
            Shipped().AddInMemoryCollection(Setting("Harpo:DatabaseKey", "   ")).Build()).KeyLeftBlank);

        // A blank path to a secret file, which FileConfigurationSecrets passes over.
        Assert.True(DbEncryptionOptions.FromConfiguration(
            Shipped().AddInMemoryCollection(Setting("Harpo:DatabaseKey:File", "")).Build()).KeyLeftBlank);
    }

    [Theory]
    [InlineData("Harpo__DatabaseKey")]
    [InlineData("HARPO__DATABASEKEY")]
    [InlineData("Harpo:DatabaseKey")]
    public void A_blank_environment_variable_counts_as_left_blank(string name)
    {
        var configuration = new ConfigurationBuilder().AddEnvironmentVariables(); // read only by this test's builder
        Environment.SetEnvironmentVariable(name, "");
        try
        {
            Assert.True(DbEncryptionOptions.FromConfiguration(configuration.Build()).KeyLeftBlank);
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public async Task Failed_encryption_leaves_the_file_alone_and_no_partial_copy()
    {
        await SeedAsync(RawCs);
        await using (var db = CreateContext(RawCs))
        {
            db.Groups.AddRange(Enumerable.Range(0, 2000).Select(i => new Group { Id = Guid.NewGuid(), Name = $"Group {i}" }));
            await db.SaveChangesAsync();
        }
        SqliteConnection.ClearAllPools();

        // Damage the tables' pages but not the schema, so the copy starts and fails partway.
        var bytes = await File.ReadAllBytesAsync(DbPath);
        Array.Fill(bytes, (byte)0xFF, bytes.Length / 2, bytes.Length - bytes.Length / 2);
        await File.WriteAllBytesAsync(DbPath, bytes);

        var ex = await Assert.ThrowsAsync<SqliteException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, false), NullLogger.Instance));
        Assert.True(ex.Message.Contains("malformed"), ex.Message);

        Assert.Equal(bytes, await File.ReadAllBytesAsync(DbPath));
        Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));
    }

    [Theory]
    [InlineData(1, "SQLite Error 1: 'database or disk is full'.", "not enough free disk space")] // a generic error with the text
    [InlineData(13, "SQLite Error 13: 'database or disk is full'.", "not enough free disk space")]
    [InlineData(14, "SQLite Error 14: 'unable to open database file'.", "could not write to the volume")]
    [InlineData(1, "SQLite Error 1: 'unable to open database: /data/x'.", "could not write to the volume")]
    [InlineData(522, "SQLite Error 522: 'disk I/O error'.", "could not write to the volume")] // an extended code
    [InlineData(1, "SQLite Error 1: 'disk I/O error'.", "could not write to the volume")]
    public async Task Failures_to_write_get_a_message_that_says_what_to_do(int code, string text, string expected)
    {
        await SeedAsync(RawCs);
        var message = DbEncryption.WriteFailureMessage(new SqliteException(text, code), DbPath, "encrypt");
        Assert.Contains(expected, message);
        Assert.Contains(DbPath, message);
        Assert.Contains("has not been changed", message);
    }

    [Theory]
    [InlineData(5, "SQLite Error 5: 'database is locked'.")]
    [InlineData(6, "SQLite Error 6: 'database table is locked'.")]
    [InlineData(1, "SQLite Error 1: 'database is locked'.")] // a generic error with the text
    public void A_lock_is_not_blamed_on_the_disk(int code, string text)
    {
        var message = DbEncryption.WriteFailureMessage(new SqliteException(text, code), DbPath, "encrypt");
        Assert.Contains("in use by something else", message);
        Assert.DoesNotContain("free", message);
    }

    [Fact]
    public void Other_failures_are_not_blamed_on_the_disk()
    {
        Assert.Null(DbEncryption.WriteFailureMessage(new SqliteException("SQLite Error 11: 'database disk image is malformed'.", 11), DbPath, "encrypt"));
        Assert.Null(DbEncryption.WriteFailureMessage(new SqliteException("SQLite Error 11: 'unable to open database: /data/x'.", 11), DbPath, "encrypt")); // a damaged file's code, with that text
    }

    [Fact]
    public async Task The_space_asked_for_covers_the_file_its_wal_and_what_encrypting_adds()
    {
        await File.WriteAllBytesAsync(DbPath, new byte[10 * 1024 * 1024]);
        await File.WriteAllBytesAsync(DbPath + "-wal", new byte[10 * 1024 * 1024]);

        var message = DbEncryption.WriteFailureMessage(new SqliteException("SQLite Error 13: 'database or disk is full'.", 13), DbPath, "encrypt");

        Assert.Contains("at least 22 MB", message); // 20 MB + 5%, rounded up, + 1
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_message_for_a_failure_names_what_was_being_done(bool encrypted)
    {
        var options = encrypted ? await EncryptedSeedAsync("key-1") : new DbEncryptionOptions("key-1", null, false);
        if (!encrypted)
        {
            await SeedAsync(RawCs);
        }
        else
        {
            options = options with { RemoveEncryption = true };
        }

        // A directory in the way of the copy.
        var blocked = Directory.CreateDirectory(DbPath + ".recrypt-tmp").FullName;
        await File.WriteAllTextAsync(Path.Combine(blocked, "x"), "x");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance));

        Assert.Contains(encrypted ? "to decrypt it" : "to encrypt it", ex.Message);
    }

    [Fact]
    public async Task A_copy_that_cannot_be_written_or_removed_still_reports_why()
    {
        await SeedAsync(RawCs);
        var before = await File.ReadAllBytesAsync(DbPath);

        // A directory in the way: the copy cannot be created and the cleanup cannot delete it.
        var blocked = Directory.CreateDirectory(DbPath + ".recrypt-tmp").FullName;
        await File.WriteAllTextAsync(Path.Combine(blocked, "x"), "x");
        var logger = new RecordingLogger();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, false), logger));

        Assert.Contains("could not write to the volume", ex.Message);
        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("Delete it by hand"));
        Assert.Equal(before, await File.ReadAllBytesAsync(DbPath));
    }

    [Theory]
    [InlineData(".recrypt-tmp")]
    [InlineData(".recrypt-tmp-journal")]
    public async Task A_copy_left_by_an_interrupted_run_is_removed_on_any_start(string leftover)
    {
        // Encrypted, with the key: nothing here needs a new copy, but the old one still goes.
        var options = await EncryptedSeedAsync("key-1");
        await File.WriteAllTextAsync(DbPath + leftover, "SQLite format 3 partial plaintext");

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.False(File.Exists(DbPath + leftover));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Fact]
    public async Task A_rotation_of_a_file_it_cannot_write_says_so()
    {
        var options = await EncryptedSeedAsync("key-1");

        File.SetUnixFileMode(DbPath, UnixFileMode.UserRead);
        var logger = new RecordingLogger();
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", "key-1", false), logger));
        File.SetUnixFileMode(DbPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        Assert.Contains("could not write to the volume", ex.Message);
        Assert.Contains("rotate the key of", ex.Message);
        Assert.DoesNotContain(logger.Lines, l => l.Message.Contains("rotation complete"));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Fact]
    public async Task A_rotation_that_cannot_create_its_journal_is_not_reported_as_done()
    {
        // DELETE mode, in a folder where the journal it needs cannot be created. SQLCipher
        // swallowed this failure as it did a full disk, so only reopening the file showed
        // it; SQLite3MC reports it. Either way it must not be called done.
        var options = await EncryptedSeedAsync("key-1", wal: false);
        var writable = File.GetUnixFileMode(_dir);
        File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        var logger = new RecordingLogger();
        try
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", "key-1", false), logger));
            Assert.Matches("did not take effect|could not write to the volume", ex.Message);
            Assert.Contains(DbPath, ex.Message);
        }
        finally
        {
            File.SetUnixFileMode(_dir, writable);
        }
        Assert.DoesNotContain(logger.Lines, l => l.Message.Contains("rotation complete"));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Theory]
    [InlineData(null, "key-1", null, false)] // encrypt
    [InlineData("key-1", "key-1", null, true)] // decrypt
    [InlineData("key-1", "key-2", "key-1", false)] // rotate
    public async Task Rows_only_in_the_wal_survive(string? sourceKey, string key, string? previous, bool remove)
    {
        var rows = await KilledWithRowsInWalAsync(sourceKey);
        var options = new DbEncryptionOptions(key, previous, remove);

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.Equal(rows, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
        Assert.Equal(remove, await DbEncryption.IsPlaintextAsync(DbPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task At_the_swap_the_main_file_alone_holds_everything(bool swapFails)
    {
        // Both a kill at this point and a swap that fails leave only the main file.
        var rows = await KilledWithRowsInWalAsync(null);
        var snapshot = Path.Combine(_dir, "at-swap.db");

        var export = DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance, (from, to) =>
        {
            Assert.False(File.Exists(to + "-wal"));
            Assert.False(File.Exists(to + "-shm"));
            File.Copy(to, snapshot);
            if (swapFails)
            {
                throw new IOException("Device or resource busy");
            }
            File.Move(from, to, overwrite: true);
        });

        if (swapFails)
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => export);
            Assert.Contains("could not replace the database file", ex.Message);
            Assert.Contains("Device or resource busy", ex.Message);
            Assert.Contains("has not been changed", ex.Message);
            Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));
            Assert.Equal(rows, await CountGroupsAsync(RawCs));
        }
        else
        {
            await export;
            Assert.Equal(rows, await CountGroupsAsync(DbEncryption.KeyedConnectionString(DbPath, "key-1")));
            // Nothing still pooled from before the swap answers for the old, plaintext file.
            await Assert.ThrowsAnyAsync<SqliteException>(() =>
                CountGroupsAsync(DbEncryption.KeyedConnectionString(DbPath, null)));
        }
        Assert.Equal(rows, await CountGroupsAsync(new SqliteConnectionStringBuilder { DataSource = snapshot }.ToString()));
    }

    [Theory]
    [InlineData(null, "key-1", null, false)] // encrypt
    [InlineData("key-1", "key-1", null, true)] // decrypt
    [InlineData("key-1", "key-2", "key-1", false)] // rotate
    public async Task A_file_something_else_has_open_is_not_changed(string? sourceKey, string key, string? previous, bool remove)
    {
        // An idle site in WAL mode: no transaction, nothing but its hold on the file.
        // Changing the file under it would lose whatever it writes next.
        var keyed = DbEncryption.KeyedConnectionString(DbPath, sourceKey);
        await SeedAsync(keyed);
        await ExecuteAsync(keyed, "PRAGMA journal_mode=WAL");
        var before = await File.ReadAllBytesAsync(DbPath);
        await using var site = new SqliteConnection(new SqliteConnectionStringBuilder(keyed) { Pooling = false }.ToString());
        await site.OpenAsync();
        await using var command = site.CreateCommand();
        command.CommandText = "SELECT count(*) FROM Groups";
        await command.ExecuteScalarAsync();

        var options = new DbEncryptionOptions(key, previous, remove);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance));

        Assert.Contains("in use by something else", ex.Message);
        Assert.Equal(before, await File.ReadAllBytesAsync(DbPath));
        Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));

        // The site carries on, and what it writes stays.
        command.CommandText = "UPDATE Groups SET Name = 'Still here'";
        await command.ExecuteNonQueryAsync();
        await site.CloseAsync();
        SqliteConnection.ClearAllPools();
        await using var db = CreateContext(keyed);
        Assert.Equal("Still here", (await db.Groups.SingleAsync()).Name);
    }

    [Fact]
    public async Task A_copy_replaced_after_the_lock_went_is_not_swapped_in()
    {
        // Something too old to take the lock file, starting once the lock is released,
        // could replace the copy, even with an empty file, which opens without complaint.
        await SeedAsync(RawCs);
        var before = await File.ReadAllBytesAsync(DbPath);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance,
                lockReleased: () => File.WriteAllBytesAsync(DbPath + ".recrypt-tmp", [])));

        Assert.Contains("does not hold what it should", ex.Message);
        Assert.Equal(before, await File.ReadAllBytesAsync(DbPath));
        Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));
    }

    [Fact]
    public async Task Something_writing_after_the_lock_went_stops_the_swap()
    {
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, "PRAGMA journal_mode=WAL");
        await using var late = new SqliteConnection(new SqliteConnectionStringBuilder(RawCs) { Pooling = false }.ToString());

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance, lockReleased: async () =>
            {
                await late.OpenAsync();
                await using var command = late.CreateCommand();
                command.CommandText = "UPDATE Groups SET Name = 'Written late'";
                await command.ExecuteNonQueryAsync();
            }));

        Assert.Contains("in use by something else", ex.Message);
        Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));
        await late.CloseAsync();
        await using var db = CreateContext(RawCs);
        Assert.Equal("Written late", (await db.Groups.SingleAsync()).Name);
    }

    [Fact]
    public async Task An_empty_wal_left_at_the_swap_is_removed()
    {
        // Empty, so nothing is lost, but SQLite must not meet an old WAL beside the new file.
        await SeedAsync(RawCs);

        await DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance,
            swap: (from, to) =>
            {
                Assert.False(File.Exists(to + "-wal"));
                File.Move(from, to, overwrite: true);
            },
            lockReleased: () => File.WriteAllBytesAsync(DbPath + "-wal", []));
    }

    [Fact]
    public async Task A_copy_belonging_to_whatever_holds_the_lock_is_left_alone()
    {
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, "PRAGMA journal_mode=WAL");
        var copy = DbPath + ".recrypt-tmp";
        await File.WriteAllTextAsync(copy, "another process's copy");
        await using var other = new SqliteConnection(new SqliteConnectionStringBuilder(RawCs) { Pooling = false }.ToString());
        await other.OpenAsync();
        await using var command = other.CreateCommand();
        command.CommandText = "SELECT count(*) FROM Groups";
        await command.ExecuteScalarAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance));

        Assert.Contains("in use by something else", ex.Message);
        Assert.Equal("another process's copy", await File.ReadAllTextAsync(copy));
    }

    [Fact]
    public async Task A_writer_on_a_file_in_delete_mode_stops_the_change()
    {
        // A shared lock would let this through, and the writer's commit would then land
        // on a file that is gone.
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, "PRAGMA journal_mode=DELETE");
        await using var writer = new SqliteConnection(new SqliteConnectionStringBuilder(RawCs) { Pooling = false }.ToString());
        await writer.OpenAsync();
        await using var command = writer.CreateCommand();
        command.CommandText = "BEGIN IMMEDIATE; UPDATE Groups SET Name = 'Mid-write';";
        await command.ExecuteNonQueryAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance));

        Assert.Contains("in use by something else", ex.Message);
        command.CommandText = "COMMIT";
        await command.ExecuteNonQueryAsync();
        await writer.CloseAsync();
        await using var db = CreateContext(RawCs);
        Assert.Equal("Mid-write", (await db.Groups.SingleAsync()).Name);
    }

    [Theory]
    [InlineData("DELETE", false)]
    [InlineData("WAL", false)]
    [InlineData("DELETE", true)]
    [InlineData("WAL", true)]
    public async Task The_exclusive_lock_keeps_readers_out_whatever_the_journal_mode(string mode, bool attached)
    {
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, $"PRAGMA journal_mode={mode}");
        await using var locked = attached
            ? await DbEncryption.AttachExclusiveAsync(DbPath, null, waitSeconds: 1)
            : await DbEncryption.OpenExclusiveAsync(RawCs, waitSeconds: 1);

        await using var reader = new SqliteConnection(new SqliteConnectionStringBuilder(RawCs) { Pooling = false, DefaultTimeout = 1 }.ToString());
        await reader.OpenAsync();
        await using var command = reader.CreateCommand();
        command.CommandText = "SELECT count(*) FROM Groups";
        var ex = await Assert.ThrowsAsync<SqliteException>(() => command.ExecuteScalarAsync());

        Assert.Equal(5, ex.SqliteErrorCode & 0xFF);
    }

    [Fact]
    public async Task A_second_harpo_waits_then_stops_and_says_why()
    {
        // Asking for it again to see if the lock is real must not have dropped it.
        using var first = await DbFileLock.AcquireAsync(RawCs, NullLogger.Instance);
        var logger = new RecordingLogger();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbFileLock.AcquireAsync(RawCs, logger, waitSeconds: 1));

        Assert.Contains("Another Harpo is using the database", ex.Message);
        Assert.Contains("Stop the other one", ex.Message);
        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("Waiting up to 1 seconds"));
    }

    [Fact]
    public async Task A_second_harpo_carries_on_once_the_first_lets_go()
    {
        var first = await DbFileLock.AcquireAsync(RawCs, NullLogger.Instance);
        var logger = new RecordingLogger();

        var second = DbFileLock.AcquireAsync(RawCs, logger, waitSeconds: 30);
        for (var i = 0; i < 100 && logger.Lines.Count == 0; i++)
        {
            await Task.Delay(50);
        }
        Assert.False(second.IsCompleted);
        first.Dispose();

        using var held = await second.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbFileLock.AcquireAsync(RawCs, NullLogger.Instance, waitSeconds: 0));
    }

    [Fact]
    public async Task The_lock_file_stays_and_a_new_folder_is_created_for_it()
    {
        var path = Path.Combine(_dir, "new", "folder", "test.db");
        var logger = new RecordingLogger();
        using (await DbFileLock.AcquireAsync(new SqliteConnectionStringBuilder { DataSource = path }.ToString(), logger))
        {
        }

        Assert.True(File.Exists(path + DbFileLock.Suffix));
        Assert.Empty(logger.Lines);
    }

    [Fact]
    public async Task An_in_memory_database_needs_no_lock_file()
    {
        using (await DbFileLock.AcquireAsync("Data Source=:memory:", NullLogger.Instance))
        {
        }

        Assert.Empty(Directory.GetFiles(Environment.CurrentDirectory, "*memory*" + DbFileLock.Suffix));
    }

    [Fact]
    public async Task A_lock_file_that_cannot_be_written_is_still_locked()
    {
        var lockPath = DbPath + DbFileLock.Suffix;
        await File.WriteAllBytesAsync(lockPath, []);
        File.SetUnixFileMode(lockPath, UnixFileMode.UserRead);
        var logger = new RecordingLogger();

        using (await DbFileLock.AcquireAsync(RawCs, logger, waitSeconds: 0))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DbFileLock.AcquireAsync(RawCs, NullLogger.Instance, waitSeconds: 0));
        }

        Assert.Empty(logger.Lines);
    }

    [Fact]
    public async Task A_lock_file_that_cannot_be_read_is_not_called_another_harpo()
    {
        // The volume's real problem is reported better by what comes next.
        var lockPath = DbPath + DbFileLock.Suffix;
        await File.WriteAllBytesAsync(lockPath, []);
        File.SetUnixFileMode(lockPath, UnixFileMode.None);
        var logger = new RecordingLogger();

        using (await DbFileLock.AcquireAsync(RawCs, logger, waitSeconds: 0))
        {
        }

        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("Could not take the lock file"));
        Assert.DoesNotContain(logger.Lines, l => l.Message.Contains("Another Harpo"));
    }

    [Fact]
    public async Task A_lock_file_that_cannot_be_written_still_keeps_a_second_harpo_out()
    {
        // As after a one-off run under another user left the file behind: it can still be locked for reading.
        using var first = await DbFileLock.AcquireAsync(RawCs, NullLogger.Instance);
        File.SetUnixFileMode(DbPath + DbFileLock.Suffix, UnixFileMode.UserRead);
        var logger = new RecordingLogger();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbFileLock.AcquireAsync(RawCs, logger, waitSeconds: 0));

        Assert.Contains("Another Harpo is using the database", ex.Message);
    }

    [Fact]
    public async Task A_lock_file_that_cannot_be_opened_is_not_called_another_harpo()
    {
        // An I/O error, as a full or read-only volume gives, rather than a refused lock.
        var path = Path.Combine(_dir, new string('x', 300));
        var logger = new RecordingLogger();

        using (await DbFileLock.AcquireAsync(new SqliteConnectionStringBuilder { DataSource = path }.ToString(), logger, waitSeconds: 0))
        {
        }

        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("Could not take the lock file"));
    }

    [Fact]
    public async Task A_copy_missing_rows_is_refused()
    {
        await SeedAsync(RawCs);
        var copy = Path.Combine(_dir, "copy.db");
        await using var connection = new SqliteConnection(RawCs);
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"VACUUM INTO '{copy}'";
        await command.ExecuteNonQueryAsync();
        await DbEncryption.RequireSameRowsAsync(connection, copy, null, DbPath, "encrypt", "main");

        await ExecuteAsync(new SqliteConnectionStringBuilder { DataSource = copy }.ToString(), "DELETE FROM \"Groups\"");
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.RequireSameRowsAsync(connection, copy, null, DbPath, "encrypt", "main"));
        Assert.Contains("does not match it (table Groups)", ex.Message);
    }

    [Fact]
    public async Task A_reader_mid_transaction_stops_the_change_and_keeps_the_wal()
    {
        await SeedAsync(RawCs);
        await ExecuteAsync(RawCs, "PRAGMA journal_mode=WAL");

        // Something else in the middle of reading an old snapshot.
        var other = new SqliteConnectionStringBuilder(RawCs) { Pooling = false, DefaultTimeout = 1 }.ToString();
        await using var reader = new SqliteConnection(other);
        await reader.OpenAsync();
        await using var hold = reader.CreateCommand();
        hold.CommandText = "BEGIN; SELECT count(*) FROM Groups;";
        await hold.ExecuteScalarAsync();
        await using (var db = CreateContext(RawCs))
        {
            db.Groups.Add(new Group { Id = Guid.NewGuid(), Name = "Newer" });
            await db.SaveChangesAsync();
        }

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.ExportAsync(DbPath, null, "key-1", NullLogger.Instance));

        Assert.Contains("in use by something else", ex.Message);
        Assert.Empty(Directory.GetFiles(_dir, "*.recrypt-tmp*"));
        Assert.True(new FileInfo(DbPath + "-wal").Length > 0);
        await reader.CloseAsync();
        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(2, await CountGroupsAsync(RawCs));
    }

    [Theory]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead)]
    public async Task Encrypting_and_decrypting_keep_the_file_mode(UnixFileMode mode)
    {
        await SeedAsync(RawCs);
        File.SetUnixFileMode(DbPath, mode);

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, false), NullLogger.Instance);
        Assert.False(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(mode, File.GetUnixFileMode(DbPath));

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, true), NullLogger.Instance);
        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(mode, File.GetUnixFileMode(DbPath));
    }

    [Fact]
    public async Task A_hot_journal_is_rolled_back_rather_than_called_a_wrong_key()
    {
        await KilledWithHotJournalAsync("key-1");

        // A wrong key is still told apart, and trying one does no harm.
        var wrong = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("wrong", null, false), NullLogger.Instance));
        Assert.Contains("does not open it", wrong.Message);

        var options = new DbEncryptionOptions("key-1", null, false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
        Assert.False(File.Exists(DbPath + "-journal"));
    }

    [Fact]
    public async Task A_file_that_cannot_be_opened_is_not_called_a_wrong_key()
    {
        // A journal it cannot roll back, on a volume it cannot write to.
        await KilledWithHotJournalAsync("key-1");
        File.SetUnixFileMode(DbPath, UnixFileMode.UserRead);
        var writable = File.GetUnixFileMode(_dir);
        File.SetUnixFileMode(_dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-1", null, false), NullLogger.Instance));

            Assert.Contains("could not open the database", ex.Message);
            Assert.DoesNotContain("does not open it", ex.Message);
            Assert.IsType<SqliteException>(ex.InnerException);
        }
        finally
        {
            File.SetUnixFileMode(_dir, writable);
        }
    }

    [Fact]
    public async Task A_copy_left_behind_goes_even_when_the_database_file_is_missing()
    {
        await File.WriteAllTextAsync(DbPath + ".recrypt-tmp", "SQLite format 3 partial plaintext");

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(null, null, false), NullLogger.Instance);

        Assert.False(File.Exists(DbPath + ".recrypt-tmp"));
    }

    [Fact]
    public async Task A_migration_lock_left_by_a_killed_start_does_not_hang_the_next()
    {
        var options = new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(RawCs).Options;
        var factory = new TestDbFactory(options, new ManualTime(), "enc-test");
        await DbInitializer.InitializeAsync(factory, RawCs);
        await ExecuteAsync(RawCs, "INSERT INTO \"__EFMigrationsLock\" (\"Id\", \"Timestamp\") VALUES (1, '2026-11-02')");
        var logger = new RecordingLogger();

        await DbInitializer.InitializeAsync(factory, RawCs, logger).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("migration lock"));
    }

    [Fact]
    public async Task A_file_locked_by_something_else_is_not_called_a_wrong_key_or_a_full_disk()
    {
        var options = await EncryptedSeedAsync("key-1", wal: false);
        await using var other = new SqliteConnection(new SqliteConnectionStringBuilder(DbEncryption.ApplyKey(RawCs, options)) { Pooling = false }.ToString());
        await other.OpenAsync();
        await using var command = other.CreateCommand();
        command.CommandText = "BEGIN EXCLUSIVE";
        await command.ExecuteNonQueryAsync();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance));

        // On macOS .NET cannot even read a file with this lock on it. On Linux, where Harpo
        // runs, it can, so SQLite is what reports it.
        Assert.Contains(OperatingSystem.IsLinux() ? "in use by something else, so Harpo cannot safely check its key" : "could not read the database file", ex.Message);
    }

    [Fact]
    public async Task A_new_site_in_a_folder_that_does_not_exist_yet_logs_no_warning()
    {
        var logger = new RecordingLogger();
        var missing = new SqliteConnectionStringBuilder { DataSource = Path.Combine(_dir, "not-yet", "test.db") }.ToString();

        await DbEncryption.EnsureEncryptionStateAsync(missing, new DbEncryptionOptions(null, null, false), logger);

        Assert.DoesNotContain(logger.Lines, l => l.Level >= LogLevel.Warning);
    }

    [Fact]
    public async Task A_previous_key_no_longer_needed_is_pointed_out()
    {
        await EncryptedSeedAsync("key-2");
        var logger = new RecordingLogger();

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", "key-1", false), logger);

        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("no longer needed"));
    }

    /// <summary>Corrupts one byte of each of the given pages of the encrypted file.</summary>
    private async Task DamagePagesAsync(Func<int, bool> page)
    {
        const int pageSize = 4096;
        var bytes = await File.ReadAllBytesAsync(DbPath);
        for (var i = 0; i < bytes.Length / pageSize; i++)
        {
            if (page(i))
            {
                bytes[i * pageSize + 100] ^= 0xFF;
            }
        }
        await File.WriteAllBytesAsync(DbPath, bytes);
    }

    [Fact]
    public async Task A_damaged_file_with_the_right_key_is_not_called_a_wrong_key()
    {
        var options = await EncryptedSeedAsync("key-1", wal: false);
        await DamagePagesAsync(i => i > 0); // the schema's pages, but not the first

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance));

        Assert.Contains("may be damaged", ex.Message);
        Assert.DoesNotContain("does not open it", ex.Message);
    }

    [Fact]
    public async Task A_damaged_first_page_says_it_might_be_that_rather_than_the_key()
    {
        var options = await EncryptedSeedAsync("key-1", wal: false);
        await DamagePagesAsync(i => i == 0);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance));

        Assert.Contains("does not open it", ex.Message);
        Assert.Contains("may be damaged", ex.Message);
    }

    [Fact]
    public async Task A_rotation_stopped_by_damage_does_not_send_the_operator_after_disk_space()
    {
        await SeedAsync(RawCs);
        await using (var db = CreateContext(RawCs))
        {
            db.Groups.AddRange(Enumerable.Range(0, 2000).Select(i => new Group { Id = Guid.NewGuid(), Name = $"Group {i}" }));
            await db.SaveChangesAsync();
        }
        SqliteConnection.ClearAllPools();
        var options = new DbEncryptionOptions("key-1", null, false);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);
        var pages = new FileInfo(DbPath).Length / 4096;
        await DamagePagesAsync(i => i == pages - 2); // a table page, not the schema's

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", "key-1", false), NullLogger.Instance));

        Assert.Contains("the file is damaged", ex.Message);
        Assert.Contains("keep both keys", ex.Message);
        Assert.DoesNotContain("free up some space", ex.Message);
    }

    [Fact]
    public async Task A_migration_lock_something_else_may_be_holding_is_left_alone()
    {
        var options = new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite(RawCs).Options;
        var factory = new TestDbFactory(options, new ManualTime(), "enc-test");
        await DbInitializer.InitializeAsync(factory, RawCs);
        await ExecuteAsync(RawCs, "INSERT INTO \"__EFMigrationsLock\" (\"Id\", \"Timestamp\") VALUES (1, '2026-11-03')");
        await using var other = new SqliteConnection(new SqliteConnectionStringBuilder(RawCs) { Pooling = false }.ToString());
        await other.OpenAsync();
        await using var command = other.CreateCommand();
        command.CommandText = "SELECT count(*) FROM \"__EFMigrationsLock\"";
        Assert.Equal(1L, await command.ExecuteScalarAsync());
        var logger = new RecordingLogger();

        var start = DbInitializer.InitializeAsync(factory, RawCs, logger);

        for (var i = 0; i < 300 && !logger.Lines.Any(l => l.Message.Contains("something else has the database file open")); i++)
        {
            await Task.Delay(100);
        }
        Assert.Contains(logger.Lines, l => l.Level == LogLevel.Warning && l.Message.Contains("something else has the database file open"));
        Assert.False(start.IsCompleted);
        Assert.Equal(1L, await command.ExecuteScalarAsync());

        // Once the other process finishes and lets go, this start carries on.
        command.CommandText = "DELETE FROM \"__EFMigrationsLock\"";
        await command.ExecuteNonQueryAsync();
        await start.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // ---- files written by Harpo 0.7 (SQLCipher 4, the e_sqlcipher bundle) ----

    /// <summary>What Fixtures/net10/expected.txt says SQLCipher 4 reads from each fixture.</summary>
    private static Dictionary<string, string> Expected() =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "net10", "expected.txt"))
            .Where(l => l.StartsWith("plain:") || l.StartsWith("encrypted"))
            .ToDictionary(l => l[..l.IndexOf(':')], l => l[(l.IndexOf(':') + 1)..].Trim());

    private const string FixtureKey = "net10-fixture-database-key";

    /// <summary>Copies a fixture into this test's folder as test.db (with its WAL, if any).</summary>
    private void CopyFixture(string name)
    {
        foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Fixtures", "net10", name)))
        {
            File.Copy(file, DbPath + Path.GetFileName(file)["harpo.db".Length..]);
        }
    }

    private static async Task<string> FactsAsync(string connectionString)
    {
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder(connectionString) { Pooling = false }.ToString());
        await connection.OpenAsync();
        async Task<string> Q(string sql)
        {
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            return Convert.ToString(await command.ExecuteScalarAsync())!;
        }
        return $"{await Q("SELECT count(*) FROM sqlite_master")} {await Q("SELECT count(*) FROM UserSessions")} " +
            await Q("SELECT max(MigrationId) FROM __EFMigrationsHistory");
    }

    [Theory]
    [InlineData("plain", null)]
    [InlineData("encrypted", FixtureKey)]
    [InlineData("encrypted-wal", FixtureKey)] // three sign-ins exist only in its WAL
    public async Task A_file_written_by_harpo_0_7_opens_with_everything_in_it(string fixture, string? key)
    {
        CopyFixture(fixture);
        var options = new DbEncryptionOptions(key, null, false);

        // Startup has nothing to change: the format is the same. (Opening the file to
        // check the key folds a WAL into it, as it always did.)
        var logger = new RecordingLogger();
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, logger);
        Assert.Empty(logger.Lines);
        Assert.Equal(key is null, await DbEncryption.IsPlaintextAsync(DbPath));

        Assert.Equal(Expected()[fixture], await FactsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Theory]
    [InlineData("plain", null, "key-new", null, false)] // encrypt
    [InlineData("encrypted-wal", FixtureKey, "key-new", FixtureKey, false)] // rotate
    [InlineData("encrypted-wal", FixtureKey, FixtureKey, null, true)] // decrypt
    public async Task A_file_written_by_harpo_0_7_can_be_encrypted_rotated_and_decrypted(
        string fixture, string? sourceKey, string key, string? previous, bool remove)
    {
        CopyFixture(fixture);
        var expected = Expected()[fixture];
        var options = new DbEncryptionOptions(key, previous, remove);

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.Equal(remove, await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(expected, await FactsAsync(DbEncryption.ApplyKey(RawCs, options)));
        if (sourceKey is not null && !remove)
        {
            await Assert.ThrowsAnyAsync<SqliteException>(() => FactsAsync(DbEncryption.KeyedConnectionString(DbPath, sourceKey)));
        }
    }

    [Fact]
    public async Task A_key_without_the_sqlcipher_scheme_cannot_read_harpo_files()
    {
        // Why every keyed connection string comes from DbEncryption: given a bare
        // Password, the engine uses a scheme of its own, and Harpo's file looks damaged.
        CopyFixture("encrypted");
        var bare = new SqliteConnectionStringBuilder { DataSource = DbPath, Password = FixtureKey }.ToString();

        var ex = await Assert.ThrowsAsync<SqliteException>(() => FactsAsync(bare));

        Assert.Equal(26, ex.SqliteErrorCode & 0xFF);
        Assert.Equal(Expected()["encrypted"], await FactsAsync(DbEncryption.KeyedConnectionString(DbPath, FixtureKey)));
    }

    // ---- raw keys: read by Harpo 0.8 to 0.10.0 as the engine did then ----

    private const string Hex32 = "0123456789abcdef0123456789abcdef";

    [Theory]
    [InlineData("a passphrase", "a passphrase")]
    [InlineData("x'00ff'", "x'00ff'")]
    [InlineData("raw", "raw")]
    [InlineData("RAW:" + Hex32, "RAW:" + Hex32)]
    // 32 characters are the key's 32 bytes, even if they look hexadecimal. 48 add a salt.
    [InlineData("raw:" + Hex32, "x'3031323334353637383961626364656630313233343536373839616263646566'")]
    [InlineData("raw:not hexadecimal, 32 characters..", "x'6E6F742068657861646563696D616C2C20333220636861726163746572732E2E'")]
    [InlineData("raw:" + Hex32 + "0123456789abcdef",
        "x'303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566'")]
    // 64 and 96 hexadecimal characters are those bytes.
    [InlineData("raw:" + Hex32 + Hex32, "x'0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'")]
    [InlineData("raw:" + Hex32 + Hex32 + Hex32,
        "x'0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'")]
    // Harpo 0.8 to 0.10.0 took these for raw keys whatever the last character was.
    [InlineData("x'" + Hex32 + Hex32 + "'", "x'" + Hex32 + Hex32 + "'")]
    [InlineData("x'" + Hex32 + Hex32 + "\"", "x'" + Hex32 + Hex32 + "'")]
    [InlineData("X'" + Hex32 + Hex32 + Hex32 + "\n", "X'" + Hex32 + Hex32 + Hex32 + "'")]
    // These they did not: too long in bytes, too long, too short, and not hexadecimal.
    [InlineData("x'" + Hex32 + Hex32 + "\u2019", "x'" + Hex32 + Hex32 + "\u2019")]
    [InlineData("x'" + Hex32 + Hex32 + "'\n", "x'" + Hex32 + Hex32 + "'\n")]
    [InlineData("x'" + Hex32 + Hex32, "x'" + Hex32 + Hex32)]
    [InlineData("x'" + Hex32 + "0123456789abcdef0123456789abcdeg\"", "x'" + Hex32 + "0123456789abcdef0123456789abcdeg\"")]
    public void Raw_keys_reach_the_engine_in_the_one_form_all_its_versions_read_alike(string key, string expected) =>
        Assert.Equal(expected, DbEncryption.EngineKey(key));

    [Theory]
    [InlineData("raw:" + Hex32)]
    [InlineData("raw:" + Hex32 + Hex32)]
    [InlineData("raw:not hexadecimal, 32 characters..")]
    public async Task A_raw_key_encrypts_rotates_and_decrypts(string key)
    {
        var options = await EncryptedSeedAsync(key);
        Assert.False(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", key, false), NullLogger.Instance);
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.KeyedConnectionString(DbPath, "key-2")));

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(key, "key-2", false), NullLogger.Instance);
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(key, null, true), NullLogger.Instance);
        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(RawCs));
    }

    // ---- a line break at the end of a key, as `echo key | base64` leaves in a secret ----

    [Theory]
    [InlineData("key-1\n", "key-1")]
    [InlineData("raw:" + Hex32 + Hex32 + "\n", "raw:" + Hex32 + Hex32)]
    // A connection string keeps these, so they are part of the key.
    [InlineData("key 1\n", "key 1\n")]
    [InlineData("key-1\r\n", "key-1\r\n")]
    [InlineData(" key-1 ", " key-1 ")]
    [InlineData("\tkey-1", "\tkey-1")]
    [InlineData("it's a \"key\"; Password=x", "it's a \"key\"; Password=x")]
    public void A_key_is_what_a_connection_string_makes_of_it(string configured, string used)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Harpo:DatabaseKey"] = configured,
            ["Harpo:PreviousDatabaseKey"] = configured,
        }).Build();

        var options = DbEncryptionOptions.FromConfiguration(configuration);

        Assert.Equal(used, options.DatabaseKey);
        Assert.Equal(used, options.PreviousDatabaseKey);
    }

    [Theory]
    [InlineData("key-1\n")]
    [InlineData("key 1\n")]
    [InlineData("raw:" + Hex32 + Hex32 + "\n")]
    public async Task A_key_ending_in_a_line_break_encrypts_rotates_and_decrypts(string key)
    {
        // What Harpo 0.10.0 opened such a file with: the key, through a connection string.
        var asBefore = new SqliteConnectionStringBuilder { DataSource = $"file:{DbPath}?{DbEncryption.CipherParameters}", Password = key }.ToString();
        var options = await EncryptedSeedAsync(key);
        Assert.False(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(asBefore));

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions("key-2", key, false), NullLogger.Instance);
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.KeyedConnectionString(DbPath, "key-2")));

        // Harpo 0.10.0 left a file here that it could never open again.
        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(key, "key-2", false), NullLogger.Instance);
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
        Assert.Equal(1, await CountGroupsAsync(asBefore));

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(key, null, true), NullLogger.Instance);
        Assert.True(await DbEncryption.IsPlaintextAsync(DbPath));
        Assert.Equal(1, await CountGroupsAsync(RawCs));
    }

    [Fact]
    public async Task The_wal_is_folded_into_the_file_being_copied()
    {
        await using var site = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(_dir, "live.db"), Pooling = false }.ToString());
        await site.OpenAsync();
        await using var write = site.CreateCommand();
        write.CommandText = "PRAGMA journal_mode=WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1)";
        await write.ExecuteNonQueryAsync();
        // Copied while open, as closing it would fold the WAL.
        File.Copy(site.DataSource, DbPath);
        File.Copy(site.DataSource + "-wal", DbPath + "-wal");
        Assert.True(new FileInfo(DbPath + "-wal").Length > 0);

        await using var source = await DbEncryption.AttachExclusiveAsync(DbPath, null, waitSeconds: 1);
        await DbEncryption.FoldWalAsync(source, DbPath, "encrypt");

        Assert.Equal(0, new FileInfo(DbPath + "-wal").Length);
    }

    [Theory]
    [InlineData("raw:secret", null, "Harpo:DatabaseKey starts with")]
    [InlineData("raw:bin:" + Hex32, null, "Harpo:DatabaseKey starts with")]
    [InlineData("key-2", "raw:secret", "Harpo:PreviousDatabaseKey starts with")]
    public async Task A_passphrase_the_engine_would_take_for_a_raw_key_is_refused_with_a_way_out(
        string key, string? previous, string expected)
    {
        await EncryptedSeedAsync("key-1");
        var before = await File.ReadAllBytesAsync(DbPath);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DbEncryption.EnsureEncryptionStateAsync(RawCs, new DbEncryptionOptions(key, previous, false), NullLogger.Instance));

        Assert.StartsWith(expected, ex.Message);
        Assert.Contains("go back to Harpo 0.10.0,", ex.Message);
        Assert.DoesNotContain("secret", ex.Message);
        Assert.Equal(before, await File.ReadAllBytesAsync(DbPath));
    }

    [Theory]
    [InlineData("secret-key")]
    [InlineData("secret-key with & and ' and 100% ü")]
    [InlineData("raw:" + Hex32)]
    public async Task A_file_that_cannot_be_opened_does_not_put_the_key_in_the_message(string key)
    {
        // SQLite's own message repeats the whole URI it was given.
        await SeedAsync(RawCs);
        var missing = Path.Combine(_dir, "no-such-folder", "copy.db");
        await using var source = await DbEncryption.AttachExclusiveAsync(DbPath, null, waitSeconds: 1);

        var copying = await Assert.ThrowsAsync<SqliteException>(() => DbEncryption.CopyIntoAsync(source, missing, key));
        var opening = await Assert.ThrowsAsync<SqliteException>(() => DbEncryption.AttachExclusiveAsync(missing, key, waitSeconds: 1));

        foreach (var ex in new[] { copying, opening })
        {
            Assert.Equal(14, ex.SqliteErrorCode);
            Assert.Contains("unable to open database", ex.Message);
            Assert.Contains("copy.db", ex.Message);
            Assert.DoesNotContain("key=", ex.ToString());
            Assert.DoesNotContain("secret", ex.ToString());
            Assert.DoesNotContain("3031323334", ex.ToString());
        }
    }

    [Fact]
    public async Task An_unusable_previous_key_that_is_not_needed_does_not_stop_the_start()
    {
        await EncryptedSeedAsync("key-1");
        var options = new DbEncryptionOptions("key-1", "raw:secret", false);

        await DbEncryption.EnsureEncryptionStateAsync(RawCs, options, NullLogger.Instance);

        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(RawCs, options)));
    }

    [Theory]
    [InlineData("/data/harpo.db")]
    [InlineData("harpo.db")]
    [InlineData("/data/odd name?#%.db")]
    public void The_file_path_survives_the_keyed_connection_string(string path)
    {
        var raw = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
        var keyed = DbEncryption.ApplyKey(raw, new DbEncryptionOptions("key-1", null, false));

        Assert.StartsWith("file:", new SqliteConnectionStringBuilder(keyed).DataSource);
        Assert.Contains("cipher=sqlcipher&legacy=4", keyed);
        Assert.Equal(path, DbEncryption.FilePath(keyed));
        Assert.Equal(path, DbEncryption.FilePath(raw));
        Assert.Equal(path, DbEncryption.FilePath(DbEncryption.KeyedConnectionString(path, null)));
    }

    [Fact]
    public async Task A_folder_name_with_uri_characters_still_encrypts_and_opens()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_dir, "a?b#c%20d")).FullName;
        var path = Path.Combine(dir, "test.db");
        var raw = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
        await SeedAsync(raw);
        var options = new DbEncryptionOptions("key-1", null, false);

        await DbEncryption.EnsureEncryptionStateAsync(raw, options, NullLogger.Instance);

        Assert.False(await DbEncryption.IsPlaintextAsync(path));
        Assert.Equal(1, await CountGroupsAsync(DbEncryption.ApplyKey(raw, options)));
        Assert.Single(Directory.GetFiles(dir, "test.db"));
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Lines { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Add((logLevel, formatter(state, exception)));
    }
}
