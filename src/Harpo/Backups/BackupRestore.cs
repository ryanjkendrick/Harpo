using System.Globalization;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Backups;

/// <summary>What a backup says about itself, and what was found in it.</summary>
/// <param name="Key">The database key that opens it.</param>
public sealed record CheckedBackup(
    string Path, string Key, string Site, DateTime MadeAtUtc, string? LastMigration, bool IsCurrentFormat,
    int Groups, int Passwords, BackupContents Contents);

/// <param name="SetAside">Where the database from before is now; null if there was none.</param>
public sealed record Restored(CheckedBackup Backup, string? SetAside);

/// <summary>
/// Checks backups, and puts one in the database's place. For the commands, so without the running site's services.
/// <para>
/// The new database is made beside the old one and checked there. The old one gets a second name, and the
/// new one takes its place in a single step. So wherever this is stopped, there is a whole
/// database under the usual name: a start that found none would begin an empty one.
/// </para>
/// </summary>
public sealed class BackupRestore(BackupSettings settings, CryptoService crypto, string siteId, TimeProvider time, ILogger logger)
{
    private static readonly string[] Companions = ["-wal", "-shm", "-journal"];

    private string DatabasePath => settings.DatabasePath;
    private string TempPath => DatabasePath + DbEncryption.TempSuffix;

    /// <summary>For tests: called with the name of each step as it is reached.</summary>
    internal Action<string>? Reached { get; set; }

    /// <summary>For tests: gives a file a second name.</summary>
    internal Action<string, string> Link { get; set; } = (file, name) => File.CreateHardLink(name, file);

    /// <summary>For tests: how long to wait for a Harpo that is just stopping.</summary>
    internal int WaitSeconds { get; set; } = 10;

    // ---- checking ----

    /// <summary>
    /// Opens a backup, reads every page and decrypts every secret in it. Changes nothing, also not beside it.
    /// Throws <see cref="BackupException"/> if it could not be restored here.
    /// </summary>
    public async Task<CheckedBackup> CheckAsync(string path, CancellationToken ct = default)
    {
        path = Path.GetFullPath(path);
        try
        {
            await using (File.OpenRead(path)) // for the plain reason if it cannot be read
            {
            }
            var key = await KeyOfAsync(path, ct);
            await using var connection = await BackupContents.OpenAsync(path, key, ct, finished: true);
            var info = await InfoAsync(connection, ct);
            if (info is null || !info.TryGetValue("site", out var site) || !info.TryGetValue("made-at", out var madeAt))
            {
                throw new BackupException($"'{path}' is not a backup that Harpo made.");
            }
            if (site != siteId)
            {
                throw new BackupException(
                    $"The backup is of the site '{site}', and this one is '{siteId}' (Harpo:SiteId). A site cannot go on with another " +
                    "one's data. If this site was only given another name since, restore under the old name, and change it afterwards.");
            }
            var migrations = await MigrationsAsync(connection, ct);
            var known = KnownMigrations();
            if (migrations.Except(known).Any())
            {
                throw new BackupException("The backup comes from a newer version of Harpo. Restore it with that version, or a later one.");
            }
            var contents = await BackupContents.ReadAsync(path, key, crypto, ct, finished: true);
            if (!contents.KeyMatches)
            {
                throw new BackupException(info.GetValueOrDefault("needs-previous-key") == "yes"
                    ? "The backup was made while the master key was being changed, and needs both. Set the previous one as " +
                      "Harpo:PreviousMasterKeys (Harpo__PreviousMasterKeys__0) as well."
                    : "Harpo:MasterKey does not match the data in the backup.");
            }
            await BackupContents.RequireIntactAsync(path, key, ct, finished: true);
            return new CheckedBackup(path, key, site,
                DateTime.Parse(madeAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                migrations.LastOrDefault(), migrations.Count == known.Count,
                await CountAsync(connection, "Groups", ct), await CountAsync(connection, "PasswordEntries", ct), contents);
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup '{path}' could not be read ({ex.Message}).", ex);
        }
    }

    private async Task<string> KeyOfAsync(string path, CancellationToken ct)
    {
        if (await DbEncryption.IsPlaintextAsync(path))
        {
            throw new BackupException($"'{path}' is not a backup that Harpo made: it is {(new FileInfo(path).Length == 0 ? "empty" : "not encrypted")}.");
        }
        foreach (var key in crypto.PreviousBackupKeys.Prepend(crypto.BackupKey))
        {
            try
            {
                await using var connection = await BackupContents.OpenAsync(path, key, ct, finished: true);
                await using var command = connection.CreateCommand();
                command.CommandText = "SELECT count(*) FROM sqlite_master";
                await command.ExecuteScalarAsync(ct);
                return key;
            }
            catch (SqliteException ex) when ((ex.SqliteErrorCode & 0xFF) == 26) // SQLITE_NOTADB
            {
            }
        }
        throw new BackupException(
            $"The master key does not open '{path}'. If the key was changed since the backup was made, set the one from then as " +
            "Harpo:PreviousMasterKeys (Harpo__PreviousMasterKeys__0). If the key is right, the file is damaged, or is not a backup that Harpo made.");
    }

    private static async Task<Dictionary<string, string>?> InfoAsync(SqliteConnection connection, CancellationToken ct)
    {
        if (!await BackupContents.HasAsync(connection, BackupContents.InfoTable, "Value", ct))
        {
            return null;
        }
        var info = new Dictionary<string, string>();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT Name, Value FROM {BackupContents.InfoTable}";
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            info[reader.GetString(0)] = reader.GetString(1);
        }
        return info;
    }

    private static async Task<List<string>> MigrationsAsync(SqliteConnection connection, CancellationToken ct)
    {
        var migrations = new List<string>();
        if (await BackupContents.HasAsync(connection, "__EFMigrationsHistory", "MigrationId", ct))
        {
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId";
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                migrations.Add(reader.GetString(0));
            }
        }
        return migrations;
    }

    private List<string> KnownMigrations()
    {
        using var db = new HarpoDbContext(
            new DbContextOptionsBuilder<HarpoDbContext>().UseSqlite("Data Source=:memory:").Options, time, Options.Create(new SiteOptions()));
        return db.Database.GetMigrations().ToList();
    }

    private static async Task<int> CountAsync(SqliteConnection connection, string table, CancellationToken ct)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT count(*) FROM {table} WHERE IsDeleted = 0";
        return Convert.ToInt32(await command.ExecuteScalarAsync(ct));
    }

    // ---- restoring ----

    /// <summary>Puts a backup in the database's place. Throws <see cref="BackupException"/>, and then nothing has changed.</summary>
    public async Task<Restored> RestoreAsync(string path, CancellationToken ct = default)
    {
        if (DatabasePath is "" or ":memory:")
        {
            throw new BackupException("The database is not in a file (ConnectionStrings:Harpo), so there is nothing to restore.");
        }
        DbEncryption.RequireUsableKey(settings.DatabaseKey, "Harpo:DatabaseKey");
        using var databaseLock = await LockAsync();
        var backup = await CheckAsync(path, ct);
        try
        {
            DbEncryption.RemoveTemp(TempPath, logger);
            RequireRoom(new FileInfo(backup.Path).Length * 11 / 10);
            await CopyAsync(backup, ct);
            Reached?.Invoke("copied");
            var aside = NameForOld();
            await FoldAsync(aside);
            return new Restored(backup, Replace(aside));
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup could not be put in place of the database at '{DatabasePath}' ({ex.Message}).", ex);
        }
        finally
        {
            DbEncryption.RemoveTemp(TempPath, logger);
        }
    }

    private async Task<DbFileLock> LockAsync()
    {
        try
        {
            return await DbFileLock.AcquireAsync(new SqliteConnectionStringBuilder { DataSource = DatabasePath }.ToString(), logger, WaitSeconds);
        }
        catch (InvalidOperationException ex)
        {
            throw StillRunning(ex);
        }
    }

    private BackupException StillRunning(Exception inner) => new(
        $"Harpo is still running on the database at '{DatabasePath}'. Stop it first, and then restore.", inner);

    private void RequireRoom(long needed)
    {
        if (BackupService.FreeSpaceAt(settings.DatabaseFolder) is { } free && free < needed)
        {
            throw new BackupException(
                $"There is not enough free disk space at '{settings.DatabaseFolder}': restoring this backup needs " +
                $"{Math.Ceiling(needed / (1024d * 1024d)):0} MB beside the current database, and {free / (1024 * 1024)} MB are free.");
        }
    }

    /// <summary>
    /// Writes the backup beside the database as the site is to have it: with the site's own database key or
    /// without one, and with nobody signed in, or a session ended since the backup would be open again.
    /// </summary>
    private async Task CopyAsync(CheckedBackup backup, CancellationToken ct)
    {
        CreatePrivate(TempPath);
        // The main database is an empty one in memory, or a copy without a key would get the backup's: see AttachExclusiveAsync.
        await using var source = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = "file::memory:", Pooling = false }.ToString());
        await source.OpenAsync(ct);
        await using (var attach = source.CreateCommand())
        {
            attach.CommandText = $"ATTACH {DbEncryption.Literal(DbEncryption.EngineUri(backup.Path, DbEncryption.Immutable + "&mode=ro"))} " +
                $"AS {DbEncryption.Source} KEY {DbEncryption.Literal(DbEncryption.EngineKey(backup.Key))}";
            await attach.ExecuteNonQueryAsync(ct);
        }
        await DbEncryption.CopyIntoAsync(source, TempPath, settings.DatabaseKey);

        await using (var copy = await BackupContents.OpenAsync(TempPath, settings.DatabaseKey, ct))
        {
            var rows = await DbEncryption.CountTablesAsync(copy, "main");
            if (!(await DbEncryption.CountTablesAsync(source, DbEncryption.Source)).OrderBy(t => t.Key).SequenceEqual(rows.OrderBy(t => t.Key)))
            {
                throw new BackupException("The copy made of the backup does not match it.");
            }
            await using var change = copy.CreateCommand();
            change.CommandText = $"DROP TABLE {BackupContents.InfoTable};" + (rows.ContainsKey("UserSessions") ? "DELETE FROM UserSessions;" : "");
            await change.ExecuteNonQueryAsync(ct);
        }
        await BackupContents.RequireIntactAsync(TempPath, settings.DatabaseKey, ct);
        DbEncryption.SyncToDisk(TempPath);
    }

    private static void CreatePrivate(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        using var stream = new FileStream(path, options);
    }

    /// <summary>
    /// Gets everything into the current database's main file, so that it is whole without the files beside it, and
    /// notices a Harpo too old for the lock file. A database that does not open stays as it is: it may be why somebody is
    /// restoring. SQLite may delete its WAL all the same, and what was done last with it, so that is set aside first.
    /// </summary>
    private async Task FoldAsync(string aside)
    {
        if (!File.Exists(DatabasePath))
        {
            return;
        }
        string wal = DatabasePath + "-wal", kept = aside + "-wal";
        try
        {
            if (File.Exists(wal))
            {
                Copy(wal, kept);
            }
            if (new FileInfo(DatabasePath).Length == 0)
            {
                return; // it would open, as a new one
            }
            var key = await DbEncryption.IsPlaintextAsync(DatabasePath) ? null : settings.DatabaseKey;
            await using var connection = await DbEncryption.AttachExclusiveAsync(DatabasePath, key, waitSeconds: 2);
            await DbEncryption.FoldWalAsync(connection, DatabasePath, "replace");
            File.Delete(kept);
        }
        catch (SqliteException ex) when ((ex.SqliteErrorCode & 0xFF) is not (5 or 6)) // SQLITE_BUSY, SQLITE_LOCKED
        {
            logger.LogWarning("The current database does not open ({Error}). It is set aside as it is.", ex.Message);
        }
        catch (Exception ex)
        {
            File.Delete(kept);
            if (ex is SqliteException or InvalidOperationException)
            {
                throw StillRunning(ex);
            }
            throw;
        }
    }

    private string NameForOld()
    {
        var at = time.GetUtcNow().UtcDateTime;
        string aside;
        do
        {
            aside = $"{DatabasePath}.before-restore-{at.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}";
            at = at.AddSeconds(1);
        } while (Companions.Prepend("").Any(c => File.Exists(aside + c)));
        return aside;
    }

    /// <summary>Gives the current database another name, and its own to the new one. Returns the other name.</summary>
    private string? Replace(string aside)
    {
        var there = File.Exists(DatabasePath);
        var moved = Companions.Where(c => File.Exists(aside + c)).ToList(); // the WAL, by FoldAsync
        try
        {
            if (there)
            {
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(TempPath, File.GetUnixFileMode(DatabasePath) | UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                KeepAs(aside);
                Reached?.Invoke("set aside");
            }
            // SQLite would apply what is in these to the new database.
            foreach (var companion in Companions.Where(c => File.Exists(DatabasePath + c)))
            {
                if (moved.Contains(companion))
                {
                    File.Delete(DatabasePath + companion);
                    continue;
                }
                File.Move(DatabasePath + companion, aside + companion);
                moved.Add(companion);
            }
            Reached?.Invoke("replacing");
            File.Move(TempPath, DatabasePath, overwrite: true);
        }
        catch
        {
            foreach (var companion in moved)
            {
                File.Move(aside + companion, DatabasePath + companion, overwrite: true);
            }
            if (there)
            {
                File.Delete(aside);
            }
            throw;
        }
        return there ? aside : null;
    }

    private void KeepAs(string aside)
    {
        try
        {
            Link(DatabasePath, aside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // No second names here, as on some shares. Not renamed instead: for a moment there would be no database.
            Copy(DatabasePath, aside);
        }
    }

    private static void Copy(string file, string name)
    {
        try
        {
            CreatePrivate(name);
            using (var from = File.OpenRead(file))
            using (var to = new FileStream(name, FileMode.Open, FileAccess.Write))
            {
                from.CopyTo(to);
                to.Flush(flushToDisk: true);
            }
        }
        catch
        {
            File.Delete(name);
            throw;
        }
    }
}
