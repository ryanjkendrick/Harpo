using System.Diagnostics;
using System.Security.Cryptography;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Backups;

/// <summary>
/// Makes backups of the running site: one encrypted file each, a copy of the database that the
/// master key opens. See docs/backups-design.md.
/// <para>
/// The copy is written beside the database first, because SQLite cannot be relied on over a
/// network share, and checked there: every page, and every password in it. Only then does it go to
/// the folder, under another name until it has been read back. So a file called
/// <c>….backup</c> is always a whole one, wherever Harpo was stopped, and older ones only go once
/// there is a new one.
/// </para>
/// </summary>
public sealed class BackupService(
    BackupSettings settings, CryptoService crypto, IOptions<SiteOptions> site, TimeProvider time, ILogger<BackupService> logger)
{
    private const string TempSuffix = ".backup-tmp";
    private const int SqliteError = 1;
    private const int SqliteFull = 13;

    /// <summary>Room left on a volume, so that a backup never takes the last of it from the database.</summary>
    private const long SpareBytes = 20 * 1024 * 1024;

    private readonly SemaphoreSlim _running = new(1, 1);

    public BackupSettings Settings => settings;

    private string SiteId => site.Value.SiteId;
    private string TempPath => settings.DatabasePath + TempSuffix;

    /// <summary>For tests: called with the name of each step as it is reached.</summary>
    internal Action<string>? Reached { get; set; }

    /// <summary>For tests: how much room there is where a file is going, instead of asking.</summary>
    internal Func<string, long?> FreeSpace { get; set; } = FreeSpaceAt;

    /// <summary>Makes a backup now, and then removes those that have served their time. Throws <see cref="BackupException"/>.</summary>
    /// <param name="upgradedFrom">See <see cref="BackupFile.UpgradedFrom"/>.</param>
    public async Task<BackupFile> MakeAsync(string? upgradedFrom = null, CancellationToken ct = default)
    {
        if (!settings.Enabled)
        {
            throw new BackupException("Backups are turned off (Harpo:Backup:Enabled).");
        }
        await _running.WaitAsync(ct);
        try
        {
            // SQLite works on the calling thread, and this can take a while.
            return await Task.Run(() => MakeOneAsync(upgradedFrom, ct), ct);
        }
        finally
        {
            _running.Release();
        }
    }

    /// <summary>
    /// Backs up a database that this version is about to change, while the version before can still
    /// read it. If that fails, the start goes on: a full disk should not keep people from their passwords.
    /// </summary>
    public async Task BeforeUpgradeAsync(IDbContextFactory<HarpoDbContext> factory, CancellationToken ct = default)
    {
        if (!settings.Enabled || !File.Exists(settings.DatabasePath))
        {
            return;
        }
        try
        {
            string from;
            await using (var db = await factory.CreateDbContextAsync(ct))
            {
                if (!await DbInitializer.TableExistsAsync(db, "Groups")
                    || !(await db.Database.GetPendingMigrationsAsync(ct)).Any())
                {
                    return;
                }
                from = (await db.Database.GetAppliedMigrationsAsync(ct)).LastOrDefault()?.Split('_')[0] ?? BackupFile.NoMigrations;
            }
            logger.LogInformation("This version changes the database. Backing it up first.");
            await MakeAsync(from, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex is BackupException ? null : ex,
                "There is no backup from before this upgrade: {Reason} Starting anyway.", ex.Message);
        }
    }

    /// <summary>This site's backups, the newest first. Throws <see cref="BackupException"/> if the folder cannot be read.</summary>
    public IReadOnlyList<BackupFile> List()
    {
        if (!Directory.Exists(settings.Folder) && settings.MayCreateFolder)
        {
            return [];
        }
        RequireFolder();
        try
        {
            return Directory.EnumerateFiles(settings.Folder)
                .Select(f => BackupFile.Parse(Path.GetFileName(f), SiteId)).OfType<BackupFile>()
                .OrderByDescending(f => f.MadeAtUtc).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup folder '{settings.Folder}' could not be read ({ex.Message}).", ex);
        }
    }

    private async Task<BackupFile> MakeOneAsync(string? upgradedFrom, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        RequireFolder();
        RemoveLeftovers();

        var now = time.GetUtcNow().UtcDateTime;
        var file = BackupFile.For(SiteId, now, upgradedFrom);
        while (File.Exists(Path.Combine(settings.Folder, file.Name))) // two within a second
        {
            now = now.AddSeconds(1);
            file = BackupFile.For(SiteId, now, upgradedFrom);
        }

        BackupContents contents;
        long size;
        try
        {
            await CopyDatabaseAsync(ct);
            Reached?.Invoke("copied");
            await BackupContents.DescribeAsync(TempPath, crypto.BackupKey, SiteId, now);
            contents = await BackupContents.CheckAsync(TempPath, crypto.BackupKey, crypto, ct);
            Reached?.Invoke("checked");
            size = await MoveToFolderAsync(file, ct);
        }
        catch (SqliteException ex)
        {
            throw new BackupException(IsFull(ex)
                ? $"There is not enough free disk space on the volume with the database ('{settings.DatabaseFolder}') to copy it."
                : $"The database could not be copied ({ex.Message}).", ex);
        }
        finally
        {
            RemoveLeftovers();
        }
        logger.LogInformation(
            "Made the backup {Name} ({Size:0.0} MB) in {Elapsed} ms, and decrypted the {Values} passwords and other secrets in it.",
            file.Name, size / (1024d * 1024d), watch.ElapsedMilliseconds, contents.Values - contents.Unreadable);
        if (contents.Unreadable > 0)
        {
            logger.LogWarning(
                "{Count} secrets in the backup {Name} cannot be decrypted with the master key. They cannot be read in Harpo " +
                "either, so the backup is as good as the database.", contents.Unreadable, file.Name);
        }

        RemoveExpired(now);
        return file;
    }

    private void RequireFolder()
    {
        try
        {
            if (settings.MayCreateFolder)
            {
                Directory.CreateDirectory(settings.Folder);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup folder '{settings.Folder}' could not be created ({ex.Message}).", ex);
        }
        if (!Directory.Exists(settings.Folder))
        {
            throw new BackupException(
                $"The backup folder '{settings.Folder}' (Harpo:Backup:Path) does not exist, or Harpo may not look into it. " +
                "If it is on a network share, check that the share is mounted.");
        }
    }

    /// <summary>
    /// Copies the running database with VACUUM INTO: a consistent copy of one moment, while others go on
    /// writing. Only ever through SQLite: see <see cref="DbEncryption.IsPlaintextAsync"/>.
    /// </summary>
    private async Task CopyDatabaseAsync(CancellationToken ct)
    {
        await using var connection = new SqliteConnection(DbEncryption.KeyedConnectionString(
            settings.DatabasePath, settings.DatabaseKey, b => { b.Mode = SqliteOpenMode.ReadWrite; b.Pooling = false; }));
        await connection.OpenAsync(ct);
        await using (var command = connection.CreateCommand())
        {
            command.CommandText =
                "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size";
            RequireRoom(Convert.ToInt64(await command.ExecuteScalarAsync(ct)));
        }
        CreateTemp();
        await DbEncryption.CopyIntoAsync(connection, TempPath, crypto.BackupKey, "main");
    }

    /// <summary>Stops before anything is written if it would fill a volume: the database needs room to grow too.</summary>
    private void RequireRoom(long databaseBytes)
    {
        var needed = databaseBytes + databaseBytes / 10; // encryption takes a little on every page
        Require(settings.DatabaseFolder, settings.MayCreateFolder ? 2 * needed : needed); // the default folder is there as well
        Require(settings.Folder, needed);

        void Require(string folder, long bytes)
        {
            if (FreeSpace(folder) is { } free && free < bytes + SpareBytes)
            {
                throw new BackupException(
                    $"There is not enough free disk space at '{folder}': a backup needs {Megabytes(bytes + SpareBytes)} MB there " +
                    $"for a moment, and {Megabytes(free)} MB are free.");
            }
        }
        static string Megabytes(long bytes) => Math.Ceiling(bytes / (1024d * 1024d)).ToString("0");
    }

    /// <summary>Null if the volume does not say, as some network shares don't.</summary>
    private static long? FreeSpaceAt(string folder)
    {
        try
        {
            var drive = new DriveInfo(folder);
            return drive.TotalSize > 0 ? drive.AvailableFreeSpace : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>For nobody else to read, although it is encrypted.</summary>
    private void CreateTemp()
    {
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }
            using var stream = new FileStream(TempPath, options);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The database could not be copied to '{TempPath}' ({ex.Message}).", ex);
        }
    }

    /// <summary>
    /// Copies the checked file to the folder, reads it back, and gives it its name. Always a copy, not a
    /// move: whether the folder is on the same volume cannot be told, and moving would copy without saying so.
    /// </summary>
    private async Task<long> MoveToFolderAsync(BackupFile file, CancellationToken ct)
    {
        var target = Path.Combine(settings.Folder, file.Name);
        var part = target + BackupFile.PartSuffix;
        try
        {
            byte[] written;
            long size;
            await using (var from = File.OpenRead(TempPath))
            await using (var to = new FileStream(part, FileMode.CreateNew, FileAccess.Write))
            {
                size = from.Length;
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[128 * 1024];
                int read;
                while ((read = await from.ReadAsync(buffer, ct)) > 0)
                {
                    hash.AppendData(buffer, 0, read);
                    await to.WriteAsync(buffer.AsMemory(0, read), ct);
                }
                to.Flush(flushToDisk: true);
                written = hash.GetHashAndReset();
            }
            Reached?.Invoke("written");
            await using (var back = File.OpenRead(part))
            {
                var found = await SHA256.HashDataAsync(back, ct);
                if (!found.SequenceEqual(written))
                {
                    throw new BackupException($"What was written to the backup folder '{settings.Folder}' reads back differently.");
                }
            }
            // With "overwrite", because without it .NET copies where there are no hard links, as on many shares.
            File.Move(part, target, overwrite: true);
            return size;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup could not be written to the folder '{settings.Folder}' ({ex.Message}).", ex);
        }
    }

    /// <summary>What a backup leaves when it is stopped halfway. Another site's files are not touched.</summary>
    private void RemoveLeftovers()
    {
        try
        {
            // First, as the folder may be gone by now.
            File.Delete(TempPath);
            File.Delete(TempPath + "-journal");
            foreach (var part in Directory.EnumerateFiles(settings.Folder, "*" + BackupFile.PartSuffix).ToList())
            {
                if (BackupFile.Parse(Path.GetFileNameWithoutExtension(part), SiteId) is not null)
                {
                    File.Delete(part);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not thrown: this must not hide why a backup failed, and the next one tries again.
            logger.LogWarning("What an unfinished backup left could not be removed ({Error}).", ex.Message);
        }
    }

    private void RemoveExpired(DateTime nowUtc)
    {
        try
        {
            foreach (var file in BackupFile.Expired(List(), settings.Options, nowUtc, time.LocalTimeZone))
            {
                File.Delete(Path.Combine(settings.Folder, file.Name));
                logger.LogInformation("Removed the old backup {Name}.", file.Name);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BackupException)
        {
            logger.LogWarning("Old backups could not be removed ({Error}). The new one is fine.", ex.Message);
        }
    }

    private static bool IsFull(SqliteException ex) => (ex.SqliteErrorCode & 0xFF) is SqliteFull
        // Some failures come through as a generic error, keeping only SQLite's text for it.
        || ((ex.SqliteErrorCode & 0xFF) is SqliteError && ex.Message.Contains("database or disk is full", StringComparison.Ordinal));
}
