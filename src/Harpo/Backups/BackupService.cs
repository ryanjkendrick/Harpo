using System.Diagnostics;
using System.Security.Cryptography;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Harpo.Backups;

/// <summary>A backup as it is in the folder.</summary>
public sealed record StoredBackup(BackupFile File, long Bytes);

/// <summary>
/// Makes backups of the running site: one encrypted file each, a copy of the database that the
/// master key opens. See docs/backups-design.md.
/// <para>
/// The copy is written beside the database first, because SQLite cannot be relied on over a
/// network share, and checked there: every page, and every password in it. Only then does it go to
/// the folder, under another name until it has been read back. So a file called
/// <c>….backup</c> is always a whole one, wherever Harpo was stopped.
/// </para>
/// </summary>
public sealed class BackupService(
    BackupSettings settings, CryptoService crypto, IOptions<SiteOptions> site, TimeProvider time, ILogger<BackupService> logger)
{
    /// <summary>The row of <see cref="SiteSetting"/> that tells this database from any other with the same site id.</summary>
    internal const string DatabaseIdSetting = "backup-id";

    private const string TempSuffix = ".backup-tmp";
    private const int SqliteError = 1;
    private const int SqliteFull = 13;

    /// <summary>Room left on a volume, so that a backup never takes the last of it from the database.</summary>
    internal const long SpareBytes = 20 * 1024 * 1024;

    /// <summary>Or a slow share would take it all into memory first, and then not be heard of until everything is written.</summary>
    private const int FlushEvery = 4 * 1024 * 1024;

    private readonly SemaphoreSlim _running = new(1, 1);
    private string? _databaseId;
    private Task? _unanswered;

    public BackupSettings Settings => settings;

    /// <summary>How it is going, without waiting for the folder.</summary>
    public BackupStatus Status { get; } = new(settings, time);

    /// <summary>Whether one is being made right now.</summary>
    public bool IsRunning => _running.CurrentCount == 0;

    private string SiteId => site.Value.SiteId;
    private string TempPath => settings.DatabasePath + TempSuffix;

    /// <summary>For tests: called with the name of each step as it is reached.</summary>
    internal Action<string>? Reached { get; set; }

    /// <summary>For tests: how much room there is where a file is going, instead of asking.</summary>
    internal Func<string, long?> FreeSpace { get; set; } = FreeSpaceAt;

    /// <summary>How long the folder may go without anything getting done, and before an upgrade how long it may take in all.</summary>
    internal TimeSpan FolderPatience { get; set; } = TimeSpan.FromMinutes(1);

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
        catch (Exception ex) when (ex is not OperationCanceledException && upgradedFrom is null)
        {
            Status.Failed(ex.Message);
            throw;
        }
        finally
        {
            _running.Release();
        }
    }

    /// <summary>
    /// Before this version changes the database: refuses to start with a master key that is not this
    /// database's, as the start would fail on it anyway but only after the change, and backs the database up while
    /// the version before can still read it. If the backup fails, the start goes on: a full disk
    /// should not keep people from their passwords.
    /// </summary>
    public async Task BeforeUpgradeAsync(IDbContextFactory<HarpoDbContext> factory, CancellationToken ct = default)
    {
        if (settings.DatabasePath is "" or ":memory:" || !File.Exists(settings.DatabasePath))
        {
            return;
        }
        var keyMatches = true;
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
            await using (var connection = await OpenDatabaseAsync(ct))
            {
                keyMatches = await KeyRotation.KeyMatchesAsync(connection, crypto, ct) is not false;
            }
            if (keyMatches && settings.Enabled)
            {
                logger.LogInformation("This version changes the database. Backing it up first.");
                await MakeAsync(from, ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Status.UpgradeProblem = ex.Message;
            logger.LogWarning(ex is BackupException ? null : ex,
                "There is no backup from before this upgrade: {Reason} Starting anyway.", ex.Message);
        }
        if (!keyMatches)
        {
            throw KeyRotation.WrongKey(crypto);
        }
    }

    /// <summary>This database's backups, the newest first. Throws <see cref="BackupException"/> if the folder cannot be read.</summary>
    public async Task<IReadOnlyList<BackupFile>> ListAsync(CancellationToken ct = default) => (await LookAsync(ct)).Select(f => f.File).ToList();

    /// <summary>As <see cref="ListAsync"/>, with their sizes. <see cref="Status"/> then knows the newest.</summary>
    public async Task<IReadOnlyList<StoredBackup>> LookAsync(CancellationToken ct = default)
    {
        var id = await DatabaseIdAsync(ct);
        var files = await InFolderAsync(_ => Task.FromResult(List(id)), new FolderTime(FolderPatience, null), ct);
        // One made before an upgrade does not count: it has the older format. Nor does one from the
        // future, made while the clock was wrong, or one with another site's name, that may not be ours.
        var now = time.GetUtcNow().UtcDateTime;
        Status.Seen(files.FirstOrDefault(f => f.File is { UpgradedFrom: null, OtherSite: false } && f.File.MadeAtUtc <= now)?.File.MadeAtUtc);
        return files;
    }

    private async Task<BackupFile> MakeOneAsync(string? upgradedFrom, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        var now = time.GetUtcNow().UtcDateTime;
        RemoveTemp();
        try
        {
            var id = await DatabaseIdAsync(ct);
            // People wait for a start, and what watches over the container may think it has failed.
            var folderTime = new FolderTime(FolderPatience, upgradedFrom is null ? null : FolderPatience);
            var needed = await DatabaseBytesAsync(ct) * 11 / 10; // encryption takes a little on every page
            var file = await InFolderAsync(_ => Task.FromResult(Prepare(id, now, needed, upgradedFrom)), folderTime, ct);

            await CopyDatabaseAsync(ct);
            Reached?.Invoke("copied");
            var contents = await BackupContents.ReadAsync(TempPath, crypto.BackupKey, crypto, ct);
            if (!contents.KeyMatches)
            {
                throw new BackupException("Harpo:MasterKey does not match the data in the database.");
            }
            await contents.DescribeAsync(TempPath, crypto.BackupKey, SiteId, id, file.MadeAtUtc);
            await BackupContents.RequireIntactAsync(TempPath, crypto.BackupKey, ct); // last, as it sees every page
            Reached?.Invoke("checked");

            var size = new FileInfo(TempPath).Length;
            await InFolderAsync(limited => StoreAsync(id, file, now, folderTime, limited), folderTime, ct);
            Status.Made(file, contents);
            Report(file, contents, size, watch.ElapsedMilliseconds);
            try
            {
                await InFolderAsync(_ => Task.FromResult(RemoveExpired(id, now)), folderTime, ct);
            }
            catch (BackupException ex)
            {
                logger.LogWarning("Old backups could not be removed ({Error}). The new one is fine.", ex.Message);
            }
            return file;
        }
        catch (SqliteException ex)
        {
            throw new BackupException(IsFull(ex)
                ? $"There is not enough free disk space on the volume with the database ('{settings.DatabaseFolder}') to copy it."
                : $"The database could not be copied ({ex.Message}).", ex);
        }
        finally
        {
            RemoveTemp();
        }
    }

    private void Report(BackupFile file, BackupContents contents, long size, long elapsed)
    {
        logger.LogInformation(
            "Made the backup {Name} ({Size:0.0} MB) in {Elapsed} ms, and decrypted the {Values} passwords and other secrets in it.",
            file.Name, size / (1024d * 1024d), elapsed, contents.Values - contents.Unreadable);
        if (contents.Unreadable > 0)
        {
            logger.LogWarning(
                "{Count} secrets in the backup {Name} cannot be decrypted with the master key. They cannot be read in Harpo " +
                "either, so the backup is as good as the database.", contents.Unreadable, file.Name);
        }
        if (contents.NeedsPreviousKey)
        {
            logger.LogWarning(
                "The backup {Name} was made while the master key was being changed. Restoring it takes the previous master key " +
                "as well as the new one, so keep both for as long as you keep this backup.", file.Name);
        }
    }

    // ---- the database ----

    private async Task<SqliteConnection> OpenDatabaseAsync(CancellationToken ct)
    {
        var connection = new SqliteConnection(DbEncryption.KeyedConnectionString(
            settings.DatabasePath, settings.DatabaseKey, b => { b.Mode = SqliteOpenMode.ReadWrite; b.Pooling = false; }));
        try
        {
            await connection.OpenAsync(ct);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    /// <summary>
    /// A few random characters that belong to this database and go with it into its backups, so that a site
    /// goes on with the same ones after a restore. A database too old for the table gets its row after
    /// the upgrade; until then only this process knows them.
    /// </summary>
    private async Task<string> DatabaseIdAsync(CancellationToken ct)
    {
        try
        {
            await using var connection = await OpenDatabaseAsync(ct);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'SiteSettings'";
            if (Convert.ToInt64(await command.ExecuteScalarAsync(ct)) == 0)
            {
                return _databaseId ??= NewId();
            }
            command.CommandText = $"SELECT Value FROM SiteSettings WHERE Id = '{DatabaseIdSetting}'";
            if (await command.ExecuteScalarAsync(ct) is not string id)
            {
                // Somebody else may be giving it one right now: whichever comes first counts.
                command.CommandText =
                    $"""
                    INSERT OR IGNORE INTO SiteSettings (Id, Value) VALUES ('{DatabaseIdSetting}', $id);
                    SELECT Value FROM SiteSettings WHERE Id = '{DatabaseIdSetting}';
                    """;
                command.Parameters.AddWithValue("$id", _databaseId ?? NewId());
                id = (string)(await command.ExecuteScalarAsync(ct))!;
            }
            return _databaseId = id;
        }
        catch (SqliteException ex)
        {
            throw new BackupException($"The database could not be read ({ex.Message}).", ex);
        }

        static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3));
    }

    private async Task<long> DatabaseBytesAsync(CancellationToken ct)
    {
        await using var connection = await OpenDatabaseAsync(ct);
        await using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size";
        return Convert.ToInt64(await command.ExecuteScalarAsync(ct));
    }

    /// <summary>
    /// Copies the running database with VACUUM INTO: a consistent copy of one moment, while others go on
    /// writing. Only ever through SQLite: see <see cref="DbEncryption.IsPlaintextAsync"/>.
    /// </summary>
    private async Task CopyDatabaseAsync(CancellationToken ct)
    {
        await using var connection = await OpenDatabaseAsync(ct);
        try
        {
            // For nobody else to read, although it is encrypted.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }
            await using var stream = new FileStream(TempPath, options);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The database could not be copied to '{TempPath}' ({ex.Message}).", ex);
        }
        Reached?.Invoke("copying");
        await DbEncryption.CopyIntoAsync(connection, TempPath, crypto.BackupKey, "main");
    }

    private void RemoveTemp()
    {
        try
        {
            File.Delete(TempPath);
            File.Delete(TempPath + "-journal");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not thrown: this must not hide why a backup failed, and the next one tries again.
            logger.LogWarning("What an unfinished backup left at '{Path}' could not be removed ({Error}).", TempPath, ex.Message);
        }
    }

    // ---- the folder ----

    /// <summary>Keeps the time for one backup's work in the folder.</summary>
    /// <param name="patience">How long it may go without getting anywhere.</param>
    /// <param name="inAll">How long it may take altogether, or null for as long as it needs.</param>
    private sealed class FolderTime(TimeSpan patience, TimeSpan? inAll)
    {
        private readonly Stopwatch _used = new();
        private long _moved;

        public void Start()
        {
            Moved();
            _used.Start();
        }

        public void Stop() => _used.Stop();

        /// <summary>Something got done.</summary>
        public void Moved() => Volatile.Write(ref _moved, Stopwatch.GetTimestamp());

        public bool IsOver => inAll <= _used.Elapsed;

        /// <summary>How much longer to wait before looking again. None if it is time to give up.</summary>
        public TimeSpan Left
        {
            get
            {
                var left = patience - Stopwatch.GetElapsedTime(Volatile.Read(ref _moved));
                return inAll - _used.Elapsed is { } rest && rest < left ? rest : left;
            }
        }
    }

    /// <summary>
    /// Everything done in the folder goes through here. A share whose server is gone can keep a call
    /// waiting for good, and nothing can end that, so this stops waiting for it instead. Until the
    /// call comes back, the folder is not tried again: each would leave another one waiting. A share that
    /// is only slow gets the time it needs, except before an upgrade.
    /// </summary>
    private async Task<T> InFolderAsync<T>(Func<CancellationToken, Task<T>> work, FolderTime folderTime, CancellationToken ct)
    {
        if (_unanswered is { IsCompleted: false })
        {
            throw NoAnswer();
        }
        // Not disposed: work left behind may still look at it.
        var limited = CancellationTokenSource.CreateLinkedTokenSource(ct);
        folderTime.Start();
        var task = Task.Run(() => work(limited.Token), CancellationToken.None);
        try
        {
            while (folderTime.Left is var left && left > TimeSpan.Zero)
            {
                if (await Task.WhenAny(task, Task.Delay(left, ct)) == task)
                {
                    return await task;
                }
                ct.ThrowIfCancellationRequested();
            }
        }
        finally
        {
            folderTime.Stop();
        }
        _unanswered = task;
        await limited.CancelAsync();
        throw folderTime.IsOver
            ? new BackupException(
                $"The backup folder '{settings.Folder}' is too slow or does not answer. When Harpo starts, it waits {FolderPatience.TotalSeconds:0} seconds for it at most.")
            : NoAnswer();

        BackupException NoAnswer() => new(
            $"The backup folder '{settings.Folder}' does not answer. If it is on a network share, check the connection to its server.");
    }

    private List<StoredBackup> List(string id)
    {
        if (settings.MayCreateFolder && !Directory.Exists(settings.Folder))
        {
            return [];
        }
        RequireFolder();
        try
        {
            return new DirectoryInfo(settings.Folder).EnumerateFiles()
                .Select(f => BackupFile.Parse(f.Name, SiteId, id) is { } file ? new StoredBackup(file, f.Exists ? f.Length : 0) : null).OfType<StoredBackup>()
                .OrderByDescending(f => f.File.MadeAtUtc).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup folder '{settings.Folder}' could not be read ({ex.Message}).", ex);
        }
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

    /// <summary>Makes sure there is a folder with enough room, clears what a killed Harpo left there, and picks the name.</summary>
    private BackupFile Prepare(string id, DateTime now, long needed, string? upgradedFrom)
    {
        RequireFolder();
        try
        {
            foreach (var part in Directory.EnumerateFiles(settings.Folder, "*" + BackupFile.PartSuffix).ToList())
            {
                if (BackupFile.Parse(Path.GetFileNameWithoutExtension(part), SiteId, id) is { OtherSite: false })
                {
                    File.Delete(part);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("What an unfinished backup left in '{Folder}' could not be removed ({Error}).", settings.Folder, ex.Message);
        }

        // Harpo's own folder is on the volume with the database, which has to hold the copy twice for a moment.
        RequireRoom(id, now, (settings.DatabaseFolder, settings.MayCreateFolder ? 2 * needed : needed), (settings.Folder, needed));

        var file = BackupFile.For(SiteId, id, now, upgradedFrom);
        while (File.Exists(Path.Combine(settings.Folder, file.Name))) // two within a second
        {
            file = BackupFile.For(SiteId, id, file.MadeAtUtc.AddSeconds(1), upgradedFrom);
        }
        return file;
    }

    /// <summary>
    /// Stops before a volume gets too full: the database needs room to grow too. Backups past their time
    /// go first if that helps, or a site short of room would never clear them.
    /// </summary>
    private void RequireRoom(string id, DateTime now, params (string Folder, long Bytes)[] places)
    {
        if (Problem() is null)
        {
            return;
        }
        RemoveExpired(id, now);
        if (Problem() is { } problem)
        {
            throw new BackupException(problem);
        }

        string? Problem()
        {
            foreach (var (folder, bytes) in places)
            {
                if (FreeSpace(folder) is { } free && free < bytes + SpareBytes)
                {
                    return $"There is not enough free disk space at '{folder}': a backup needs {Megabytes(bytes + SpareBytes)} MB there " +
                        $"for a moment, and {Megabytes(free)} MB are free.";
                }
            }
            return null;
        }
        static string Megabytes(long bytes) => Math.Ceiling(bytes / (1024d * 1024d)).ToString("0");
    }

    /// <summary>Null if the volume does not say, as some network shares don't.</summary>
    internal static long? FreeSpaceAt(string folder)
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

    /// <summary>
    /// Copies the checked file to the folder, reads it back, and gives it its name. Always a copy, not a
    /// move: whether the folder is on the same volume cannot be told, and moving would copy without saying so.
    /// </summary>
    private async Task<bool> StoreAsync(string id, BackupFile file, DateTime now, FolderTime folderTime, CancellationToken ct)
    {
        var target = Path.Combine(settings.Folder, file.Name);
        var part = target + BackupFile.PartSuffix;
        // Asked again now that the copy is there: a named folder may be on the same volume.
        RequireRoom(id, now, (settings.Folder, new FileInfo(TempPath).Length));
        try
        {
            byte[] written;
            var buffer = new byte[128 * 1024];
            int read;
            await using (var from = File.OpenRead(TempPath))
            await using (var to = new FileStream(part, FileMode.CreateNew, FileAccess.Write))
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long unsaved = 0;
                while ((read = await from.ReadAsync(buffer, ct)) > 0)
                {
                    hash.AppendData(buffer, 0, read);
                    await to.WriteAsync(buffer.AsMemory(0, read), ct);
                    if ((unsaved += read) >= FlushEvery)
                    {
                        to.Flush(flushToDisk: true);
                        unsaved = 0;
                    }
                    Reached?.Invoke("writing");
                    folderTime.Moved();
                }
                to.Flush(flushToDisk: true);
                written = hash.GetHashAndReset();
            }
            folderTime.Moved();
            Reached?.Invoke("written");
            await using (var back = File.OpenRead(part))
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                while ((read = await back.ReadAsync(buffer, ct)) > 0)
                {
                    hash.AppendData(buffer, 0, read);
                    folderTime.Moved();
                }
                if (!hash.GetHashAndReset().SequenceEqual(written))
                {
                    throw new BackupException($"What was written to the backup folder '{settings.Folder}' reads back differently.");
                }
            }
            ct.ThrowIfCancellationRequested(); // nobody is waiting for this any more
            // With "overwrite", because without it .NET copies where there are no hard links, as on many shares.
            File.Move(part, target, overwrite: true);
            return true;
        }
        catch (Exception ex)
        {
            try
            {
                File.Delete(part);
            }
            catch (Exception again) when (again is IOException or UnauthorizedAccessException)
            {
                // The next backup tries again.
            }
            if (ex is IOException or UnauthorizedAccessException)
            {
                throw new BackupException($"The backup could not be written to the folder '{settings.Folder}' ({ex.Message}).", ex);
            }
            throw;
        }
    }

    private bool RemoveExpired(string id, DateTime nowUtc)
    {
        try
        {
            foreach (var file in BackupFile.Expired(List(id).Select(f => f.File).ToList(), settings.Options, nowUtc, time.LocalTimeZone))
            {
                File.Delete(Path.Combine(settings.Folder, file.Name));
                logger.LogInformation("Removed the old backup {Name}.", file.Name);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BackupException)
        {
            logger.LogWarning("Old backups could not be removed ({Error}).", ex.Message);
        }
        return true;
    }

    internal static bool IsFull(SqliteException ex) => (ex.SqliteErrorCode & 0xFF) is SqliteFull
        // Some failures come through as a generic error, keeping only SQLite's text for it.
        || ((ex.SqliteErrorCode & 0xFF) is SqliteError && ex.Message.Contains("database or disk is full", StringComparison.Ordinal));
}
