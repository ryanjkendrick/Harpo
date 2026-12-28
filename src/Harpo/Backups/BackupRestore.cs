using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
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

/// <param name="SetAside">Where the database from before is now, with the files that belong to it; empty if there was none.</param>
/// <param name="WasEncrypted">Whether the database from before was encrypted, as far as can be told: a damaged one looks the same.</param>
/// <param name="BelongsToRoot">Whether root restored it, and there was nobody else to give it to.</param>
public sealed record Restored(CheckedBackup Backup, IReadOnlyList<string> SetAside, bool WasEncrypted, bool BelongsToRoot);

/// <summary>A restore failed, and the database is not simply as it was before. The message says how it is.</summary>
public sealed class RestoreUnfinishedException(string message, Exception inner) : Exception(message, inner);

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
    private static readonly string[] Companions = ["-wal", "-journal"];
    private const string AsideSuffix = ".before-restore-";

    private string DatabasePath => settings.DatabasePath;
    private string TempPath => DatabasePath + DbEncryption.TempSuffix;

    /// <summary>For tests: called with the name of each step as it is reached.</summary>
    internal Action<string>? Reached { get; set; }

    /// <summary>For tests: gives a file a second name.</summary>
    internal Action<string, string> Link { get; set; } = (file, name) => File.CreateHardLink(name, file);

    /// <summary>For tests: reads the current database and what is beside it, which a failing disk may not allow.</summary>
    internal Func<string, Stream> Open { get; set; } = File.OpenRead;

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

    /// <summary>
    /// Puts a backup in the database's place. Throws <see cref="BackupException"/>, and then nothing has changed, or
    /// <see cref="RestoreUnfinishedException"/>.
    /// </summary>
    public async Task<Restored> RestoreAsync(string path, CancellationToken ct = default)
    {
        if (DatabasePath is "" or ":memory:")
        {
            throw new BackupException("The database is not in a file (ConnectionStrings:Harpo), so there is nothing to restore.");
        }
        DbEncryption.RequireUsableKey(settings.DatabaseKey, "Harpo:DatabaseKey");
        using var databaseLock = await LockAsync();
        UndoInterrupted(DatabasePath, logger);
        var backup = await CheckAsync(path, ct);
        try
        {
            DbEncryption.RemoveTemp(TempPath, logger);
            RequireRoom(new FileInfo(backup.Path).Length * 11 / 10 + (new FileInfo(DatabasePath + "-wal") is { Exists: true } wal ? wal.Length : 0));
            await CopyAsync(backup, ct);
            Reached?.Invoke("copied");
            var wasEncrypted = new FileInfo(DatabasePath) is { Exists: true, Length: > 0 } && !await DbEncryption.IsPlaintextAsync(DatabasePath);
            var aside = NameForOld();
            await SwapAsync(aside);
            return new Restored(backup, SetAside(aside), wasEncrypted, OwnerForNew(DatabasePath) is { } owner && IsRoot(owner));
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

    private async Task SwapAsync(string aside)
    {
        WriteNote(aside);
        try
        {
            await FoldAsync(aside);
            Reached?.Invoke("opened");
            WriteNote(aside); // that may have changed the database
            Replace(aside);
        }
        catch (Exception ex)
        {
            (bool AsBefore, string Now) undone;
            try
            {
                undone = Undo(DatabasePath);
            }
            catch (Exception again) when (again is IOException or UnauthorizedAccessException or BackupException)
            {
                throw new RestoreUnfinishedException(
                    $"The backup could not be put in place of the database at '{DatabasePath}' ({ex.Message}), and the files there could not " +
                    $"be put back as they were ({again.Message}). Nothing is lost: some of the latest changes may be in files called '{aside}…' " +
                    "for now. Make sure that this folder can be written to. Then start Harpo or restore again, and either of them puts the files back first.", ex);
            }
            if (!undone.AsBefore)
            {
                throw new RestoreUnfinishedException($"Restoring the backup failed ({ex.Message}). {undone.Now}", ex);
            }
            throw;
        }
        try
        {
            File.Delete(NoteOf(DatabasePath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // It is done. The next start sees that this is another database than in the note, and removes that.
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
        CreatePrivate(TempPath, DatabasePath);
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
            if (rows.ContainsKey("SiteSettings"))
            {
                change.CommandText = "INSERT OR REPLACE INTO SiteSettings (Id, Value) VALUES ($id, $note)";
                change.Parameters.AddWithValue("$id", RestoreRecord.SettingId);
                change.Parameters.AddWithValue("$note", RestoreRecord.Note(time.GetUtcNow().UtcDateTime, backup.MadeAtUtc, Path.GetFileName(backup.Path)));
                await change.ExecuteNonQueryAsync(ct);
            }
        }
        await BackupContents.RequireIntactAsync(TempPath, settings.DatabaseKey, ct);
        DbEncryption.SyncToDisk(TempPath);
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
        if (File.Exists(wal))
        {
            if (Hash(wal) == Unreadable)
            {
                // SQLite could delete it all the same, so it does not get to open the database. Both are set aside as they are.
                logger.LogWarning("'{Wal}', with the latest changes to the current database, cannot be read. Both are set aside as they are.", wal);
                return;
            }
            Copy(wal, kept);
        }
        if (new FileInfo(DatabasePath).Length == 0)
        {
            return; // it would open, as a new one
        }
        try
        {
            var key = await DbEncryption.IsPlaintextAsync(DatabasePath) ? null : settings.DatabaseKey;
            await using var connection = await DbEncryption.AttachExclusiveAsync(DatabasePath, key, waitSeconds: 2);
            await DbEncryption.FoldWalAsync(connection, DatabasePath, "replace");
        }
        catch (Exception ex) when (ex is InvalidOperationException // from FoldWalAsync
            || ex is SqliteException { SqliteErrorCode: var code } && (code & 0xFF) is 5 or 6) // SQLITE_BUSY, SQLITE_LOCKED
        {
            File.Delete(kept); // and nothing goes back over a WAL that is in use
            throw StillRunning(ex);
        }
        catch (SqliteException ex) when (!BackupService.IsFull(ex) && (ex.SqliteErrorCode & 0xFF) != 8) // SQLITE_READONLY
        {
            logger.LogWarning("The current database could not be opened ({Error}). It is set aside as it is.", ex.Message);
            return;
        }
        File.Delete(kept);
    }

    private string NameForOld()
    {
        var at = time.GetUtcNow().UtcDateTime;
        string aside;
        do
        {
            aside = $"{DatabasePath}{AsideSuffix}{at.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}";
            at = at.AddSeconds(1);
        } while (Companions.Prepend("").Any(c => File.Exists(aside + c)));
        return aside;
    }

    /// <summary>Gives the current database another name, and its own to the new one.</summary>
    private void Replace(string aside)
    {
        if (File.Exists(DatabasePath))
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(TempPath, File.GetUnixFileMode(DatabasePath) | UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            KeepAs(aside);
            Reached?.Invoke("set aside");
        }
        // SQLite would apply what is in these to the new database.
        File.Delete(DatabasePath + "-shm"); // only an index of the WAL, which SQLite makes again
        foreach (var companion in Companions.Where(c => File.Exists(DatabasePath + c)))
        {
            if (File.Exists(aside + companion)) // the WAL, by FoldAsync
            {
                File.Delete(DatabasePath + companion);
            }
            else
            {
                File.Move(DatabasePath + companion, aside + companion);
            }
        }
        Reached?.Invoke("replacing");
        File.Move(TempPath, DatabasePath, overwrite: true);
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

    private void Copy(string file, string name) => Copy(Open, file, name, DatabasePath);

    private static void Copy(Func<string, Stream> open, string file, string name, string databasePath)
    {
        var part = name + BackupFile.PartSuffix; // stopped halfway, it must not look like a database
        try
        {
            CreatePrivate(part, databasePath);
            using (var from = open(file))
            using (var to = new FileStream(part, FileMode.Open, FileAccess.Write))
            {
                from.CopyTo(to);
                to.Flush(flushToDisk: true);
            }
            File.Move(part, name, overwrite: true);
        }
        catch
        {
            File.Delete(part);
            throw;
        }
    }

    // ---- stopped halfway ----

    // While the current database is set aside, its latest changes may be in a WAL that has another name already. Harpo
    // could be killed right then, so a note beside the database says so until this is over: which name, and
    // the hash of the database, to tell whether it is still that one.

    private static string NoteOf(string databasePath) => databasePath + ".restoring";

    private void WriteNote(string aside)
    {
        var note = NoteOf(DatabasePath);
        File.WriteAllText(note + BackupFile.PartSuffix, $"{Path.GetFileName(aside)}\n{Hash(DatabasePath)}\n");
        DbEncryption.SyncToDisk(note + BackupFile.PartSuffix);
        GiveToHarpo(note + BackupFile.PartSuffix, DatabasePath);
        File.Move(note + BackupFile.PartSuffix, note, overwrite: true);
    }

    private const string NoFile = "none";
    private const string Unreadable = "unreadable";

    /// <summary>A failing disk may be why somebody is restoring, and must not keep them from it.</summary>
    private string Hash(string file)
    {
        try
        {
            return HashOf(file, Open);
        }
        catch (IOException)
        {
            return Unreadable;
        }
    }

    private static string HashOf(string file, Func<string, Stream>? open = null)
    {
        if (!File.Exists(file))
        {
            return NoFile;
        }
        using var content = (open ?? File.OpenRead)(file);
        return Convert.ToHexString(SHA256.HashData(content));
    }

    private const string Undone = "It was undone.";

    private static string Names(IEnumerable<string> files) => string.Join(" and ", files.Select(f => $"'{f}'"));

    private static List<string> SetAside(string aside) => Companions.Prepend("").Select(c => aside + c).Where(File.Exists).ToList();

    /// <summary>
    /// Undoes a restore that was stopped halfway, so that the database goes on as if there had been none. Called with the
    /// lock held, before anything opens the database. Throws if it cannot be undone: a start would go on
    /// without the latest changes.
    /// </summary>
    public static void UndoInterrupted(string databasePath, ILogger logger)
    {
        if (databasePath is "" or ":memory:")
        {
            return;
        }
        try
        {
            File.Delete(NoteOf(databasePath) + BackupFile.PartSuffix); // stopped before anything else was done
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // In nobody's way, and there is hardly ever one.
        }
        if (!File.Exists(NoteOf(databasePath)))
        {
            return;
        }
        try
        {
            logger.LogWarning("A restore was stopped halfway. {Now}", Undo(databasePath).Now);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BackupException)
        {
            throw new InvalidOperationException(
                $"A restore was stopped halfway, and Harpo could not put the files at '{databasePath}' back as they were " +
                $"({ex.Message}). Nothing is lost. Make sure that Harpo can write to that folder, and that the disk is not full, and start it again.", ex);
        }
    }

    /// <summary>
    /// Goes by the note, and removes it. The database under the usual name can still be the one from before, or the
    /// restored one, or one that somebody went on with, such as a Harpo from before this note. Nothing goes over what is
    /// there, and nothing is deleted but second copies: whatever is not certain is kept, and said.
    /// </summary>
    private static (bool AsBefore, string Now) Undo(string databasePath)
    {
        var note = NoteOf(databasePath);
        if (File.ReadAllLines(note) is not [var name, var hash, ..] || name.Length == 0 || Path.GetFileName(name) != name)
        {
            File.Delete(note);
            return (false, $"What it had done is not known. If something is missing, look for files called '{databasePath}{AsideSuffix}…'.");
        }
        var aside = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(databasePath))!, name);
        foreach (var companion in Companions.Prepend(""))
        {
            File.Delete(aside + companion + BackupFile.PartSuffix);
        }
        if (hash == Unreadable)
        {
            // It cannot be told which database is there, so everything stays where it is.
            var all = SetAside(aside);
            File.Delete(note);
            return all.Count == 0 ? (true, Undone)
                : (false, $"The database from before could not be read whole. What there was of it is kept as {Names(all)}. Restore the backup again.");
        }
        foreach (var companion in Companions.Where(c => File.Exists(aside + c) && File.Exists(databasePath + c) && HashOf(databasePath + c) == HashOf(aside + c)))
        {
            File.Delete(aside + companion);
        }

        var there = HashOf(databasePath);
        if (there == hash)
        {
            foreach (var companion in Companions.Where(c => File.Exists(aside + c) && new FileInfo(databasePath + c) is not { Exists: true, Length: > 0 }))
            {
                File.Move(aside + companion, databasePath + companion, overwrite: true);
            }
            if (Companions.Any(c => File.Exists(aside + c)))
            {
                // Two WALs for this database. Each gets its own copy, as the first to be opened changes it.
                Copy(File.OpenRead, databasePath, aside, databasePath);
            }
        }
        // Often it is the same file under two names, and must not stay so: whoever opened the one would change the other.
        if (File.Exists(aside) && HashOf(aside) == there && (there != hash || !Companions.Any(c => File.Exists(aside + c))))
        {
            File.Delete(aside);
        }

        var kept = SetAside(aside);
        var files = Names(kept);
        var result = kept.Count == 0
            ? hash == NoFile && there != NoFile
                ? (false, $"The backup is in place at '{databasePath}', where there was no database before.")
                : (true, Undone)
            : File.Exists(aside)
                ? (false, $"The database at '{databasePath}' is another one now, or was changed since. The one from before the restore is kept as {files}.")
                : (false, $"The database at '{databasePath}' was changed since. If something is missing in it, it may be in {files}, " +
                    "which no longer fits this database: do not put it beside it.");
        File.Delete(note);
        return result;
    }

    // ---- files ----

    private static void CreatePrivate(string path, string databasePath)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        using (new FileStream(path, options))
        {
        }
        GiveToHarpo(path, databasePath);
    }

    /// <summary>
    /// Somebody may run this as root, for instance because only root can read the backup. Harpo itself doesn't run as
    /// root, and could not open what root leaves behind.
    /// </summary>
    private static void GiveToHarpo(string path, string databasePath)
    {
        if (OwnerForNew(databasePath) is { } owner && !IsRoot(owner))
        {
            Run("chown", owner, path);
        }
    }

    /// <summary>
    /// Whom to give new files to, as "user:group"; null if not running as root. That is who has the database, or else the
    /// folder: a database that root has got there by a copy, and Harpo could not write to it either.
    /// </summary>
    private static string? OwnerForNew(string databasePath)
    {
        if (!OperatingSystem.IsLinux() || !Environment.IsPrivilegedProcess)
        {
            return null;
        }
        if (File.Exists(databasePath) && Run("stat", "-c", "%u:%g", databasePath) is var owner && !IsRoot(owner))
        {
            return owner;
        }
        return Run("stat", "-c", "%u:%g", Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
    }

    private static bool IsRoot(string owner) => owner.StartsWith("0:", StringComparison.Ordinal);

    private static string Run(string program, params string[] args)
    {
        string error;
        try
        {
            using var process = Process.Start(new ProcessStartInfo(program, args) { RedirectStandardOutput = true, RedirectStandardError = true })!;
            var errors = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd().Trim();
            error = errors.GetAwaiter().GetResult().Trim();
            process.WaitForExit();
            if (process.ExitCode == 0)
            {
                return output;
            }
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            error = ex.Message;
        }
        throw new BackupException($"The database could not be given to the user that Harpo runs as ({program}: {error}). Restore as that user, not as root.");
    }
}
