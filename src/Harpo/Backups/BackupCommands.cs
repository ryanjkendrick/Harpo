using System.Globalization;
using Harpo.Data;
using Harpo.Security;

namespace Harpo.Backups;

/// <summary>
/// The commands for whoever runs the server: <c>docker compose run --rm harpo restore &lt;file&gt;</c>, and likewise
/// <c>check &lt;file&gt;</c> and <c>backups</c>. Not in the browser, where it could undo a disabled account, and would be out of
/// reach with a database that does not open.
/// </summary>
public static class BackupCommands
{
    private const string Usage =
        """
        Without a command, Harpo starts. The commands are:

          backups          lists the backups
          check <file>     checks a backup, and changes nothing
          restore <file>   puts a backup in the place of the database; stop Harpo first

        <file> is the name of a backup in the backup folder, or the path of any other.
        """;

    /// <summary>Settings can be given as arguments too, such as --urls or Harpo:SiteId=london. A mistyped command must not start a site.</summary>
    public static bool IsCommand(string[] args) => args.Length > 0 && args[0].Length > 0 && args[0][0] is not ('-' or '/') && !args[0].Contains('=');

    /// <summary>Returns the exit code: 0 if it worked, 1 if not, and 2 if it was called wrongly.</summary>
    public static async Task<int> RunAsync(
        string[] args, IConfiguration configuration, TextWriter output, TextWriter errors, TimeProvider? time = null)
    {
        try
        {
            switch (args)
            {
                case ["backups"]:
                    List(Settings(configuration), SiteId(configuration), output);
                    return 0;
                case ["check", var file]:
                {
                    var settings = Settings(configuration);
                    Describe(await Restore(settings).CheckAsync(Find(file, settings)), output);
                    output.WriteLine("The backup is good.");
                    return 0;
                }
                case ["restore", var file]:
                {
                    var settings = Settings(configuration);
                    var restored = await Restore(settings).RestoreAsync(Find(file, settings));
                    Describe(restored.Backup, output);
                    Report(restored, settings, output);
                    return 0;
                }
                case ["help"]:
                    output.WriteLine(Usage);
                    return 0;
                default:
                    errors.WriteLine($"Harpo does not know the command '{string.Join(' ', args)}'.\n\n{Usage}");
                    return 2;
            }
        }
        catch (Exception ex) when (ex is BackupException or InvalidOperationException) // the latter for settings
        {
            errors.WriteLine(ex.Message);
            if (args[0] == "restore")
            {
                errors.WriteLine("Nothing was restored, and the current database has not been changed.");
            }
            return 1;
        }

        BackupRestore Restore(BackupSettings settings) =>
            new(settings, new CryptoService(configuration), SiteId(configuration), time ?? TimeProvider.System, new PlainLogger(errors));
    }

    private static string SiteId(IConfiguration configuration) =>
        (configuration.GetSection("Harpo").Get<SiteOptions>() ?? new SiteOptions()).SiteId;

    private static BackupSettings Settings(IConfiguration configuration) => BackupSettings.FromConfiguration(
        configuration, configuration.GetConnectionString("Harpo") ?? "Data Source=harpo.db", DbEncryptionOptions.FromConfiguration(configuration));

    private static string Find(string file, BackupSettings settings) =>
        !File.Exists(file) && Path.GetFileName(file) == file ? Path.Combine(settings.Folder, file) : file;

    private static void List(BackupSettings settings, string siteId, TextWriter output)
    {
        List<(BackupFile File, string Site, string Database)> found;
        Dictionary<string, long> sizes;
        try
        {
            var files = Directory.Exists(settings.Folder) ? new DirectoryInfo(settings.Folder).GetFiles() : [];
            sizes = files.ToDictionary(f => f.Name, f => f.Length);
            found = files.Select(f => BackupFile.ParseAny(f.Name, siteId)).OfType<(BackupFile File, string Site, string Database)>()
                .OrderByDescending(f => f.File.MadeAtUtc).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new BackupException($"The backup folder '{settings.Folder}' could not be read ({ex.Message}).", ex);
        }
        if (found.Count == 0)
        {
            output.WriteLine(Directory.Exists(settings.Folder)
                ? $"There are no backups in '{settings.Folder}'." : $"There is no folder '{settings.Folder}', or Harpo may not look into it.");
            return;
        }
        output.WriteLine($"Backups in '{settings.Folder}', the newest first:");
        foreach (var (file, site, _) in found)
        {
            output.WriteLine($"  {At(file.MadeAtUtc)}  {Megabytes(sizes[file.Name]),9}  {file.Name}"
                + (file.UpgradedFrom is null ? "" : "  (from before an upgrade)") + (file.OtherSite ? $"  (site: {site})" : ""));
        }
        if (found.Where(f => !f.File.OtherSite).Select(f => f.Database).Distinct().Count() > 1)
        {
            output.WriteLine("They are of more than one database: the six characters before the date tell them apart.");
        }
    }

    private static void Describe(CheckedBackup backup, TextWriter output)
    {
        output.WriteLine($"Backup of the site '{backup.Site}' from {At(backup.MadeAtUtc)}, with {Count(backup.Groups, "group")} and {Count(backup.Passwords, "password")}.");
        if (backup.Contents.Unreadable > 0)
        {
            output.WriteLine($"{backup.Contents.Unreadable} of the {backup.Contents.Values} encrypted values in it cannot be decrypted with the master key. " +
                "They could not be read in Harpo when the backup was made either.");
        }
        if (backup.Contents.NeedsPreviousKey)
        {
            output.WriteLine("It needs the previous master key (Harpo:PreviousMasterKeys): keep it set until Harpo has started once with this backup.");
        }
        if (!backup.IsCurrentFormat)
        {
            output.WriteLine("It is in the format of an earlier version of Harpo. This version changes it when it starts. To go back to the earlier one, " +
                "start that one instead.");
        }
    }

    private static void Report(Restored restored, BackupSettings settings, TextWriter output)
    {
        output.WriteLine($"It is now the database at '{settings.DatabasePath}'. Everybody has to sign in again. You can start Harpo.");
        if (restored.SetAside is not null)
        {
            output.WriteLine($"The database from before is kept as '{restored.SetAside}'. Harpo never deletes it: do so once you are sure that you don't need it.");
        }
        output.WriteLine("What was done since the backup is undone, also changed passwords, disabled accounts and removed members. " +
            "A site that replicates gets it back from the others.");
    }

    private static string At(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
    private static string Megabytes(long bytes) => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024d * 1024d):0.0} MB");
    private static string Count(int number, string what) => $"{number} {what}{(number == 1 ? "" : "s")}";

    /// <summary>Warnings as plain lines, for somebody at a terminal.</summary>
    private sealed class PlainLogger(TextWriter to) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? ex, Func<TState, Exception?, string> text)
        {
            if (IsEnabled(level))
            {
                to.WriteLine(text(state, ex));
            }
        }
    }
}
