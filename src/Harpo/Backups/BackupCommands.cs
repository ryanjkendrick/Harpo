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

    private static readonly string[] Names = ["restore", "check", "backups", "help", "h", "?"];

    /// <summary>
    /// Takes the command in the arguments, if there is one, apart from the settings that can be given there too, such as --urls http://+:80
    /// or Harpo:SiteId=london. The configuration must only get those: it takes "/data/x.backup" for the name of a setting, and
    /// what follows for its value. Whatever is neither makes it a command that Harpo does not know: a mistyped one must not
    /// start a site, and a mistyped setting must not be passed over.
    /// </summary>
    public static (string[]? Command, string[] Settings) Split(string[] args)
    {
        List<string> words = [], settings = [], unknown = [];
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg.Length == 0)
            {
                continue;
            }
            var name = words.Count == 0 && arg.LastIndexOf('/') == 0 // a setting, as on Windows; after a command it is a file
                ? arg[1..] : arg.TrimStart('-');
            var key = name.Split('=')[0];
            if (Names.Contains(name) || name == arg && key == name)
            {
                words.Add(name);
                continue;
            }
            var hasValue = key != name || i + 1 < args.Length;
            if (!key.Contains(':') || !hasValue || arg.StartsWith('-') && !arg.StartsWith("--")) // the last is passed over by .NET
            {
                unknown.Add(arg);
            }
            settings.Add(arg);
            if (key == name && hasValue)
            {
                settings.Add(args[++i]);
            }
        }
        return words.Count == 0 ? (null, args) : ([.. words, .. unknown], [.. settings]);
    }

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
                    Report(restored, settings, DbEncryptionOptions.FromConfiguration(configuration), output);
                    return 0;
                }
                case ["help" or "h" or "?"]:
                    output.WriteLine(Usage);
                    return 0;
                default:
                    errors.WriteLine($"Harpo does not know the command '{string.Join(' ', args)}'.\n\n{Usage}");
                    return 2;
            }
        }
        catch (RestoreUnfinishedException ex)
        {
            errors.WriteLine(ex.Message);
            return 1;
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

    private static void Report(Restored restored, BackupSettings settings, DbEncryptionOptions encryption, TextWriter output)
    {
        output.WriteLine($"It is now the database at '{settings.DatabasePath}'. Everybody has to sign in again. You can start Harpo.");
        output.WriteLine(settings.DatabaseKey is not null ? "The file is encrypted with Harpo:DatabaseKey."
            : encryption.RemoveEncryption ? "The file is not encrypted, as Harpo:RemoveDatabaseEncryption is set."
            : encryption.KeyLeftBlank ? "WARNING: the file is NOT encrypted. Harpo:DatabaseKey was given, but is blank: check the variable or secret it comes from."
            : restored.WasEncrypted ? "WARNING: the file is NOT encrypted, as no Harpo:DatabaseKey is set. The one before was, unless it was damaged."
            : "The file is not encrypted, as no Harpo:DatabaseKey is set.");
        if (settings.DatabaseKey is null && !encryption.RemoveEncryption && (encryption.KeyLeftBlank || restored.WasEncrypted))
        {
            output.WriteLine("If it should be, set the key before you start Harpo: it encrypts the file then.");
        }
        if (restored.BelongsToRoot)
        {
            output.WriteLine($"WARNING: the file belongs to root, as its folder does. If Harpo doesn't run as root, it cannot open it: give both to " +
                "the user that it runs as first (chown). In Docker that is 1654:1654.");
        }
        if (restored.SetAside.Count > 0)
        {
            output.WriteLine($"The database from before is kept as {string.Join(" and ", restored.SetAside.Select(f => $"'{f}'"))}. " +
                (restored.SetAside.Count > 1 ? "These belong together. " : "") + "Harpo never deletes it: do so once you are sure that you don't need it.");
        }
        else
        {
            output.WriteLine($"There was no database at '{settings.DatabasePath}' before. If there should have been one, check that the right volume " +
                "is mounted there, or this one is not where Harpo looks.");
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
