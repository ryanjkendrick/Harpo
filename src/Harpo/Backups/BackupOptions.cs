using System.Globalization;
using Harpo.Data;

namespace Harpo.Backups;

/// <summary>When backups are made, where they go and how long they stay (bound from <c>Harpo:Backup</c>). See docs/backups-design.md.</summary>
public sealed class BackupOptions
{
    public const string Section = "Harpo:Backup";

    /// <summary>The folder beside the database that backups go to when none is named.</summary>
    public const string DefaultFolder = "backups";

    public bool Enabled { get; set; } = true;

    /// <summary>Where they go. Empty: <see cref="DefaultFolder"/> beside the database.</summary>
    public string Path { get; set; } = "";

    /// <summary>The time of day, in the server's time zone.</summary>
    public string At { get; set; } = "02:00";

    /// <summary>How far apart they are, counted from <see cref="At"/>.</summary>
    public int EveryHours { get; set; } = 24;

    public int KeepDays { get; set; } = 7;
    public int KeepWeeks { get; set; } = 4;

    internal TimeOnly AtTime => TimeOnly.ParseExact(At.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture);

    /// <summary>What is wrong with these settings, for the person who wrote them.</summary>
    public IReadOnlyList<string> Problems()
    {
        var problems = new List<string>();
        if (!Enabled)
        {
            return problems;
        }
        if (Path.Trim().Length > 0 && !System.IO.Path.IsPathFullyQualified(Path.Trim()))
        {
            problems.Add($"{Section}:Path is '{Path}', but it has to be a full path, such as /backups.");
        }
        if (!TimeOnly.TryParseExact(At.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            problems.Add($"{Section}:At is '{At}', but it has to be a time of day, such as 02:00.");
        }
        if (EveryHours is < 1 or > 24 || 24 % EveryHours != 0)
        {
            problems.Add($"{Section}:EveryHours is {EveryHours}, but it has to be 1, 2, 3, 4, 6, 8, 12 or 24, so that the times are the same every day.");
        }
        if (KeepDays is < 1 or > 3650)
        {
            problems.Add($"{Section}:KeepDays is {KeepDays}, but it has to be between 1 and 3650.");
        }
        if (KeepWeeks is < 0 or > 520)
        {
            problems.Add($"{Section}:KeepWeeks is {KeepWeeks}, but it has to be between 0 and 520.");
        }
        return problems;
    }
}

/// <summary>The settings together with the database they are for.</summary>
/// <param name="DatabaseKey">The key the database file is encrypted with; null if it is not.</param>
public sealed record BackupSettings(BackupOptions Options, string DatabasePath, string? DatabaseKey)
{
    /// <summary>Settings that make no sense stop the start, as others do: a typo here would otherwise mean no backups.</summary>
    public static BackupSettings FromConfiguration(
        IConfiguration configuration, string rawConnectionString, DbEncryptionOptions encryption)
    {
        var options = configuration.GetSection(BackupOptions.Section).Get<BackupOptions>() ?? new BackupOptions();
        if (options.Problems() is { Count: > 0 } problems)
        {
            throw new InvalidOperationException("The settings for backups are not right:\n  " + string.Join("\n  ", problems));
        }
        return new BackupSettings(options, DbEncryption.FilePath(rawConnectionString),
            encryption.WantsEncryption ? encryption.DatabaseKey : null);
    }

    /// <summary>A database in memory has nothing to back up.</summary>
    public bool Enabled => Options.Enabled && DatabasePath.Length > 0 && DatabasePath != ":memory:";

    private string DefaultFolder => Path.Combine(DatabaseFolder, BackupOptions.DefaultFolder);

    public string DatabaseFolder => Path.GetDirectoryName(Path.GetFullPath(DatabasePath))!;

    public string Folder => Options.Path.Trim() is { Length: > 0 } named
        ? Path.TrimEndingDirectorySeparator(Path.GetFullPath(named)) : DefaultFolder;

    /// <summary>
    /// Harpo creates its own folder, but not one that somebody named: if it is missing, a
    /// share is probably not mounted, and the backups would end up inside the container.
    /// </summary>
    public bool MayCreateFolder => Folder == DefaultFolder;
}
