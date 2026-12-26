using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Harpo.Backups;

/// <summary>
/// A finished backup in the folder, as its name describes it: <c>harpo-london-7f3a9c-20261230T020000Z.backup</c>.
/// A file only gets such a name once it has been checked, so the names alone say which backups there are.
/// The part after the site is the database's own (<see cref="BackupService"/>): two Harpos may well have the
/// same site id, and must not take each other's backups for their own if they share a folder.
/// </summary>
/// <param name="UpgradedFrom">
/// For a backup made before an upgrade, the last change (EF migration) the database had by then. Null for any other.
/// </param>
public sealed partial record BackupFile(string Name, DateTime MadeAtUtc, string? UpgradedFrom)
{
    /// <summary>What a file is called while it is being written.</summary>
    public const string PartSuffix = ".part";

    /// <summary>What <see cref="UpgradedFrom"/> is for a database from before Harpo kept track.</summary>
    public const string NoMigrations = "00000000000000";

    /// <summary>How many of the newest stay whatever their age.</summary>
    internal const int AlwaysKept = 3;

    private const string TimeFormat = "yyyyMMdd'T'HHmmss'Z'";

    [GeneratedRegex(@"\A(\d{8}T\d{6}Z)(?:-before-upgrade-(\d{14}))?\.backup\z")]
    private static partial Regex AfterSite();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,60}\z")]
    private static partial Regex UsableSite();

    public static BackupFile For(string siteId, string databaseId, DateTime madeAtUtc, string? upgradedFrom) =>
        new($"{Prefix(siteId, databaseId)}{madeAtUtc.ToString(TimeFormat, CultureInfo.InvariantCulture)}"
            + (upgradedFrom is null ? "" : $"-before-upgrade-{upgradedFrom}") + ".backup",
            // The name has no fractions of a second.
            new DateTime(madeAtUtc.Ticks - madeAtUtc.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc), upgradedFrom);

    /// <summary>The backup a file is, or null if it is anything else or another database's: sites may share a folder.</summary>
    public static BackupFile? Parse(string name, string siteId, string databaseId)
    {
        var prefix = Prefix(siteId, databaseId);
        if (!name.StartsWith(prefix, StringComparison.Ordinal)
            || AfterSite().Match(name[prefix.Length..]) is not { Success: true } match
            || !DateTime.TryParseExact(match.Groups[1].Value, TimeFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var madeAt))
        {
            return null;
        }
        return new BackupFile(name, madeAt, match.Groups[2] is { Success: true } from ? from.Value : null);
    }

    private static string Prefix(string siteId, string databaseId) => $"harpo-{InFileName(siteId)}-{databaseId}-";

    /// <summary>A site id can be any text. What cannot be in a file name is replaced, and a hash keeps two such sites apart.</summary>
    private static string InFileName(string siteId)
    {
        if (UsableSite().IsMatch(siteId))
        {
            return siteId;
        }
        var readable = new string(siteId.Take(40).Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' ? c : '_').ToArray());
        return $"{readable}-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(siteId)))[..8]}";
    }

    /// <summary>
    /// The backups that have served their time. What stays: everything from the last 24 hours, the
    /// newest of each of the last days, the newest of each of the weeks before this one, and for each
    /// version upgraded from the newest made before that upgrade.
    /// <para>
    /// A few of the newest stay however old they are, so that a clock that is wrong once does not cost
    /// all of them. Those from the future, made while it was, stay too but do not count as the newest.
    /// </para>
    /// </summary>
    internal static List<BackupFile> Expired(
        IReadOnlyCollection<BackupFile> files, BackupOptions options, DateTime nowUtc, TimeZoneInfo zone)
    {
        var today = DayOf(nowUtc);
        var past = files.Where(f => f.MadeAtUtc <= nowUtc).OrderByDescending(f => f.MadeAtUtc).ToList();
        var regular = past.Where(f => f.UpgradedFrom is null).ToList();
        var keep = files.Except(past).Concat(past.Take(AlwaysKept)).Concat(regular.Take(AlwaysKept)).ToHashSet();

        keep.UnionWith(regular.Where(f => f.MadeAtUtc > nowUtc.AddHours(-24)));
        keep.UnionWith(Newest(regular.Where(f => DayOf(f.MadeAtUtc) > today.AddDays(-options.KeepDays)), f => DayOf(f.MadeAtUtc)));
        keep.UnionWith(Newest(
            regular.Where(f => WeekOf(f.MadeAtUtc) < WeekOf(nowUtc) && WeekOf(f.MadeAtUtc) >= WeekOf(nowUtc).AddDays(-7 * options.KeepWeeks)),
            f => WeekOf(f.MadeAtUtc)));
        // By version, or an upgrade that stopped halfway and was tried again would push out the
        // backup from before the first try.
        keep.UnionWith(Newest(
            past.Where(f => f.UpgradedFrom is not null && f.MadeAtUtc > nowUtc.AddDays(-7 * Math.Max(options.KeepWeeks, 1))),
            f => f.UpgradedFrom!));
        return files.Where(f => !keep.Contains(f)).ToList();

        DateOnly DayOf(DateTime utc) => DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(utc, zone));
        DateOnly WeekOf(DateTime utc) // the Monday it starts with
        {
            var day = DayOf(utc);
            return day.AddDays(-(((int)day.DayOfWeek + 6) % 7));
        }
        static IEnumerable<BackupFile> Newest<TKey>(IEnumerable<BackupFile> some, Func<BackupFile, TKey> by) =>
            some.GroupBy(by).Select(g => g.MaxBy(f => f.MadeAtUtc)!);
    }
}
