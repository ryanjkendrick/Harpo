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
/// <param name="OtherSite">
/// Whether the name has another site in it: the site was given another id since, or this is from a copy
/// of the whole site that has one of its own. The two cannot be told apart.
/// </param>
public sealed partial record BackupFile(string Name, DateTime MadeAtUtc, string? UpgradedFrom, bool OtherSite = false)
{
    /// <summary>What a file is called while it is being written.</summary>
    public const string PartSuffix = ".part";

    /// <summary>What <see cref="UpgradedFrom"/> is for a database from before Harpo kept track.</summary>
    public const string NoMigrations = "00000000000000";

    /// <summary>How many of the newest stay whatever their age.</summary>
    internal const int AlwaysKept = 3;

    private const string TimeFormat = "yyyyMMdd'T'HHmmss'Z'";

    [GeneratedRegex(@"\Aharpo-(?<site>.+)-(?<database>[0-9a-f]{6})-(?<time>\d{8}T\d{6}Z)(-before-upgrade-(?<from>\d{14}))?\.backup\z")]
    private static partial Regex Named();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,60}\z")]
    private static partial Regex UsableSite();

    public static BackupFile For(string siteId, string databaseId, DateTime madeAtUtc, string? upgradedFrom) =>
        new($"harpo-{InFileName(siteId)}-{databaseId}-{madeAtUtc.ToString(TimeFormat, CultureInfo.InvariantCulture)}"
            + (upgradedFrom is null ? "" : $"-before-upgrade-{upgradedFrom}") + ".backup",
            // The name has no fractions of a second.
            new DateTime(madeAtUtc.Ticks - madeAtUtc.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc), upgradedFrom);

    /// <summary>The backup a file is, or null if it is anything else or another database's: sites may share a folder.</summary>
    public static BackupFile? Parse(string name, string siteId, string databaseId) =>
        ParseAny(name, siteId) is var (file, _, database) && database == databaseId ? file : null;

    /// <summary>As <see cref="Parse"/>, but of any database, with the site and the database that the name says.</summary>
    internal static (BackupFile File, string Site, string Database)? ParseAny(string name, string siteId)
    {
        if (Named().Match(name) is not { Success: true } match
            || !DateTime.TryParseExact(match.Groups["time"].Value, TimeFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var madeAt))
        {
            return null;
        }
        var site = match.Groups["site"].Value;
        return (new BackupFile(name, madeAt, match.Groups["from"] is { Success: true } from ? from.Value : null, site != InFileName(siteId)),
            site, match.Groups["database"].Value);
    }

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
    /// The day by which none of the backups made until now are left, as long as new ones are made: what was
    /// purged is gone for good then. See <see cref="Expired"/>.
    /// </summary>
    public static DateOnly GoneBy(BackupOptions options, DateTime nowUtc, TimeZoneInfo zone) =>
        DateOnly.FromDateTime(TimeZoneInfo.ConvertTimeFromUtc(nowUtc, zone))
            .AddDays(Math.Max(options.KeepDays, 7 * Math.Max(options.KeepWeeks, 1)) + 1);

    /// <summary>
    /// The backups that have served their time. What stays: everything from the last 24 hours, the
    /// newest of each of the last days, the newest of each of the weeks before this one, and for each
    /// version upgraded from the newest made before that upgrade.
    /// <para>
    /// A few of the newest stay however old they are, so that a clock that is wrong once does not cost
    /// all of them. Those from the future, made while it was, do not count as the newest. They stay until the
    /// others go back as far as they ever do: by then the clock has been right for that long.
    /// </para>
    /// <para>
    /// Those with another site's name are left alone until they are older than any would get, for they may
    /// be another Harpo's. They do go then: what was purged must not stay in them for good.
    /// </para>
    /// </summary>
    internal static List<BackupFile> Expired(
        IReadOnlyCollection<BackupFile> files, BackupOptions options, DateTime nowUtc, TimeZoneInfo zone)
    {
        var today = DayOf(nowUtc);
        var others = files.Where(f => f.OtherSite).ToList();
        files = files.Except(others).ToList();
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

        // The last day of the furthest week, or the furthest day.
        var furthest = options.KeepWeeks > 0 ? WeekOf(nowUtc).AddDays(6 - 7 * options.KeepWeeks) : today;
        if (today.AddDays(1 - options.KeepDays) is var day && day < furthest)
        {
            furthest = day;
        }
        if (regular.Count >= AlwaysKept && DayOf(regular[^1].MadeAtUtc) <= furthest)
        {
            keep.ExceptWith(files.Except(past));
            var oldest = nowUtc.AddDays(-Math.Max(options.KeepDays, 7 * Math.Max(options.KeepWeeks, 1)));
            return others.Where(f => f.MadeAtUtc <= oldest || f.MadeAtUtc > nowUtc).Concat(files.Where(f => !keep.Contains(f))).ToList();
        }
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
