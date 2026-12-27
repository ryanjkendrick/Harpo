namespace Harpo.Backups;

/// <summary>The times backups are due: the same ones every day, on the server's clock.</summary>
internal static class BackupSchedule
{
    /// <summary>The last time at or before <paramref name="nowUtc"/> that a backup was due.</summary>
    public static DateTime Latest(BackupOptions options, DateTime nowUtc, TimeZoneInfo zone) =>
        Around(options, nowUtc, zone).Where(t => t <= nowUtc).Max();

    /// <summary>The next time one is due.</summary>
    public static DateTime Next(BackupOptions options, DateTime nowUtc, TimeZoneInfo zone) =>
        Around(options, nowUtc, zone).Where(t => t > nowUtc).Min();

    private static IEnumerable<DateTime> Around(BackupOptions options, DateTime nowUtc, TimeZoneInfo zone)
    {
        var today = TimeZoneInfo.ConvertTimeFromUtc(nowUtc, zone).Date;
        var step = TimeSpan.FromHours(options.EveryHours);
        var first = TimeSpan.FromTicks(options.AtTime.Ticks % step.Ticks);
        for (var day = -2; day <= 2; day++)
        {
            for (var time = first; time < TimeSpan.FromDays(1); time += step)
            {
                yield return ToUtc(today.AddDays(day) + time, zone);
            }
        }
    }

    private static DateTime ToUtc(DateTime local, TimeZoneInfo zone)
    {
        // The hour that is left out when the clocks go forward. At one Antarctic station it is two.
        while (zone.IsInvalidTime(local))
        {
            local = local.AddHours(1);
        }
        return TimeZoneInfo.ConvertTimeToUtc(local, zone);
    }
}
