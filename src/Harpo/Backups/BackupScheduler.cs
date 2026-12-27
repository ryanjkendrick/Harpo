namespace Harpo.Backups;

/// <summary>
/// Makes the backups that are due, and catches up on one that was missed while the site was off.
/// Whether there is one is read from the folder, so a file somebody deleted is made up for as well.
/// </summary>
public sealed class BackupScheduler(BackupService backups, TimeProvider time, ILogger<BackupScheduler> logger) : BackgroundService
{
    /// <summary>After a start there are more urgent things to do.</summary>
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(30);

    /// <summary>Looking at the clock, rather than sleeping until the next time, also works when the clock is changed.</summary>
    private static readonly TimeSpan LookEvery = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan FirstRetry = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan LongestRetry = TimeSpan.FromHours(4);

    private DateTime? _last;
    private DateTime? _failedAt;
    private TimeSpan _retryAfter;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!backups.Settings.Enabled)
        {
            logger.LogWarning("Harpo makes no backups of this site: they are turned off (Harpo:Backup:Enabled).");
            return;
        }
        try
        {
            await Task.Delay(Settle, stoppingToken);
            while (true)
            {
                await MakeIfDueAsync(stoppingToken);
                await Task.Delay(LookEvery, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    internal async Task MakeIfDueAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        if (_failedAt is { } failed && failed <= now && now - failed < _retryAfter)
        {
            return;
        }
        try // all of it: what gets out of here stops the site
        {
            var due = BackupSchedule.Latest(backups.Settings.Options, now, time.LocalTimeZone);
            if (IsMadeSince(due))
            {
                return;
            }
            // One made before an upgrade does not count: it has the older format. Nor does one from the
            // future, made while the clock was wrong, or one with another site's name, that may not be ours.
            _last = (await backups.ListAsync(ct)).FirstOrDefault(f => f is { UpgradedFrom: null, OtherSite: false } && f.MadeAtUtc <= now)?.MadeAtUtc;
            if (!IsMadeSince(due))
            {
                _last = (await backups.MakeAsync(ct: ct)).MadeAtUtc;
            }
            _failedAt = null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _retryAfter = _failedAt is null ? FirstRetry : _retryAfter * 2 < LongestRetry ? _retryAfter * 2 : LongestRetry;
            _failedAt = now;
            logger.LogWarning(ex is BackupException ? null : ex,
                "The backup failed: {Reason} Trying again in {Minutes} minutes.", ex.Message, _retryAfter.TotalMinutes);
        }

        bool IsMadeSince(DateTime since) => _last is { } last && last >= since && last <= now.AddMinutes(1);
    }
}
