using Harpo.Data;
using Harpo.Services;

namespace Harpo.Backups;

/// <summary>
/// Makes the backups that are due, and catches up on one that was missed while the site was off.
/// Whether there is one is read from the folder, so a file somebody deleted is made up for as well.
/// </summary>
public sealed class BackupScheduler(BackupService backups, AuditService audit, TimeProvider time, ILogger<BackupScheduler> logger) : BackgroundService
{
    /// <summary>After a start there are more urgent things to do.</summary>
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(30);

    /// <summary>Looking at the clock, rather than sleeping until the next time, also works when the clock is changed.</summary>
    private static readonly TimeSpan LookEvery = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan FirstRetry = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan LongestRetry = TimeSpan.FromHours(4);

    /// <summary>So that a share that is gone, or files that somebody deleted, are not only noticed at night.</summary>
    private static readonly TimeSpan LookIntoFolderEvery = TimeSpan.FromHours(1);

    private bool _upgradeNoted;
    private DateTime? _lookedAt;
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
        if (!_upgradeNoted && backups.Status.UpgradeProblem is { } problem)
        {
            _upgradeNoted = true;
            await audit.RecordAsync(UserContext.Server, AuditActions.BackupFailure, "backup before the upgrade", problem);
        }
        if (backups.IsRunning)
        {
            return; // a site admin's, which may be all that is needed
        }
        backups.Status.Alive();
        if (backups.Status.Failure is null)
        {
            _failedAt = null; // a site admin has made one since
        }
        var now = time.GetUtcNow().UtcDateTime;
        if (_failedAt is { } failed && failed <= now && now - failed < _retryAfter)
        {
            return;
        }
        try // all of it: what gets out of here stops the site
        {
            var due = BackupSchedule.Latest(backups.Settings.Options, now, time.LocalTimeZone);
            if (IsMadeSince(due) && _failedAt is null && _lookedAt is { } looked && looked <= now && now - looked < LookIntoFolderEvery)
            {
                return;
            }
            await backups.ListAsync(ct);
            _lookedAt = now;
            // After a failure, also of one that a site admin wanted, only a new one shows that it works again.
            if (!IsMadeSince(due) || backups.Status.Failure is not null)
            {
                await backups.MakeAsync(ct: ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (_failedAt is null) // not again for each try
            {
                await audit.RecordAsync(UserContext.Server, AuditActions.BackupFailure, "backup", ex.Message);
            }
            _retryAfter = _failedAt is null ? FirstRetry : _retryAfter * 2 < LongestRetry ? _retryAfter * 2 : LongestRetry;
            _failedAt = now;
            backups.Status.Failed(ex.Message, now + _retryAfter);
            logger.LogWarning(ex is BackupException ? null : ex,
                "The backup failed: {Reason} Trying again in {Minutes} minutes.", ex.Message, _retryAfter.TotalMinutes);
        }

        bool IsMadeSince(DateTime since) => backups.Status.LastUtc is { } last && last >= since && last <= now.AddMinutes(1);
    }
}
