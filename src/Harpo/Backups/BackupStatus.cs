namespace Harpo.Backups;

/// <param name="NextTryUtc">When Harpo tries again; null if only a site admin has tried it, for then it does within the hour.</param>
public sealed record BackupFailure(string Reason, DateTime AtUtc, DateTime? NextTryUtc);

/// <summary>
/// How the backups are doing, for the Administration page and for monitoring. Only what this process knows, so
/// that asking never waits for a folder that does not answer. After a start the scheduler looks into the
/// folder and tries what is due, so that whatever is wrong shows again within a minute.
/// </summary>
public sealed class BackupStatus(BackupSettings settings, TimeProvider time)
{
    /// <summary>Not by the clock, which can be set, and goes on while a virtual machine is paused.</summary>
    private long _aliveAt = time.GetTimestamp();
    private readonly Lock _lock = new();
    private DateTime? _lastUtc;
    private BackupFailure? _failure;

    /// <summary>When the newest good backup was made, as far as this process has seen.</summary>
    public DateTime? LastUtc
    {
        get { lock (_lock) { return _lastUtc; } }
    }

    /// <summary>Why the last try failed. Null as soon as one has worked again.</summary>
    public BackupFailure? Failure
    {
        get { lock (_lock) { return _failure; } }
    }

    /// <summary>Why there is no backup from before the upgrade that this start made.</summary>
    public string? UpgradeProblem { get; internal set; }

    /// <summary>What was in the last one that this process made.</summary>
    public BackupContents? Contents { get; private set; }

    /// <summary>
    /// What is wrong with the backups, for a site admin; null if nothing is. Turned off is not wrong, but
    /// <see cref="IsWell"/> says no.
    /// </summary>
    public string? Problem
    {
        get
        {
            if (!settings.Enabled)
            {
                return null;
            }
            lock (_lock)
            {
                if (_failure is not null)
                {
                    return _failure.Reason;
                }
                // Every failure is noted, so this only shows if Harpo no longer gets to it at all. A day at
                // least, as a big database can take hours, and restarting Harpo would stop that.
                return time.GetElapsedTime(Interlocked.Read(ref _aliveAt)) > TimeSpan.FromHours(Math.Max(2 * settings.Options.EveryHours, 24))
                    ? "Harpo has not got round to a backup for longer than it should take. Look in its log, and restart it." : null;
            }
        }
    }

    /// <summary>For monitoring: whether there are backups, as there should be.</summary>
    public bool IsWell => settings.Enabled && Problem is null;

    /// <summary>The scheduler has been round, whether or not anything was due.</summary>
    internal void Alive() => Interlocked.Exchange(ref _aliveAt, time.GetTimestamp());

    internal void Seen(DateTime? lastUtc)
    {
        lock (_lock)
        {
            _lastUtc = lastUtc;
        }
    }

    internal void Made(BackupFile file, BackupContents contents)
    {
        lock (_lock)
        {
            Contents = contents;
            if (file.UpgradedFrom is null)
            {
                (_lastUtc, _failure) = (file.MadeAtUtc, null);
            }
        }
    }

    internal void Failed(string reason, DateTime? nextTryUtc = null)
    {
        lock (_lock)
        {
            _failure = new BackupFailure(reason, time.GetUtcNow().UtcDateTime, nextTryUtc ?? _failure?.NextTryUtc);
        }
    }
}
