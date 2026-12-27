using Harpo.Data;
using Harpo.Services;

namespace Harpo.Backups;

/// <summary>What the Administration page does with backups. For site administrators only.</summary>
public sealed class BackupAdministration(
    BackupService backups, AuditService audit, SessionService sessions, ILogger<BackupAdministration> logger)
{
    public BackupSettings Settings => backups.Settings;
    public BackupStatus Status => backups.Status;
    public bool IsRunning => backups.IsRunning;

    /// <summary>Whether the backups are lost together with the database if a disk is.</summary>
    public bool OnDatabaseDisk() => Disks.AreSame(Settings.Folder, Settings.DatabaseFolder);

    /// <summary>
    /// This site's backups, the newest first. Can take a minute, if the folder does not answer. The page asks
    /// by itself, so this does not count as somebody being there.
    /// </summary>
    public async Task<IReadOnlyList<StoredBackup>> LookAsync(UserContext user, CancellationToken ct = default)
    {
        await RequireSiteAdminAsync(user, activity: false);
        return await backups.LookAsync(ct);
    }

    /// <summary>Makes one now. Goes on if the page is closed meanwhile. Throws <see cref="BackupException"/>.</summary>
    public async Task<BackupFile> MakeNowAsync(UserContext user)
    {
        await RequireSiteAdminAsync(user);
        if (backups.IsRunning)
        {
            throw new BackupException("Harpo is making a backup already.");
        }
        try
        {
            var file = await backups.MakeAsync();
            await audit.RecordAsync(user, AuditActions.BackupMake, file.Name);
            return file;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex is BackupException ? null : ex, "The backup that {User} asked for failed: {Reason}", user.Username, ex.Message);
            await audit.RecordAsync(user, AuditActions.BackupFailure, "backup", ex.Message);
            throw ex is BackupException ? ex : new BackupException(ex.Message, ex);
        }
    }

    private async Task RequireSiteAdminAsync(UserContext user, bool activity = true)
    {
        if (!user.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can see and make backups.");
        }
        await sessions.RequireLiveAsync(user, activity: activity);
    }
}
