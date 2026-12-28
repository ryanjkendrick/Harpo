using System.Globalization;
using Harpo.Data;
using Harpo.Services;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Backups;

/// <summary>
/// Gets a restore into the audit log. The command cannot write there itself: the backup may have the format of an
/// earlier version. So it leaves a note in the restored database, and the next start that knows of it records it.
/// </summary>
public static class RestoreRecord
{
    internal const string SettingId = "backup-restored";

    internal static string Note(DateTime restoredAtUtc, DateTime madeAtUtc, string file) => $"{restoredAtUtc:O}|{madeAtUtc:O}|{file}";

    public static async Task RecordAsync(IDbContextFactory<HarpoDbContext> factory, AuditService audit, ILogger logger, CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        if (await db.SiteSettings.SingleOrDefaultAsync(s => s.Id == SettingId, ct) is not { } note)
        {
            return;
        }
        if (note.Value.Split('|', 3) is [var restored, var made, var file] && TryParse(restored, out var restoredAt) && TryParse(made, out var madeAt))
        {
            audit.Add(db, UserContext.Server, AuditActions.BackupRestore, file,
                $"with the command on the server; what was done after {madeAt:yyyy-MM-dd HH:mm} UTC is undone", occurredAtUtc: restoredAt);
        }
        db.SiteSettings.Remove(note);
        try
        {
            await db.SaveChangesAsync(ct); // both or neither
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "The restore of a backup could not be put into the audit log. The next start tries it again.");
        }

        static bool TryParse(string text, out DateTime time) =>
            DateTime.TryParseExact(text, "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out time);
    }
}
