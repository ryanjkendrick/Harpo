using Harpo.Data;
using Harpo.Replication;

namespace Harpo.Services;

/// <summary>One line of the audit table: an event, plus how many like it directly preceded it.</summary>
public sealed record AuditRow(AuditEvent Latest, int Count, DateTime OldestUtc)
{
    /// <summary>
    /// Folds a run of the same person doing the same thing to the same object, from
    /// the same address, into one row ("×4"), so a device syncing every few minutes
    /// or a page opened repeatedly doesn't push everything else off the screen. The
    /// address counts because the row shows only one: a sign-in from a strange
    /// address must not disappear behind the account's next ordinary one. For the
    /// same reason sign-in events with different details stay apart, and passwords the
    /// browser extension filled in at different websites. Runs fold
    /// within the page shown; one that spans two pages appears on both.
    /// </summary>
    public static List<AuditRow> Fold(IEnumerable<AuditEvent> newestFirst)
    {
        var rows = new List<AuditRow>();
        foreach (var e in newestFirst)
        {
            if (rows.Count > 0 && rows[^1].Latest is var previous
                && previous.Action == e.Action && previous.Username == e.Username
                && previous.Target == e.Target && OwnRows.SiteOf(previous.OriginSiteId) == OwnRows.SiteOf(e.OriginSiteId)
                && previous.ClientAddress == e.ClientAddress
                && (previous.Detail == e.Detail || !(AuditActions.SignIns.Contains(e.Action) || e.Action is AuditActions.PasswordCopy or AuditActions.TotpReveal)))
            {
                rows[^1] = rows[^1] with { Count = rows[^1].Count + 1, OldestUtc = e.OccurredAtUtc };
            }
            else
            {
                rows.Add(new AuditRow(e, 1, e.OccurredAtUtc));
            }
        }
        return rows;
    }
}
