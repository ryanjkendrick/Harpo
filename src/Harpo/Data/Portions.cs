namespace Harpo.Data;

public static class Portions
{
    /// <summary>
    /// Runs a query that takes a list of values for some of them at a time: each value is a
    /// parameter, and SQLite takes 32,766 at most. The values and the rows of one entry must
    /// belong together, as in a query by entry.
    /// </summary>
    public static async Task<List<TRow>> InPortionsAsync<TValue, TRow>(
        this IEnumerable<TValue> values, Func<TValue[], Task<List<TRow>>> query)
    {
        var rows = new List<TRow>();
        foreach (var some in values.Chunk(5000))
        {
            rows.AddRange(await query(some));
        }
        return rows;
    }
}
