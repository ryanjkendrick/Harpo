using System.Globalization;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;

namespace Harpo.Backups;

/// <summary>Why a backup could not be made or used, in words for the person who runs the site.</summary>
public sealed class BackupException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>What a database, or a backup of one, was found to hold.</summary>
/// <param name="Values">How many encrypted values were looked at.</param>
/// <param name="Unreadable">How many of them no configured master key decrypts.</param>
/// <param name="NeedsPreviousKey">Whether some of it is still encrypted under a previous master key.</param>
/// <param name="KeyMatches">False if the master key is not the one this belongs to: see <see cref="KeyRotation.KeyMatchesAsync"/>.</param>
public sealed record BackupContents(int Values, int Unreadable, bool NeedsPreviousKey, bool KeyMatches)
{
    /// <summary>A table that only backups have. It says which site a backup is of, as a file can be renamed.</summary>
    internal const string InfoTable = "HarpoBackup";

    /// <summary>Every column with something encrypted under the master key that a restored site needs.</summary>
    internal static readonly (string Table, string Column)[] Secrets =
    [
        ("PasswordRevisions", "EncryptedPassword"),
        ("PasswordEntries", "EncryptedTotpSecret"),
        ("PasswordEntries", "Notes"),
        ("AccountPasswords", "EncryptedHash"),
        ("SecondFactors", "EncryptedSecret"),
    ];

    /// <summary>
    /// Writes into the copy whose it is and when it was made, and whether opening it takes a previous
    /// master key as well. A database put back by hand still has the table from its own backup.
    /// </summary>
    internal async Task DescribeAsync(string path, string key, string siteId, string databaseId, DateTime madeAtUtc)
    {
        await using var connection = new SqliteConnection(
            DbEncryption.KeyedConnectionString(path, key, b => { b.Mode = SqliteOpenMode.ReadWrite; b.Pooling = false; }));
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText =
            $"""
            DROP TABLE IF EXISTS {InfoTable};
            CREATE TABLE {InfoTable} (Name TEXT NOT NULL PRIMARY KEY, Value TEXT NOT NULL);
            INSERT INTO {InfoTable} VALUES
                ('site', $site), ('database', $database), ('made-at', $madeAt), ('needs-previous-key', $previous);
            """;
        command.Parameters.AddWithValue("$site", siteId);
        command.Parameters.AddWithValue("$database", databaseId);
        command.Parameters.AddWithValue("$previous", NeedsPreviousKey ? "yes" : "no");
        command.Parameters.AddWithValue("$madeAt", madeAtUtc.ToString("O", CultureInfo.InvariantCulture));
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>Reads every page of a backup. Each carries a checksum under the key, which reading it checks too.</summary>
    internal static async Task RequireIntactAsync(string path, string? key, CancellationToken ct, bool finished = false)
    {
        try
        {
            await using var connection = await OpenAsync(path, key, ct, finished);
            await using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA integrity_check(1)";
            if (await command.ExecuteScalarAsync(ct) is not "ok")
            {
                throw new BackupException("The backup is damaged: SQLite's integrity check fails.");
            }
        }
        catch (SqliteException ex)
        {
            throw new BackupException($"The backup could not be read back ({ex.Message}).", ex);
        }
    }

    /// <summary>
    /// Decrypts every secret in a database file. Goes by the tables that are there: before an upgrade
    /// it has the older ones. Throws if there are none of Harpo's, as in a file that was emptied.
    /// </summary>
    internal static async Task<BackupContents> ReadAsync(
        string path, string? key, CryptoService crypto, CancellationToken ct, bool finished = false)
    {
        await using var connection = await OpenAsync(path, key, ct, finished);
        if (!await HasAsync(connection, "Groups", "Id", ct))
        {
            throw new BackupException("The database has nothing of Harpo's in it.");
        }
        await using var command = connection.CreateCommand();

        // As the start sees it, or a site could run that never gets a backup.
        var keyMatches = await KeyRotation.KeyMatchesAsync(connection, crypto, ct) is not false;
        var needsPreviousKey = false;
        if (await HasAsync(connection, "SiteSettings", "Value", ct))
        {
            command.CommandText = $"SELECT Value FROM SiteSettings WHERE Id = '{KeyRotation.CanaryId}'";
            needsPreviousKey = await command.ExecuteScalarAsync(ct) is string canary && crypto.TryDecrypt(canary, out _, out var active) && !active;
        }

        int values = 0, unreadable = 0;
        foreach (var (table, column) in Secrets)
        {
            if (!await HasAsync(connection, table, column, ct))
            {
                continue;
            }
            command.CommandText = $"SELECT {column} FROM {table} WHERE {column} <> ''"; // nor null
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                values++;
                var stored = reader.GetString(0);
                if (column == "Notes")
                {
                    if (!ProtectedNotes.IsProtected(stored))
                    {
                        continue; // from before notes were encrypted: readable, but says nothing about the key
                    }
                    stored = stored[ProtectedNotes.Marker.Length..];
                }
                if (crypto.TryDecrypt(stored, out _, out var active))
                {
                    needsPreviousKey |= !active;
                }
                else
                {
                    unreadable++;
                }
            }
        }
        return new BackupContents(values, unreadable, needsPreviousKey, keyMatches);
    }

    /// <summary>
    /// Only to read, but a database in WAL mode takes more than that to open. A finished backup is not in it,
    /// and nobody writes to it any more, so it is opened without locks and without writing anything beside
    /// it: it may be on a network share, or somewhere Harpo may only read.
    /// </summary>
    internal static async Task<SqliteConnection> OpenAsync(string path, string? key, CancellationToken ct, bool finished = false)
    {
        var connection = new SqliteConnection(DbEncryption.KeyedConnectionString(path, key, b =>
        {
            b.Mode = finished ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite;
            b.DataSource += finished ? DbEncryption.Immutable : "";
            b.Pooling = false;
        }));
        try
        {
            await connection.OpenAsync(ct);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    internal static async Task<bool> HasAsync(SqliteConnection connection, string table, string column, CancellationToken ct)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM pragma_table_info($table) WHERE name = $column";
        command.Parameters.AddWithValue("$table", table);
        command.Parameters.AddWithValue("$column", column);
        return Convert.ToInt64(await command.ExecuteScalarAsync(ct)) > 0;
    }
}
