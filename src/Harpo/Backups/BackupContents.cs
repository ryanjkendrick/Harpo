using System.Globalization;
using Harpo.Data;
using Harpo.Security;
using Microsoft.Data.Sqlite;

namespace Harpo.Backups;

/// <summary>Why a backup could not be made or used, in words for the person who runs the site.</summary>
public sealed class BackupException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>What a backup was found to hold.</summary>
/// <param name="Values">How many encrypted values were looked at.</param>
/// <param name="Unreadable">How many of them no configured master key decrypts.</param>
public sealed record BackupContents(int Values, int Unreadable)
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

    /// <summary>Writes into the copy whose it is and when it was made.</summary>
    internal static async Task DescribeAsync(string path, string key, string siteId, DateTime madeAtUtc)
    {
        await using var connection = new SqliteConnection(
            DbEncryption.KeyedConnectionString(path, key, b => { b.Mode = SqliteOpenMode.ReadWrite; b.Pooling = false; }));
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText =
            $"""
            CREATE TABLE {InfoTable} (Name TEXT NOT NULL PRIMARY KEY, Value TEXT NOT NULL);
            INSERT INTO {InfoTable} VALUES ('site', $site), ('made-at', $madeAt);
            """;
        command.Parameters.AddWithValue("$site", siteId);
        command.Parameters.AddWithValue("$madeAt", madeAtUtc.ToString("O", CultureInfo.InvariantCulture));
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>
    /// Reads the whole file and decrypts every secret in it. Throws if the file is damaged, or if it
    /// belongs to another master key. Goes by the tables that are there: a backup made before an
    /// upgrade has the older ones.
    /// </summary>
    internal static async Task<BackupContents> CheckAsync(string path, string key, CryptoService crypto, CancellationToken ct)
    {
        try
        {
            await using var connection = new SqliteConnection(
                DbEncryption.KeyedConnectionString(path, key, b => { b.Mode = SqliteOpenMode.ReadOnly; b.Pooling = false; }));
            await connection.OpenAsync(ct);
            await using var command = connection.CreateCommand();

            // Every page carries a checksum under the key, which reading it checks too.
            command.CommandText = "PRAGMA integrity_check(1)";
            if (await command.ExecuteScalarAsync(ct) is not "ok")
            {
                throw new BackupException("The backup is damaged: SQLite's integrity check fails.");
            }

            if (await HasAsync(connection, "SiteSettings", "Value", ct))
            {
                command.CommandText = $"SELECT Value FROM SiteSettings WHERE Id = '{KeyRotation.CanaryId}'";
                if (await command.ExecuteScalarAsync(ct) is string canary && !crypto.TryDecrypt(canary, out _, out _))
                {
                    throw new BackupException("Harpo:MasterKey does not match the data in the backup.");
                }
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
                    if (!(column == "Notes" ? ProtectedNotes.TryRead(crypto, stored, out _) : crypto.TryDecrypt(stored, out _, out _)))
                    {
                        unreadable++;
                    }
                }
            }
            return new BackupContents(values, unreadable);
        }
        catch (SqliteException ex)
        {
            throw new BackupException($"The backup could not be read back ({ex.Message}).", ex);
        }
    }

    private static async Task<bool> HasAsync(SqliteConnection connection, string table, string column, CancellationToken ct)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM pragma_table_info($table) WHERE name = $column";
        command.Parameters.AddWithValue("$table", table);
        command.Parameters.AddWithValue("$column", column);
        return Convert.ToInt64(await command.ExecuteScalarAsync(ct)) > 0;
    }
}
