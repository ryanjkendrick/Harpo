using System.Text;

namespace Harpo.Import;

/// <summary>One record of a CSV file and the line it starts on (1-based; the header is line 1).</summary>
public sealed record CsvRecord(int Line, IReadOnlyList<string> Cells);

/// <summary>The file could not be read as CSV; the message says where.</summary>
public sealed class CsvFormatException(string message) : Exception(message);

/// <summary>
/// A small RFC 4180 reader: quoted fields, <c>""</c> inside quotes, line breaks
/// inside quoted fields, CRLF, LF or a lone CR between records, a UTF-8 byte
/// order mark at the start, and the delimiter (comma, semicolon or tab) taken
/// from the first line. Cells are returned exactly as written — never trimmed,
/// since a password may begin or end with a space. Blank lines are skipped.
/// </summary>
public static class CsvReader
{
    private static readonly char[] Candidates = [',', ';', '\t'];

    /// <param name="maxRecords">Stops with <see cref="CsvFormatException"/> at more, the header included, and so does <paramref name="maxCells"/> in one record.</param>
    public static List<CsvRecord> Read(string text, char? delimiter = null, int maxRecords = int.MaxValue, int maxCells = int.MaxValue)
    {
        if (text.Length > 0 && text[0] == '﻿')
        {
            text = text[1..];
        }
        var sep = delimiter ?? DetectDelimiter(text);
        var records = new List<CsvRecord>();
        var cells = new List<string>();
        var cell = new StringBuilder();
        var line = 1;
        var recordLine = 1;
        var i = 0;
        var atCellStart = true;

        void EndCell()
        {
            if (cells.Count == maxCells)
            {
                throw new CsvFormatException($"Line {recordLine} of that file has more than {maxCells} columns. It may not be a list of passwords.");
            }
            cells.Add(cell.ToString());
            cell.Clear();
            atCellStart = true;
        }

        void EndRecord()
        {
            EndCell();
            if (!(cells.Count == 1 && cells[0].Length == 0))
            {
                if (records.Count == maxRecords)
                {
                    throw new CsvFormatException($"That file has more than {maxRecords - 1} rows, the most that one import takes. Split it and import the parts.");
                }
                records.Add(new CsvRecord(recordLine, cells.ToArray()));
            }
            cells.Clear();
        }

        while (i < text.Length)
        {
            var c = text[i];
            if (atCellStart && c == '"')
            {
                // A quoted field: runs to the quote that is not doubled.
                var openedOn = line;
                i++;
                var closed = false;
                while (i < text.Length)
                {
                    var q = text[i];
                    if (q == '"')
                    {
                        if (i + 1 < text.Length && text[i + 1] == '"')
                        {
                            cell.Append('"');
                            i += 2;
                            continue;
                        }
                        i++;
                        closed = true;
                        break;
                    }
                    if (q == '\n' || (q == '\r' && (i + 1 >= text.Length || text[i + 1] != '\n')))
                    {
                        line++;
                    }
                    cell.Append(q);
                    i++;
                }
                if (!closed)
                {
                    throw new CsvFormatException(
                        $"The quoted value that starts on line {openedOn} is never closed. The file may be cut short, or may not be a CSV file.");
                }
                atCellStart = false;
                continue;
            }

            if (c == sep)
            {
                EndCell();
                i++;
                continue;
            }
            if (c == '\r' || c == '\n')
            {
                EndRecord();
                i += c == '\r' && i + 1 < text.Length && text[i + 1] == '\n' ? 2 : 1;
                line++;
                recordLine = line;
                continue;
            }
            // Anything else, a stray quote in an unquoted field or text after a
            // closing quote included, is taken literally (as spreadsheets do).
            cell.Append(c);
            atCellStart = false;
            i++;
        }
        if (cell.Length > 0 || cells.Count > 0 || !atCellStart)
        {
            EndRecord();
        }
        return records;
    }

    /// <summary>
    /// The delimiter used on the first line, outside quotes: whichever of comma,
    /// semicolon and tab occurs most (comma when none does, or on a tie).
    /// </summary>
    public static char DetectDelimiter(string text)
    {
        var counts = new int[Candidates.Length];
        var inQuotes = false;
        foreach (var c in text)
        {
            if (c == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }
            if (!inQuotes && (c == '\r' || c == '\n'))
            {
                break;
            }
            if (!inQuotes)
            {
                var index = Array.IndexOf(Candidates, c);
                if (index >= 0)
                {
                    counts[index]++;
                }
            }
        }
        var best = 0;
        for (var k = 1; k < counts.Length; k++)
        {
            if (counts[k] > counts[best])
            {
                best = k;
            }
        }
        return Candidates[best];
    }
}

/// <summary>
/// Writes RFC 4180 CSV (comma-separated, CRLF between records) that is safe to
/// open in a spreadsheet: a cell beginning with <c>=</c>, <c>+</c>, <c>-</c>,
/// <c>@</c>, a tab or a carriage return would be taken for a formula, so it is
/// prefixed with a single quote (and quoted). So is a cell that already starts
/// with a single quote, which makes the guard reversible: <see cref="CsvInjection.Undo"/>
/// takes exactly one quote off exactly those cells, and a value that began with
/// a quote of its own comes back with it.
/// </summary>
public static class CsvWriter
{
    public static void AppendRecord(StringBuilder output, IEnumerable<string> cells)
    {
        var first = true;
        foreach (var cell in cells)
        {
            if (!first)
            {
                output.Append(',');
            }
            first = false;
            output.Append(Escape(cell));
        }
        output.Append("\r\n");
    }

    public static string Escape(string cell)
    {
        var guarded = CsvInjection.NeedsGuard(cell);
        if (guarded)
        {
            cell = "'" + cell;
        }
        var quote = guarded
            || cell.IndexOfAny([',', '"', '\r', '\n', ';', '\t']) >= 0
            || (cell.Length > 0 && (char.IsWhiteSpace(cell[0]) || char.IsWhiteSpace(cell[^1])));
        return quote ? "\"" + cell.Replace("\"", "\"\"") + "\"" : cell;
    }

    /// <summary>The bytes of a CSV document: UTF-8 with a byte order mark, so Excel reads it as UTF-8.</summary>
    public static byte[] ToUtf8WithBom(string csv) =>
        [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(csv)];
}

/// <summary>Spreadsheet formula injection ("CSV injection") and its guard.</summary>
public static class CsvInjection
{
    private static bool IsTrigger(char c) => c is '=' or '+' or '-' or '@' or '\t' or '\r';

    /// <summary>
    /// True when the writer must put a quote in front: a formula, or a value
    /// that itself starts with a quote (otherwise "'=x" and "=x" would read
    /// back as the same thing).
    /// </summary>
    public static bool NeedsGuard(string cell) => cell.Length > 0 && (IsTrigger(cell[0]) || cell[0] == '\'');

    /// <summary>
    /// Removes the one quote <see cref="CsvWriter"/> put in front of a guarded
    /// cell, so a Harpo export read back in is exactly what was exported: a
    /// quote followed by a trigger character or by another quote. Only for
    /// files Harpo wrote — in another manager's file a leading quote is the
    /// value's own and must stay.
    /// </summary>
    public static string Undo(string cell) =>
        cell.Length > 1 && cell[0] == '\'' && (IsTrigger(cell[1]) || cell[1] == '\'') ? cell[1..] : cell;
}
