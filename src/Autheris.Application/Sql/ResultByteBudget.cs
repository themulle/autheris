namespace Autheris.Application.Sql;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Data.Common;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Sql.Interfaces;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;

/// <summary>
/// #398 (I398-SC-04): a fixed byte budget for buffered SQL results (group keys of planned aggregations and buffered REST/statement rows).
/// When <paramref name="ChunkedStringRead"/> is true, strings are read in chunks through <see cref="DbDataReader.GetChars"/> so a
/// multi-gigabyte <c>nvarchar(max)</c> value is never buffered. Exceeding a budget throws <see cref="AggregationRowCapExceededException"/>
/// (when <paramref name="LimitKind"/> is null) or <see cref="SqlLimitExceededException"/> (when <paramref name="LimitKind"/> is specified).
/// Sizes count UTF-16 bytes (two per char) for strings, byte length for binary values, and fixed estimates for scalars/rows.
/// </summary>
/// <remarks>
/// <paramref name="ChunkedStringRead"/> false reads a string cell whole through <see cref="DbDataReader.GetString"/> and checks the budget afterwards.
/// A provider needs it when <c>GetChars</c> resolves the column origin and segfaults the process on an expression column
/// (for example <c>strftime</c>); such a provider has no (max) type and holds the value in memory already.
/// </remarks>
public sealed record ResultByteBudget(
    long MaxValueBytes,
    long MaxTotalBytes,
    bool ChunkedStringRead = true,
    SqlLimitKind? LimitKind = null,
    bool CountAllCellTypes = false)
{
    private const int ChunkChars = 1024;
    private const long RowBaseOverheadBytes = 64;
    private const long ColumnSlotOverheadBytes = 32;
    private const long ScalarEstimateBytes = 16;

    /// <summary>Default 64 MiB cap for buffered REST and statement query results.</summary>
    public const long DefaultBufferedResultMaxBytes = 64L * 1024 * 1024;

    /// <summary>16 KiB per group key and 32 MiB per result.</summary>
    public static ResultByteBudget GroupKeys { get; } = new(16 * 1024, 32L * 1024 * 1024);

    /// <summary>The same budgets for a provider whose <c>GetChars</c> is unsafe: the value is read whole, then counted.</summary>
    public static ResultByteBudget GroupKeysWholeValue { get; } = GroupKeys with { ChunkedStringRead = false };

    /// <summary>Default 64 MiB byte budget for buffered REST/statement results, failing with <see cref="SqlLimitKind.ResultBytes"/>.</summary>
    public static ResultByteBudget BufferedDefault { get; } = new(
        DefaultBufferedResultMaxBytes,
        DefaultBufferedResultMaxBytes,
        ChunkedStringRead: false,
        LimitKind: SqlLimitKind.ResultBytes,
        CountAllCellTypes: true);

    /// <summary>
    /// The per-value limit of the streaming WebSQL JSON path: the same 64 MiB per value and the same <see cref="SqlLimitKind.ResultBytes"/>
    /// failure as <see cref="BufferedDefault"/>; text and binary cells are read in chunks (see <see cref="ReadBoundedValue"/>).
    /// </summary>
    public static ResultByteBudget StreamingValueDefault { get; } = new(
        DefaultBufferedResultMaxBytes,
        long.MaxValue,
        ChunkedStringRead: true,
        LimitKind: SqlLimitKind.ResultBytes);

    /// <summary>Accounts for per-row and per-column dictionary overhead when <see cref="CountAllCellTypes"/> is enabled.</summary>
    internal void ChargeRowOverhead(int fieldCount, ref long totalBytes)
    {
        if (!CountAllCellTypes)
        {
            return;
        }

        long overhead = RowBaseOverheadBytes + Math.Max(0, fieldCount) * ColumnSlotOverheadBytes;
        ChargeBytes(overhead, ref totalBytes, checkMaxValue: false);
    }

    /// <summary>Accounts for an already-materialized cell value against the budget.</summary>
    internal object? AccountValue(object? value, ref long totalBytes)
    {
        if (value is null or DBNull)
        {
            return null;
        }

        if (!CountAllCellTypes)
        {
            return value;
        }

        long cellBytes = value switch
        {
            string s => s.Length * 2L,
            byte[] b => b.Length,
            _ => ScalarEstimateBytes
        };

        bool checkPerValue = value is string or byte[];
        ChargeBytes(cellBytes, ref totalBytes, checkMaxValue: checkPerValue);
        return value;
    }

    /// <summary>Verifies an already-constructed <see cref="GovernedSqlResult"/> fits within the byte budget.</summary>
    internal void EnsureWithinBudget(GovernedSqlResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        long totalBytes = 0;
        int columnCount = result.Columns.Count;
        foreach (var row in result.Rows)
        {
            ChargeRowOverhead(Math.Max(columnCount, row.Count), ref totalBytes);
            foreach (var value in row.Values)
            {
                AccountValue(value, ref totalBytes);
            }
        }
    }

    /// <summary>Reads one cell; string cells (and all cell types when <see cref="CountAllCellTypes"/> is true) are counted against the budget.</summary>
    public object? ReadValue(DbDataReader reader, int ordinal, ref long totalBytes)
    {
        ArgumentNullException.ThrowIfNull(reader);
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }

        if (reader.GetFieldType(ordinal) != typeof(string))
        {
            var raw = reader.GetValue(ordinal);
            return CountAllCellTypes ? AccountValue(raw, ref totalBytes) : raw;
        }

        long remainingTotal = Math.Max(0, MaxTotalBytes - totalBytes);
        long limitChars = Math.Min(MaxValueBytes, remainingTotal) / 2;
        if (!ChunkedStringRead)
        {
            var whole = reader.GetString(ordinal);
            long wholeBytes = whole.Length * 2L;
            if (whole.Length > limitChars)
            {
                throw CreateExceededException(AddSaturating(totalBytes, wholeBytes));
            }

            totalBytes += wholeBytes;
            return whole;
        }

        string text = ReadText(reader, ordinal, limitChars, totalBytes);
        totalBytes += text.Length * 2L;
        return text;
    }

    /// <summary>
    /// Reads one cell against <see cref="MaxValueBytes"/> only (no total). Text (UTF-16 bytes, two per char) and binary values are
    /// read through <see cref="DbDataReader.GetTextReader"/> / <see cref="DbDataReader.GetStream"/> and fail as soon as they pass the
    /// limit; a provider that streams them (Npgsql and SqlClient under <see cref="System.Data.CommandBehavior.SequentialAccess"/>) never
    /// hands out more than the limit. A column the provider cannot stream is read whole and then checked.
    /// </summary>
    /// <remarks>
    /// Neither a length query followed by a second read (refused under SequentialAccess) nor offset reads through GetChars/GetBytes
    /// (ODP.NET ignores the offset for a value repeated from the previous row) work for every provider; one stream per cell does.
    /// </remarks>
    public object? ReadBoundedValue(DbDataReader reader, int ordinal)
    {
        ArgumentNullException.ThrowIfNull(reader);
        if (reader.IsDBNull(ordinal))
        {
            return null;
        }

        var type = reader.GetFieldType(ordinal);
        if (type == typeof(string) && ChunkedStringRead)
        {
            return ReadText(reader, ordinal, MaxValueBytes / 2, 0);
        }

        if (type == typeof(byte[]))
        {
            return ReadBinary(reader, ordinal);
        }

        return CheckWhole(reader.GetValue(ordinal));
    }

    /// <summary>Reads a text cell of at most <paramref name="limitChars"/> chars through one text reader (whole when the provider cannot stream it).</summary>
    private string ReadText(DbDataReader reader, int ordinal, long limitChars, long totalBytes)
    {
        System.IO.TextReader? textReader;
        try
        {
            textReader = reader.GetTextReader(ordinal);
        }
        catch (Exception ex) when (IsUnsupportedStream(ex))
        {
            textReader = null;
        }

        if (textReader is null)
        {
            var whole = reader.GetString(ordinal);
            if (whole.Length > limitChars)
            {
                throw CreateExceededException(AddSaturating(totalBytes, whole.Length * 2L));
            }

            return whole;
        }

        using (textReader)
        {
            var buffer = ArrayPool<char>.Shared.Rent(ChunkChars * 8);
            try
            {
                // Small values (the common case) stay in the pooled buffer; only a value longer than the buffer uses a builder.
                StringBuilder? sb = null;
                int pending = 0;
                long total = 0;
                while (true)
                {
                    if (pending == buffer.Length)
                    {
                        (sb ??= new StringBuilder()).Append(buffer, 0, pending);
                        pending = 0;
                    }

                    int want = (int)Math.Min(buffer.Length - pending, limitChars - total + 1);
                    int read = textReader.Read(buffer, pending, want);
                    if (read <= 0)
                    {
                        break;
                    }

                    total += read;
                    pending += read;
                    if (total > limitChars)
                    {
                        throw CreateExceededException(AddSaturating(totalBytes, total * 2L));
                    }
                }

                if (sb is null)
                {
                    return new string(buffer, 0, pending);
                }

                return sb.Append(buffer, 0, pending).ToString();
            }
            finally
            {
                ArrayPool<char>.Shared.Return(buffer);
            }
        }
    }

    /// <summary>Reads a binary cell through one stream (whole when the provider cannot stream it) and fails past <see cref="MaxValueBytes"/>.</summary>
    private byte[] ReadBinary(DbDataReader reader, int ordinal)
    {
        System.IO.Stream? stream;
        try
        {
            // The base DbDataReader.GetStream copies through offset GetBytes calls, which ODP.NET answers from the start for a value
            // repeated from the previous row: it would never end. Only a provider's own stream is used.
            stream = HasOwnStream(reader) ? reader.GetStream(ordinal) : null;
        }
        catch (Exception ex) when (IsUnsupportedStream(ex))
        {
            stream = null;
        }

        if (stream is null)
        {
            return (byte[])CheckWhole(reader.GetValue(ordinal))!;
        }

        using (stream)
        {
            var buffer = ArrayPool<byte>.Shared.Rent(ChunkChars * 16);
            try
            {
                using var copy = new System.IO.MemoryStream();
                int read;
                while ((read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, MaxValueBytes - copy.Length + 1))) > 0)
                {
                    copy.Write(buffer, 0, read);
                    if (copy.Length > MaxValueBytes)
                    {
                        throw CreateExceededException(copy.Length);
                    }
                }

                return copy.ToArray();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Type, bool> OwnStreamByType = new();

    /// <summary>True when the reader type overrides <see cref="DbDataReader.GetStream"/> (a wrapper forwards it only to a reader that does).</summary>
    internal static bool HasOwnStream(DbDataReader reader) =>
        OwnStreamByType.GetOrAdd(
            reader.GetType(),
            static type => type.GetMethod(nameof(DbDataReader.GetStream), [typeof(int)])?.DeclaringType != typeof(DbDataReader));

    /// <summary>The provider cannot open a stream on this column (thrown before any data is read); the cell is then read whole.</summary>
    private static bool IsUnsupportedStream(Exception ex) =>
        ex is NotSupportedException or NotImplementedException or InvalidCastException;

    private object? CheckWhole(object? value)
    {
        long bytes = value switch
        {
            string s => s.Length * 2L,
            byte[] b => b.Length,
            _ => 0
        };

        if (bytes > MaxValueBytes)
        {
            throw CreateExceededException(bytes);
        }

        return value;
    }

    private void ChargeBytes(long bytes, ref long totalBytes, bool checkMaxValue)
    {
        if (bytes <= 0)
        {
            return;
        }

        long candidate = AddSaturating(totalBytes, bytes);
        if ((checkMaxValue && bytes > MaxValueBytes) || bytes > MaxTotalBytes - totalBytes)
        {
            throw CreateExceededException(candidate);
        }

        totalBytes = candidate;
    }

    private Exception CreateExceededException(long requestedBytes) =>
        LimitKind is { } kind
            ? new SqlLimitExceededException(kind, TargetSqlDialect.Ansi, requestedBytes, MaxTotalBytes)
            : new AggregationRowCapExceededException();

    private static long AddSaturating(long left, long right) =>
        left <= long.MaxValue - right ? left + right : long.MaxValue;
}
