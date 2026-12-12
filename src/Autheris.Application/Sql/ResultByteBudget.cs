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

        var buffer = ArrayPool<char>.Shared.Rent(ChunkChars);
        try
        {
            var sb = new StringBuilder();
            while (sb.Length <= limitChars)
            {
                int want = (int)Math.Min(ChunkChars, limitChars - sb.Length + 1);
                long read = reader.GetChars(ordinal, sb.Length, buffer, 0, want);
                if (read <= 0)
                {
                    break;
                }

                sb.Append(buffer, 0, (int)read);
            }

            if (sb.Length > limitChars)
            {
                throw CreateExceededException(AddSaturating(totalBytes, sb.Length * 2L));
            }

            totalBytes += sb.Length * 2L;
            return sb.ToString();
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Reads one cell against <see cref="MaxValueBytes"/> only (no total). Text (UTF-16 bytes, two per char) and binary cells are
    /// read in chunks through <see cref="DbDataReader.GetChars"/> / <see cref="DbDataReader.GetBytes"/> and fail as soon as the value
    /// passes the limit, so the reader never copies more than the limit. A reader that does not stream a cell (it throws
    /// <see cref="NotSupportedException"/> or answers no data) is read whole and then checked.
    /// </summary>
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
            return TryReadChunkedChars(reader, ordinal) ?? CheckWhole(reader.GetValue(ordinal));
        }

        if (type == typeof(byte[]))
        {
            return TryReadChunkedBytes(reader, ordinal) ?? CheckWhole(reader.GetValue(ordinal));
        }

        return CheckWhole(reader.GetValue(ordinal));
    }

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

    private string? TryReadChunkedChars(DbDataReader reader, int ordinal)
    {
        long limitChars = MaxValueBytes / 2;
        var buffer = ArrayPool<char>.Shared.Rent(ChunkChars * 8);
        try
        {
            StringBuilder? sb = null;
            long offset = 0;
            while (true)
            {
                long read;
                try
                {
                    read = reader.GetChars(ordinal, offset, buffer, 0, buffer.Length);
                }
                catch (Exception ex) when (offset == 0 && ex is NotSupportedException or NotImplementedException or InvalidCastException)
                {
                    return null;
                }

                if (read <= 0)
                {
                    break;
                }

                offset += read;
                if (offset > limitChars)
                {
                    throw CreateExceededException(offset * 2L);
                }

                (sb ??= new StringBuilder()).Append(buffer, 0, (int)read);
            }

            // No data: an empty value, or a reader that does not stream cells (read whole by the caller).
            return sb?.ToString();
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    private byte[]? TryReadChunkedBytes(DbDataReader reader, int ordinal)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(ChunkChars * 16);
        try
        {
            using var stream = new System.IO.MemoryStream();
            long offset = 0;
            while (true)
            {
                long read;
                try
                {
                    read = reader.GetBytes(ordinal, offset, buffer, 0, buffer.Length);
                }
                catch (Exception ex) when (offset == 0 && ex is NotSupportedException or NotImplementedException or InvalidCastException)
                {
                    return null;
                }

                if (read <= 0)
                {
                    break;
                }

                offset += read;
                if (offset > MaxValueBytes)
                {
                    throw CreateExceededException(offset);
                }

                stream.Write(buffer, 0, (int)read);
            }

            return offset == 0 ? null : stream.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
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
