namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;

/// <summary>The governance database engines (PERS-16): bool and timestamp columns are typed differently on each.</summary>
internal enum SqlDialect
{
    PostgreSql,
    SqlServer
}

/// <summary>
/// PERS-16: one place that maps booleans and timestamps to and from the column types of each engine.
/// Both engines store booleans natively (BOOLEAN / BIT) and instants typed (TIMESTAMPTZ / DATETIMEOFFSET); instants go through
/// <see cref="UtcTimestamp"/> so they are always bound in UTC.
/// </summary>
internal static class DialectValueCodec
{
    internal static object Bool(SqlDialect dialect, bool value) => value;

    /// <summary>UTC-normalised timestamp parameter value; null becomes <see cref="DBNull"/>.</summary>
    internal static object Ts(SqlDialect dialect, DateTimeOffset? value) => UtcTimestamp.ToDb(value);

    internal static bool ReadBool(SqlDialect dialect, DbDataReader reader, int ordinal) =>
        reader.GetBoolean(ordinal);

    internal static DateTimeOffset? ReadTs(SqlDialect dialect, DbDataReader reader, int ordinal) => UtcTimestamp.ReadNullable(reader, ordinal);

    /// <summary>Reads a NOT NULL timestamp column.</summary>
    internal static DateTimeOffset ReadRequiredTs(SqlDialect dialect, DbDataReader reader, int ordinal) =>
        ReadTs(dialect, reader, ordinal) ?? throw new InvalidOperationException("A required timestamp column was NULL.");
}
