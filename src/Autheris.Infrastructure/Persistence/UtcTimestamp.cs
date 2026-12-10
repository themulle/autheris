namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Globalization;

/// <summary>
/// The one place that turns instants into governance database values (DB-11).
/// <para>
/// Instant columns are typed (<c>TIMESTAMPTZ</c> on PostgreSQL, <c>DATETIMEOFFSET</c> on SQL Server) and are bound as UTC
/// <see cref="DateTimeOffset"/> values: Npgsql rejects a non-zero offset for <c>TIMESTAMPTZ</c>, and SQL Server keeps the offset it is
/// given, so every writer normalises to UTC here.
/// </para>
/// <para>
/// A few columns stay text because their exact string is part of a hash or signature input (the audit <c>occurred_at</c> and the purge
/// checkpoint instants). Those values, and the parameters compared against them, use <see cref="ToText"/>: UTC ISO-8601 round-trip
/// format, so the lexicographic comparison in SQL matches the instant comparison and the hash input is the stored string.
/// </para>
/// </summary>
internal static class UtcTimestamp
{
    /// <summary>The value bound to a typed instant parameter: the same instant with offset zero.</summary>
    internal static DateTimeOffset ToDb(DateTimeOffset value) => value.ToUniversalTime();

    /// <summary>The value bound to a nullable typed instant parameter; null becomes <see cref="DBNull"/>.</summary>
    internal static object ToDb(DateTimeOffset? value) => value.HasValue ? value.Value.ToUniversalTime() : DBNull.Value;

    /// <summary>The current instant of <paramref name="clock"/> (the system clock when null), normalised to UTC.</summary>
    internal static DateTimeOffset Now(TimeProvider? clock = null) => (clock ?? TimeProvider.System).GetUtcNow().ToUniversalTime();

    /// <summary>The text form of an instant for the hashed/signed text columns: UTC, ISO-8601 round-trip format, invariant culture.</summary>
    internal static string ToText(DateTimeOffset value) => value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    /// <summary>Parses a value written by <see cref="ToText"/> (or any ISO-8601 instant) into a UTC instant.</summary>
    internal static DateTimeOffset ParseText(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    /// <summary>Reads a NOT NULL typed instant column as a UTC instant.</summary>
    internal static DateTimeOffset Read(DbDataReader reader, int ordinal) => reader.GetFieldValue<DateTimeOffset>(ordinal).ToUniversalTime();

    /// <summary>Reads a nullable typed instant column as a UTC instant.</summary>
    internal static DateTimeOffset? ReadNullable(DbDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetFieldValue<DateTimeOffset>(ordinal).ToUniversalTime();

    /// <summary>
    /// Converts a scalar returned by a provider for a typed instant column (<see cref="DateTimeOffset"/>, or <see cref="DateTime"/> with
    /// UTC kind from Npgsql's untyped getters) into a UTC instant; null and <see cref="DBNull"/> become null.
    /// </summary>
    internal static DateTimeOffset? FromScalar(object? raw) => raw switch
    {
        null or DBNull => null,
        DateTimeOffset dto => dto.ToUniversalTime(),
        DateTime dt => new DateTimeOffset(DateTime.SpecifyKind(dt, dt.Kind == DateTimeKind.Unspecified ? DateTimeKind.Utc : dt.Kind)).ToUniversalTime(),
        string s => ParseText(s),
        _ => throw new InvalidCastException("A timestamp column returned an unsupported value type.")
    };
}
