using System.Data;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Npgsql;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// The governance stores bind every instant in UTC (Npgsql rejects other offsets for TIMESTAMPTZ, SQL Server would keep them), and the
/// remaining hashed text timestamps use one UTC ISO-8601 format.
/// </summary>
public sealed class UtcTimestampTests
{
    private static readonly DateTimeOffset Local = new DateTimeOffset(2026, 12, 10, 14, 30, 15, TimeSpan.FromHours(5)).AddTicks(1234567);

    [Fact]
    [Trait("Category", "Security")]
    public void ToDb_normalises_any_offset_to_utc_without_moving_the_instant()
    {
        var value = UtcTimestamp.ToDb(Local);

        value.Offset.ShouldBe(TimeSpan.Zero);
        value.UtcTicks.ShouldBe(Local.UtcTicks);
        UtcTimestamp.ToDb((DateTimeOffset?)null).ShouldBe(DBNull.Value);
        ((DateTimeOffset)UtcTimestamp.ToDb((DateTimeOffset?)Local)).Offset.ShouldBe(TimeSpan.Zero);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ToText_is_utc_round_trip_format_and_sorts_like_the_instant()
    {
        UtcTimestamp.ToText(Local).ShouldBe("2026-12-10T09:30:15.1234567+00:00");

        // A later instant written with a smaller offset still sorts after an earlier one: the text comparison matches the instant order.
        var earlier = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.FromHours(2));
        var later = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
        string.CompareOrdinal(UtcTimestamp.ToText(earlier), UtcTimestamp.ToText(later)).ShouldBeLessThan(0);
        UtcTimestamp.ParseText(UtcTimestamp.ToText(Local)).ShouldBe(Local);
        UtcTimestamp.ParseText(UtcTimestamp.ToText(Local)).Offset.ShouldBe(TimeSpan.Zero);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AddBound_binds_instants_in_utc_on_both_engines()
    {
        using var pg = new NpgsqlCommand();
        using var ss = new SqlCommand();

        pg.AddBound("@at", Local).Value.ShouldBeOfType<DateTimeOffset>().Offset.ShouldBe(TimeSpan.Zero);
        ss.AddBound("@at", Local).Value.ShouldBeOfType<DateTimeOffset>().Offset.ShouldBe(TimeSpan.Zero);
        ((DateTimeOffset)pg.AddBound("@at2", Local).Value!).UtcTicks.ShouldBe(Local.UtcTicks);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AddBoundTimestamp_binds_a_typed_utc_instant_or_null()
    {
        using var pg = new NpgsqlCommand();

        var bound = pg.AddBoundTimestamp("@at", Local);
        bound.DbType.ShouldBe(DbType.DateTimeOffset);
        ((DateTimeOffset)bound.Value!).Offset.ShouldBe(TimeSpan.Zero);
        pg.AddBoundTimestamp("@none", null).Value.ShouldBe(DBNull.Value);
    }

    [Fact]
    public void FromScalar_maps_provider_values_to_utc_instants()
    {
        UtcTimestamp.FromScalar(null).ShouldBeNull();
        UtcTimestamp.FromScalar(DBNull.Value).ShouldBeNull();
        UtcTimestamp.FromScalar(Local)!.Value.Offset.ShouldBe(TimeSpan.Zero);
        UtcTimestamp.FromScalar(new DateTime(2026, 12, 10, 9, 30, 0, DateTimeKind.Utc)).ShouldBe(new DateTimeOffset(2026, 12, 10, 9, 30, 0, TimeSpan.Zero));
        UtcTimestamp.FromScalar(new DateTime(2026, 12, 10, 9, 30, 0, DateTimeKind.Unspecified)).ShouldBe(new DateTimeOffset(2026, 12, 10, 9, 30, 0, TimeSpan.Zero));
        UtcTimestamp.FromScalar("2026-12-10T10:30:00+01:00").ShouldBe(new DateTimeOffset(2026, 12, 10, 9, 30, 0, TimeSpan.Zero));
        Should.Throw<InvalidCastException>(() => UtcTimestamp.FromScalar(42));
    }
}
