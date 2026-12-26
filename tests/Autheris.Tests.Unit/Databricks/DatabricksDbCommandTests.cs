namespace Autheris.Tests.Unit.Databricks;

using System;
using System.Data;
using Autheris.Infrastructure.Databricks;
using Shouldly;
using Xunit;

public sealed class DatabricksDbCommandTests
{
    [Fact]
    public void ExecuteNonQuery_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteNonQuery());
    }

    [Fact]
    public void ExecuteScalar_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteScalar());
    }

    [Fact]
    public void ExecuteReader_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteReader(CommandBehavior.Default));
    }

    /// <summary>An instant is sent in UTC with its zone, so the time zone of the session does not move it; a local time has no zone.</summary>
    [Fact]
    public void Timestamp_parameters_name_the_zone_of_an_instant_only()
    {
        using var command = new DatabricksDbCommand();
        var instant = command.CreateParameter();
        (instant.ParameterName, instant.DbType, instant.Value) = ("p0", DbType.DateTimeOffset, new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.FromHours(2)));
        var local = command.CreateParameter();
        (local.ParameterName, local.DbType, local.Value) = ("p1", DbType.DateTime2, new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Unspecified));

        DatabricksDbCommand.Map(instant).ShouldBe(new DatabricksParameter("p0", "2026-07-01 10:00:00.000000+00:00", "TIMESTAMP"));
        DatabricksDbCommand.Map(local).ShouldBe(new DatabricksParameter("p1", "2026-07-01 12:00:00.000000", "TIMESTAMP"));
    }
}
