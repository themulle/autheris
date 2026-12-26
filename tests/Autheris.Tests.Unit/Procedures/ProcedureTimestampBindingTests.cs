namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Data.Common;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Data.SqlClient;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>Npgsql writes a timestamp with a zone only with offset zero, so a procedure argument keeps its instant and loses its offset there.</summary>
public sealed class ProcedureTimestampBindingTests
{
    [Theory]
    [InlineData(DatabaseDialect.PostgreSql, 0)]
    [InlineData(DatabaseDialect.SqlServer, 2)]
    public void Timestamp_with_an_offset_is_bound_the_way_the_provider_accepts_it(DatabaseDialect dialect, int offsetHours)
    {
        var value = new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.FromHours(2));
        var definition = new ProcedureDefinition(
            "since", "s", "dbo.since", ProcedureMode.Read, null, [new ProcedureParameter("since", "datetimeoffset", typeof(DateTimeOffset), true)], [], default, null, [], [], 30);
        using DbCommand command = dialect == DatabaseDialect.PostgreSql ? new NpgsqlCommand() : new SqlCommand();

        ProcedureInvoker.BuildArguments(command, definition, new Dictionary<string, object?> { ["since"] = value }, new ProcedureSecurityContext("S-1", null), dialect, "@");

        var bound = command.Parameters[0].Value.ShouldBeOfType<DateTimeOffset>();
        bound.UtcDateTime.ShouldBe(value.UtcDateTime);
        bound.Offset.ShouldBe(TimeSpan.FromHours(offsetHours));
    }
}
