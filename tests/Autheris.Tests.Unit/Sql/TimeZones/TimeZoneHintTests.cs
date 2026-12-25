namespace Autheris.Tests.Unit.Sql.TimeZones;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.TimeZones;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;
using static Autheris.Tests.Unit.Sql.ClientListFixture;

/// <summary>Issue #2054: the hint of a refused <c>convert_timezone</c> names the call and the permitted form on every surface, and nothing of the statement.</summary>
public sealed class TimeZoneHintTests
{
    private const string Prefix = "convert_timezone call 2 of the statement: ";

    private static SqlErrorMapping Map(Exception ex)
    {
        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue(ex.ToString());
        return mapped;
    }

    [Fact]
    public void EveryRuleHasAHintThatFitsTheToolEnvelope()
    {
        var hints = Enum.GetValues<SqlTimeZoneRule>().Select(rule => Map(new SqlTimeZoneException(rule, 2)).Hint).ToList();

        hints.ShouldAllBe(h => h != null && h.StartsWith(Prefix, StringComparison.Ordinal) && h.Length <= McpToolError.MaxHintLength);
        hints.Distinct().Count().ShouldBe(hints.Count);
    }

    [Fact]
    public void TheHintsNameThePermittedForm()
    {
        Map(new SqlTimeZoneException(SqlTimeZoneRule.ValueWithoutZone, 2)).Hint!.ShouldContain("convert_timezone(from_zone, to_zone, value)");
        Map(new SqlTimeZoneException(SqlTimeZoneRule.ValueWithZone, 2)).Hint!.ShouldContain("convert_timezone(to_zone, value)");
        Map(new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneArgument)).Hint.ShouldBeNull();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    [Trait("Category", "Security")]
    public async Task ARefusedCallReachesEverySurfaceWithItsHintAndPositionOnly(string provider)
    {
        const string sql = "SELECT convert_timezone('UTC', 'Europe/Berlin', CAST('2024-01-01 00:00:00' AS timestamp)) AS a,\n  convert_timezone('Europe/Paris', status) AS secret_alias FROM orders";
        await using var f = await CreateAsync(provider: provider, timeZoneState: new Available());
        var refusal = await Should.ThrowAsync<SqlTimeZoneException>(() => f.Service.ValidateAsync(sql, User()));
        var mapped = Map(refusal);

        (mapped.Status, mapped.Code, mapped.Line, mapped.Column).ShouldBe((422, "SQL_TIMEZONE_ARGUMENT", 2, 3));
        mapped.Hint.ShouldBe(Prefix + "the value has no time zone. Name the zone it is stored in: convert_timezone(from_zone, to_zone, value).");

        Dictionary<string, object?>? rest = null;
        SqlErrorResponse.AddMappedExtensions(ref rest, mapped);
        rest!["hint"].ShouldBe(mapped.Hint);

        using var mcp = JsonDocument.Parse(McpToolError.Serialize(McpToolError.FromSql(refusal, mapped)));
        mcp.RootElement.GetProperty("error").GetProperty("hint").GetString().ShouldBe(mapped.Hint);

        var analysis = await new GovernedSqlCompileParityCheck(f.Service).CheckAsync(sql, User(), null, default);
        (analysis!.Code, analysis.Hint, analysis.Line).ShouldBe((mapped.Code, mapped.Hint, 2));

        foreach (string leak in new[] { "Paris", "Berlin", "status", "secret_alias", "orders" }) mapped.Hint!.ShouldNotContain(leak);
    }

    private sealed class Available : ITimeZoneConversionState
    {
        public bool IsAvailable(TargetSqlDialect dialect) => true;
    }
}
