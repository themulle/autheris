namespace Autheris.Tests.Unit.Sql.Functions;

using Autheris.Application.Sql.Errors;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Functions;
using Xunit;

/// <summary>The permitted form a refusal names: from a closed table, per dialect, and only when it is permitted there itself.</summary>
public sealed class SqlFunctionAlternativesTests
{
    private static string? For(string name, TargetSqlDialect dialect, bool timeZones = true) =>
        SqlFunctionAlternatives.For(name, dialect, SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.Build(dialect, null)), timeZones);

    [Fact]
    public void DateDiff_NamesTheDialectForm()
    {
        For("date_diff", TargetSqlDialect.SqlServer).ShouldNotBeNull().ShouldStartWith("datediff(day, start_date, end_date)");
        For("date_diff", TargetSqlDialect.Databricks).ShouldNotBeNull().ShouldStartWith("datediff(end_date, start_date)");
        For("date_diff", TargetSqlDialect.PostgreSql).ShouldBeNull();
    }

    [Fact]
    public void DayOfWeekAndWeek_NameExtract_ExceptWhereTheFieldIsUnsupported()
    {
        For("day_of_week", TargetSqlDialect.SqlServer).ShouldNotBeNull().ShouldStartWith("EXTRACT(DAY_OF_WEEK FROM x)");
        For("day_of_week", TargetSqlDialect.Oracle).ShouldBeNull();
        For("week", TargetSqlDialect.SqlServer).ShouldNotBeNull().ShouldStartWith("EXTRACT(WEEK FROM x)");
        For("format", TargetSqlDialect.SqlServer).ShouldNotBeNull().ShouldStartWith("datename(month, x)");
        For("eomonth", TargetSqlDialect.Databricks).ShouldBe("last_day(x)");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TimeZoneFunctions_NameConvertTimezone_OnlyWhereItRuns()
    {
        For("with_timezone", TargetSqlDialect.SqlServer).ShouldNotBeNull().ShouldStartWith("convert_timezone('UTC', 'Europe/Berlin', x)");
        For("with_timezone", TargetSqlDialect.SqlServer, timeZones: false).ShouldBeNull();
        For("with_timezone", TargetSqlDialect.Databricks).ShouldBeNull();
        For("at_timezone", TargetSqlDialect.Oracle).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UnknownOrEmptyName_OrAlternativeNotPermitted_HasNone()
    {
        For("pg_sleep", TargetSqlDialect.PostgreSql).ShouldBeNull();
        For("", TargetSqlDialect.SqlServer).ShouldBeNull();
        SqlFunctionAlternatives.For("date_diff", TargetSqlDialect.SqlServer, new System.Collections.Generic.HashSet<string>(), true).ShouldBeNull();
        SqlFunctionAlternatives.For("DATE_DIFF", TargetSqlDialect.SqlServer, SqlFunctionAllowlists.Build(TargetSqlDialect.SqlServer, null), true).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Hint_NamesAlternativeAndShowFunctions_FederatedNamesNoDialect()
    {
        SqlCompilerErrorMapper.TryMap(new FunctionNotPermittedException("date_diff", 1, 8) { Alternative = For("date_diff", TargetSqlDialect.SqlServer) }, out var withAlternative)
            .ShouldBeTrue();
        withAlternative.Hint.ShouldBe(
            "The function 'date_diff' is not permitted for this data source. Use datediff(day, start_date, end_date) (unit first: year, quarter, month, week, day, hour, minute, second) instead; SHOW FUNCTIONS FROM <source> lists the permitted functions.");

        SqlCompilerErrorMapper.TryMap(
            new FunctionNotPermittedException("datediff", 1, 8, FunctionNotPermittedException.FederatedReason) { Alternative = "datediff(day, a, b)" }, out var federated)
            .ShouldBeTrue();
        federated.Reason.ShouldBe(FunctionNotPermittedException.FederatedReason);
        federated.Hint.ShouldNotBeNull().ShouldContain("single data source");
        federated.Hint.ShouldNotContain("datediff(day");
        federated.Hint.Length.ShouldBeLessThanOrEqualTo(Autheris.Application.Mcp.Services.McpToolError.MaxHintLength);
        withAlternative.Hint!.Length.ShouldBeLessThanOrEqualTo(Autheris.Application.Mcp.Services.McpToolError.MaxHintLength);
    }
}
