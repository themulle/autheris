namespace Autheris.Tests.Unit.Sql;

using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Security;
using Autheris.Tests.Unit.Sql.Policy;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>The Databricks binder renders the page offset as an integer literal (OFFSET needs a constant there); every other binder keeps a bound parameter.</summary>
public sealed class DatabricksPageOffsetInliningTests
{
    private static CompiledSql Compiled(TargetSqlDialect dialect, string sql, params BoundParameter[] parameters) =>
        new(sql, [.. parameters], dialect, SqlStatementClass.Select, [], "test");

    private static BoundParameter Bound(int ordinal, object? value, SqlParameterType type, ParameterOrigin origin) =>
        new($":p{ordinal}", $"p{ordinal}", ordinal, value, type, origin);

    private static DbCommand Command() => new RecordingDbConnection().CreateCommand();

    private static DbCommand BindDatabricks(CompiledSql compiled)
    {
        var command = Command();
        new DatabricksCompiledSqlBinder().Bind(command, compiled, new Dictionary<string, object?>());
        return command;
    }

    [Theory]
    [InlineData("en-US")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    [Trait("Category", "Security")]
    public void DatabricksBinder_InlinesPageOffset_AsInvariantInteger(string culture)
    {
        var previous = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(culture);
        try
        {
            var compiled = Compiled(TargetSqlDialect.Databricks, "SELECT id FROM t WHERE a = :p1 ORDER BY id LIMIT 501 OFFSET :p2",
                Bound(1, 7, SqlParameterType.Int32, ParameterOrigin.QueryLiteral),
                Bound(2, 1234567L, SqlParameterType.Int64, ParameterOrigin.PageOffset));

            var command = BindDatabricks(compiled);

            command.CommandText.ShouldBe("SELECT id FROM t WHERE a = :p1 ORDER BY id LIMIT 501 OFFSET 1234567");
            command.Parameters.Cast<DbParameter>().Select(p => p.ParameterName).ShouldBe(["p1"]);
            compiled.Sql.ShouldContain(":p2");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DatabricksBinder_FirstPageOffsetZero_InlinesZero()
    {
        var compiled = Compiled(TargetSqlDialect.Databricks, "SELECT id FROM t ORDER BY id LIMIT 501 OFFSET :p1",
            Bound(1, 0L, SqlParameterType.Int64, ParameterOrigin.PageOffset));

        var command = BindDatabricks(compiled);

        command.CommandText.ShouldEndWith("OFFSET 0");
        command.Parameters.Count.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DatabricksBinder_MarkerPrefixOfLongerMarker_OnlyExactMarkerReplaced()
    {
        var compiled = Compiled(TargetSqlDialect.Databricks, "SELECT id FROM t WHERE a = :p10 LIMIT 5 OFFSET :p1",
            Bound(1, 9L, SqlParameterType.Int64, ParameterOrigin.PageOffset),
            Bound(10, 3, SqlParameterType.Int32, ParameterOrigin.QueryLiteral));

        BindDatabricks(compiled).CommandText.ShouldBe("SELECT id FROM t WHERE a = :p10 LIMIT 5 OFFSET 9");
    }

    [Theory]
    [InlineData("SELECT id FROM t ORDER BY id LIMIT 5 OFFSET :p1 /* :p1 */")]
    [InlineData("SELECT id AS :p1 FROM t LIMIT 5 OFFSET :p1")]
    [InlineData("SELECT id FROM t LIMIT 5")]
    [Trait("Category", "Security")]
    public void DatabricksBinder_PageOffsetMarkerAmbiguous_FailsClosed(string sql)
    {
        var compiled = Compiled(TargetSqlDialect.Databricks, sql, Bound(1, 5L, SqlParameterType.Int64, ParameterOrigin.PageOffset));

        Should.Throw<SecurityException>(() => BindDatabricks(compiled));
    }

    [Theory]
    [InlineData("5")]
    [InlineData(-1L)]
    [InlineData(-1)]
    [InlineData(5.5d)]
    [Trait("Category", "Security")]
    public void DatabricksBinder_NonIntegerPageOffset_FailsClosed(object value)
    {
        var compiled = Compiled(TargetSqlDialect.Databricks, "SELECT id FROM t LIMIT 5 OFFSET :p1",
            Bound(1, value, SqlParameterType.Int64, ParameterOrigin.PageOffset));

        Should.Throw<SecurityException>(() => BindDatabricks(compiled));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DatabricksBinder_NullPageOffset_FailsClosed()
    {
        var compiled = Compiled(TargetSqlDialect.Databricks, "SELECT id FROM t LIMIT 5 OFFSET :p1",
            Bound(1, null, SqlParameterType.Int64, ParameterOrigin.PageOffset));

        Should.Throw<SecurityException>(() => BindDatabricks(compiled));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void NonDatabricksBinders_KeepBoundPageOffset()
    {
        var compiled = Compiled(TargetSqlDialect.PostgreSql, "SELECT id FROM t ORDER BY id LIMIT 501 OFFSET :p1",
            Bound(1, 250L, SqlParameterType.Int64, ParameterOrigin.PageOffset));
        var command = Command();

        CompiledSqlBinders.For(TargetSqlDialect.PostgreSql).Bind(command, compiled, new Dictionary<string, object?>());

        command.CommandText.ShouldBe(compiled.Sql);
        command.Parameters.Count.ShouldBe(1);
    }
}
