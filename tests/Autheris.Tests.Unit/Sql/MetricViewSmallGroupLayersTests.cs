namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Sql.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using DuckDB.NET.Data;
using Shouldly;
using Xunit;

/// <summary>
/// A statement on a metric view and the semantic layer withhold the same groups. The statement takes the whole way of a client (guard, rewriter,
/// compiler) and runs in DuckDB, where <c>MEASURE</c> is a sum and the array functions of Databricks have other names.
/// </summary>
[Trait("Category", "Security")]
public sealed class MetricViewSmallGroupLayersTests
{
    private static TableMetadata View() => new()
    {
        Identifier = new TableIdentifier("default", "analytics", "sales_mv"),
        MinGroupSize = 5,
        Table = new Table { SourceType = "Databricks", SourceName = string.Empty, SchemaName = "analytics", TableName = "sales_mv", ObjectKind = DiscoveryObjectKind.MetricView, MetricViewCountMeasure = "row_count", MinGroupSize = 5 },
        Columns =
        [
            new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new TableColumn { ColumnName = "target", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new TableColumn { ColumnName = "sold_on", DataType = "date", Role = MetricViewColumnRole.Dimension },
            new TableColumn { ColumnName = "revenue", DataType = "decimal(18,2)", Role = MetricViewColumnRole.Measure },
            new TableColumn { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
        ]
    };

    private static readonly string[] Regions = [.. Enumerable.Range(1, 30).Select(static i => $"r{i:00}")];

    /// <summary>region, target, day, number of rows</summary>
    private static readonly (string? Region, string? Target, DateOnly? Day, int Count)[] Routes =
    [
        ("b", "a", new DateOnly(2026, 1, 2), 9), ("a", "b", new DateOnly(2026, 1, 2), 9), ("Ä", null, new DateOnly(2025, 12, 31), 9),
        (null, "z", null, 9), ("a", "ab", new DateOnly(2026, 1, 3), 9), ("ab", "", new DateOnly(2026, 1, 1), 9), ("x", "y", new DateOnly(2026, 2, 1), 2)
    ];

    private static async Task<List<object?[]>> RunAsync(string sql, IEnumerable<(string? Region, string? Target, DateOnly? Day, int Count)> data)
    {
        static string Text(string? value) => value is null ? "NULL" : $"'{value}'";
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("Databricks", sql, table: View());
        var text = compiled.Parameters.OrderByDescending(static p => p.Marker.Length).ThenByDescending(static p => p.Marker, StringComparer.Ordinal)
            .Aggregate(compiled.Sql, static (t, p) => t.Replace(p.Marker, p.Value is string value ? $"'{value}'" : Convert.ToString(p.Value, CultureInfo.InvariantCulture), StringComparison.Ordinal))
            .Replace('`', '"').Replace("ARRAY_JOIN(", "array_to_string(", StringComparison.Ordinal).Replace("SORT_ARRAY(", "list_sort(", StringComparison.Ordinal)
            .Replace("(ARRAY(", "(list_value(", StringComparison.Ordinal);
        using var connection = new DuckDBConnection("Data Source=:memory:");
        connection.Open();
        using var command = connection.CreateCommand();
        var values = string.Join(", ", data.Select(d => $"({Text(d.Region)}, {Text(d.Target)}, CAST({Text(d.Day?.ToString("O", CultureInfo.InvariantCulture))} AS DATE), {d.Count})"));
        command.CommandText = $"""
            CREATE SCHEMA analytics;
            CREATE MACRO measure(x) AS sum(x);
            CREATE TABLE analytics.sales_mv AS SELECT region, target, sold_on, 10 AS revenue, 1 AS row_count FROM (VALUES {values}) t(region, target, sold_on, c), range(c);
            """;
        command.ExecuteNonQuery();
        command.CommandText = text;
        using var reader = command.ExecuteReader();
        var rows = new List<object?[]>();
        while (reader.Read())
        {
            rows.Add([.. Enumerable.Range(0, reader.FieldCount).Select(i => reader.IsDBNull(i) ? null : reader.GetValue(i))]);
        }

        return rows;
    }

    private static List<string> WithheldBySemanticLayer(IEnumerable<Dictionary<string, object?>> groups, Func<Dictionary<string, object?>, int> count)
    {
        var all = groups.ToList();
        var small = all.Where(g => count(g) < 5).ToList();
        var surviving = all.Except(small).ToList();
        SmallGroupRule.ApplyComplementarySuppression(surviving, small, g => count(g), static g => g);
        return [.. small.Select(static g => string.Join("|", g.Values)).Order(StringComparer.Ordinal)];
    }

    [Theory]
    [InlineData("ORDER BY region")]
    [InlineData("ORDER BY region DESC")]
    [InlineData("ORDER BY total DESC, region")]
    public async Task OneSmallGroup_WithholdsOneOfManyEqualGroups(string order)
    {
        var data = Regions.Select(static r => ((string?)r, (string?)null, (DateOnly?)null, 24)).Append(("today", null, null, 3)).ToList();

        var shown = (await RunAsync("SELECT region, MEASURE(revenue) AS total FROM analytics.sales_mv GROUP BY region " + order, data)).Select(static r => (string)r[0]!).ToList();

        shown.Count.ShouldBe(29);
        Regions.Append("today").Except(shown).Order(StringComparer.Ordinal).ShouldBe(
            WithheldBySemanticLayer(data.Select(static d => new Dictionary<string, object?> { ["region"] = d.Item1 }), g => Equals(g["region"], "today") ? 3 : 24));
    }

    /// <summary>Values that are missing, swapped between two columns, a prefix of each other, not ASCII or dates: both layers put them in one order.</summary>
    [Theory]
    [InlineData("region, target, sold_on", "region, target, sold_on")]
    [InlineData("sold_on, target, region", "target, sold_on, region")]
    [InlineData("region, target", "target, region")]
    [InlineData("target, region", "region, target")]
    public async Task TheSameGroupIsWithheldInBothLayers(string select, string groupBy)
    {
        var names = select.Split(", ");
        static object? Of((string? Region, string? Target, DateOnly? Day, int Count) route, string name) => name switch { "region" => route.Region, "target" => route.Target, _ => route.Day };
        var all = Routes.Select(r => string.Join("|", names.Select(n => Of(r, n)))).ToList();

        var shown = (await RunAsync($"SELECT {select}, MEASURE(revenue) AS total FROM analytics.sales_mv GROUP BY {groupBy}", Routes))
            .Select(r => string.Join("|", r.Take(names.Length))).ToList();

        shown.Count.ShouldBe(5);
        all.Except(shown).Order(StringComparer.Ordinal).ShouldBe(WithheldBySemanticLayer(
            Routes.Select(r => names.ToDictionary(static n => n, n => Of(r, n))), static g => Equals(g["region"], "x") ? 2 : 9));
    }

    [Theory]
    [InlineData("SELECT region, LAG(region) OVER (ORDER BY region) AS previous FROM analytics.sales_mv GROUP BY region")]
    [InlineData("SELECT region, COUNT(*) OVER () AS groups FROM analytics.sales_mv GROUP BY region")]
    [InlineData("SELECT region, CASE WHEN ROW_NUMBER() OVER (ORDER BY region) = 1 THEN 1 ELSE 0 END AS first FROM analytics.sales_mv GROUP BY ALL")]
    public async Task AWindowFunction_IsRefusedWithAMessage(string sql)
    {
        var refusal = await Should.ThrowAsync<Exception>(() => GovernedSqlExecutorX1Tests.CompileAsync("Databricks", sql, table: View()));

        refusal.Message.ShouldBe(MetricViewStatementGuard.WindowRefusalMessage);
    }
}
