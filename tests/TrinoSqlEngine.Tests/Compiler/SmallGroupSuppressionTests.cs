namespace TrinoSqlEngine.Tests.Compiler;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security;
using System.Threading;
using DuckDB.NET.Data;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Small groups of a grouped read of a metric view, run in DuckDB: EU has 10 rows, US and CH 7 each, IT 8 and DE 3; the minimum is 5. With DE in the
/// request the smallest of the others is withheld too: CH, which comes before US of the same size.
/// </summary>
[Trait("Category", "Security")]
public sealed class SmallGroupSuppressionTests
{
    private static readonly TableIdentity View = new("analytics", "sales_mv");

    private static CompileRequest Request(long minimum = 5)
    {
        return new CompileRequest
        {
            TargetDialect = TargetSqlDialect.Databricks,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowExperimentalDialect = true,
            AllowedFunctions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "measure", "lag", "count", "row_number" },
            EnforcedMaxRows = 1000,
            SmallGroups = new SmallGroupSuppression("n", minimum),
            Policy = new GovernancePolicy
            {
                RowFilters = new DictPolicyProvider { NoPolicy = { View } },
                Masks = new DictMaskProvider(),
                Catalog = new InMemoryTableCatalog(
                    [new TableCatalogEntry(View, [new CatalogColumn("region", "string"), new CatalogColumn("revenue", "integer"), new CatalogColumn("row_count", "integer")], ImmutableArray<string>.Empty, 1, default, IsMetricView: true)],
                    "analytics")
            }
        };
    }

    /// <summary>The statement with its bound values written out.</summary>
    private static string Compile(string sql, CompileRequest request)
    {
        var compiled = new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);
        return compiled.Parameters.OrderByDescending(static p => p.Marker.Length).ThenByDescending(static p => p.Marker, StringComparer.Ordinal)
            .Aggregate(compiled.Sql, static (text, p) => text.Replace(p.Marker, p.Value is string value ? $"'{value}'" : Convert.ToString(p.Value, System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal));
    }

    private static List<string> Run(string sql, long minimum = 5)
    {
        using var connection = new DuckDBConnection("Data Source=:memory:");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE SCHEMA analytics;
            CREATE MACRO measure(x) AS sum(x);
            CREATE TABLE analytics.sales_mv AS
            SELECT region, 10 AS revenue, 1 AS row_count FROM (VALUES ('EU', 10), ('US', 7), ('CH', 7), ('IT', 8), ('DE', 3)) t(region, c), range(c);
            """;
        command.ExecuteNonQuery();
        // A metric view exists in Databricks only; DuckDB reads the same statement with its own quotes.
        command.CommandText = Compile(sql, Request(minimum)).Replace('`', '"');
        using var reader = command.ExecuteReader();
        var rows = new List<string>();
        while (reader.Read())
        {
            rows.Add(Convert.ToString(reader.GetValue(0), System.Globalization.CultureInfo.InvariantCulture)!);
        }

        return rows;
    }

    private const string Columns = "SELECT region, MEASURE(revenue) AS total, MEASURE(row_count) AS n FROM analytics.sales_mv ";

    [Theory]
    [InlineData("GROUP BY region ORDER BY region", "EU,IT,US")]
    [InlineData("GROUP BY ALL ORDER BY region DESC", "US,IT,EU")]
    [InlineData("GROUP BY region ORDER BY total DESC", "EU,IT,US")]
    [InlineData("GROUP BY region ORDER BY 0 - total", "EU,IT,US")]
    [InlineData("GROUP BY region ORDER BY MEASURE(revenue) / 2, region", "US,IT,EU")]
    [InlineData("GROUP BY region ORDER BY 2 DESC LIMIT 1", "EU")]
    [InlineData("GROUP BY region ORDER BY region OFFSET 1 LIMIT 5", "IT,US")]
    // A condition on the groups does not hide the small one from the rule.
    [InlineData("GROUP BY region HAVING MEASURE(row_count) >= 5 ORDER BY region", "EU,IT,US")]
    [InlineData("GROUP BY region HAVING MEASURE(revenue) < 90 OR region = 'DE' ORDER BY region", "IT,US")]
    // No small group in the request: every group is shown.
    [InlineData("WHERE region <> 'DE' GROUP BY region ORDER BY region", "CH,EU,IT,US")]
    // One group beside the small one follows from the total, so none is shown.
    [InlineData("WHERE region IN ('EU', 'DE') GROUP BY region", "")]
    [InlineData("WHERE region = 'DE' GROUP BY region", "")]
    public void The_group_below_the_minimum_and_the_smallest_of_the_others_are_withheld(string tail, string expected) =>
        Assert.Equal(expected, string.Join(",", Run(Columns + tail)));

    [Fact]
    public void A_total_without_groups_stays_one_row() => Assert.Equal(["350"], Run("SELECT MEASURE(revenue) AS total, MEASURE(row_count) AS n FROM analytics.sales_mv"));

    [Fact]
    public void Distinct_rows_are_ordered_by_a_column_of_the_result() =>
        Assert.Equal(["EU", "IT", "US"], Run("SELECT DISTINCT region, MEASURE(row_count) AS n FROM analytics.sales_mv GROUP BY region ORDER BY region"));

    [Fact]
    public void The_limit_applies_after_the_groups_are_withheld_and_the_names_stay()
    {
        var sql = Compile("SELECT region, MEASURE(revenue), MEASURE(row_count) AS n FROM analytics.sales_mv GROUP BY region LIMIT 3", Request());

        Assert.EndsWith("LIMIT 3", sql.TrimEnd(), StringComparison.Ordinal);
        Assert.Contains("AS `region`", sql, StringComparison.Ordinal);
        Assert.Contains("AS `measure(revenue)`", sql, StringComparison.Ordinal);
        Assert.Contains("GROUP BY `region`", sql, StringComparison.Ordinal);
    }

    /// <summary>A window function is computed before the small groups are left out, so it would show them.</summary>
    [Theory]
    [InlineData("SELECT region, LAG(region) OVER (ORDER BY region) AS previous, MEASURE(row_count) AS n FROM analytics.sales_mv GROUP BY region")]
    [InlineData("SELECT region, COUNT(*) OVER () AS groups, MEASURE(row_count) AS n FROM analytics.sales_mv GROUP BY region")]
    [InlineData("SELECT region, MEASURE(row_count) AS n FROM analytics.sales_mv GROUP BY region ORDER BY ROW_NUMBER() OVER (ORDER BY region)")]
    public void A_window_function_over_the_groups_is_refused(string sql) => Assert.Throws<SecurityException>(() => Compile(sql, Request()));

    [Fact]
    public void A_statement_whose_group_size_is_unknown_is_refused()
    {
        Assert.Throws<SecurityException>(() => Compile("SELECT region FROM analytics.sales_mv GROUP BY region", Request()));
        Assert.Throws<SqlCompileConfigurationException>(() => Compile(Columns + "GROUP BY region", Request(minimum: 1)));
    }
}
