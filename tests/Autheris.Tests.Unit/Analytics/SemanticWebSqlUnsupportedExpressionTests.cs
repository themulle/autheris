namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Dbt;
using Shouldly;
using Xunit;

/// <summary>Semantic WebSQL refuses expressions its post-processor cannot compute.</summary>
public sealed class SemanticWebSqlUnsupportedExpressionTests
{
    private static readonly DbtSemanticModel Orders = SemanticTimeTestModels.Orders;

    private static DbtMetric Simple(string name, string measure) => SemanticTimeTestModels.Simple(name, measure);

    // ---- semantic WebSQL post-processor

    private static readonly DbtMetric TotalRevenue = Simple("total_revenue", "revenue");

    private static void ParseSemantic(string sql) =>
        SemanticWebSqlParser.Parse(
            new GovernedSqlQueryRequest(sql),
            new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [TotalRevenue.Name] = TotalRevenue },
            [Orders]);

    [Theory]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY 1")]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY upper(region)")]
    [InlineData("SELECT region, total_revenue, SUM(total_revenue) OVER (ORDER BY region) AS running FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue, LAG(total_revenue) OVER (ORDER BY region) AS prev FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue, MAX(total_revenue) OVER () AS top FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue AS r FROM semantic.metrics GROUP BY region HAVING total_revenue > 100")]
    [InlineData("SELECT region, upper(region) AS u, total_revenue FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, CAST(total_revenue AS VARCHAR) AS t FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY 2")]
    public void SemanticWebSql_ExpressionTheEvaluatorCannotCompute_IsRefusedWhenParsed(string sql)
    {
        Should.Throw<WebSqlPolicyException>(() => ParseSemantic(sql));
    }

    [Theory]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue, RANK() OVER (ORDER BY total_revenue DESC) AS r FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue, SUM(total_revenue) OVER () AS grand_total FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT region, total_revenue AS r FROM semantic.metrics GROUP BY region HAVING r > 100")]
    [InlineData("SELECT region, round(total_revenue / 2, 1) AS half FROM semantic.metrics GROUP BY region ORDER BY region")]
    public void SemanticWebSql_SupportedShapes_StillParse(string sql)
    {
        Should.NotThrow(() => ParseSemantic(sql));
    }
}
