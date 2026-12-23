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

/// <summary>Shared semantic models and plans of the time and cumulative correctness tests.</summary>
internal static class SemanticTimeTestModels
{
    internal static readonly DbtSemanticModel Orders = new(
        "orders", "Orders", "erp.dbo.orders",
        Entities: [new DbtEntity("order_id", "primary")],
        Measures:
        [
            new DbtMeasure("revenue", "sum", "amount", null),
            new DbtMeasure("shipped_revenue", "sum", "amount", null, AggTimeDimension: "shipped_at"),
            new DbtMeasure("active_users", "count_distinct", "user_id", null),
            new DbtMeasure("order_count", "count", "1", null)
        ],
        Dimensions:
        [
            new DbtDimension("region", "categorical", null),
            new DbtDimension("ordered_at", "time", null, TimeGranularity: "day"),
            new DbtDimension("shipped_at", "time", null, TimeGranularity: "day")
        ],
        DefaultAggTimeDimension: "ordered_at");

    internal static DbtMetric Simple(string name, string measure) =>
        new(name, "simple", null, null, null, null, [], [measure], new Dictionary<string, string>());

    internal static DbtMetric Cumulative(string name, string measure, string? window = null, string? grainToDate = null) =>
        new(name, "cumulative", null, null, null, null, [], [measure], new Dictionary<string, string>())
        {
            CumulativeWindow = window,
            CumulativeGrainToDate = grainToDate
        };

    internal static SemanticMetricEvaluationPlan PlanFor(params DbtMetric[] metrics) =>
        SemanticMetricUnitPlanner.Plan(metrics, [Orders], metrics.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase));

    internal static TableMetadata Table()
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier("erp", "dbo", "orders"),
            Table = new Table { Id = id, SourceType = "PostgreSQL", SourceName = "erp", SchemaName = "dbo", TableName = "orders", DataSourceType = DataSourceType.Sql, IsActive = true },
            Columns = new[] { "order_id", "amount", "region", "ordered_at", "shipped_at", "user_id" }
                .Select(c => new TableColumn { TableId = id, ColumnName = c, DataType = "varchar" }).ToList()
        };
    }
}
