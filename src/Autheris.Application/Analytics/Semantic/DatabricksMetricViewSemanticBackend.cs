namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Semantic query backend that pushes measure evaluation down to Databricks Metric Views using <c>MEASURE()</c>
/// over <see cref="IGovernedSqlExecutionService"/>, preserving metric-view statement guards, minimum group size,
/// RLS, masking, and audit logging.
/// </summary>
public sealed class DatabricksMetricViewSemanticBackend : ISemanticQueryBackend
{
    private readonly IGovernedSqlExecutionService? _sqlService;

    public DatabricksMetricViewSemanticBackend(IGovernedSqlExecutionService? sqlService = null)
    {
        _sqlService = sqlService;
    }

    public string BackendName => SemanticBackendKind.DatabricksMetricView;

    public string EnforcementMode => SemanticEnforcementMode.Hybrid;

    public int Priority => 100;

    public bool CanHandle(SemanticQueryPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (_sqlService is null || plan.Joins.Count > 0)
        {
            return false;
        }

        if (!plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var table) ||
            table.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return false;
        }

        // Every required measure must map to a declared measure column on this metric view.
        foreach (var rm in plan.RequiredMeasures.Values)
        {
            var colName = ResolveMeasureColumnName(rm.Measure, table);
            var col = table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, colName, StringComparison.OrdinalIgnoreCase));
            if (col is null || col.Role != MetricViewColumnRole.Measure)
            {
                return false;
            }
        }

        return true;
    }

    public async Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        SemanticQueryPlan plan,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(plan);

        if (_sqlService is null)
        {
            throw new InvalidOperationException("Governed SQL execution service is required for Databricks metric view pushdown.");
        }

        var table = plan.ResolvedTables[plan.AnchorModel.Name];
        var sql = BuildMetricViewSql(plan, table);

        var mergedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (plan.Parameters is not null)
        {
            foreach (var (k, v) in plan.Parameters)
            {
                mergedParams[k] = v;
            }
        }

        if (plan.Where?.Parameters is not null)
        {
            foreach (var (k, v) in plan.Where.Parameters)
            {
                mergedParams[k] = v;
            }
        }

        var sqlRequest = new GovernedSqlQueryRequest(
            Sql: sql,
            Parameters: mergedParams.Count > 0 ? mergedParams : null,
            DataSourceName: table.Identifier.Domain,
            Transport: SqlTransports.WebSql,
            PlannedTableRead: true);

        var sqlResult = await _sqlService.ExecuteQueryBufferedAsync(sqlRequest, principal, tenantId, ct).ConfigureAwait(false);

        var groups = new List<AggregationGroupRow>(sqlResult.Rows.Count);
        foreach (var row in sqlResult.Rows)
        {
            var key = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var dim in plan.GroupByDimensions)
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                if (row.TryGetValue(dim, out var v) || row.TryGetValue(leaf, out v))
                {
                    key[dim] = v;
                }
            }

            var aggs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (measureName, _) in plan.RequiredMeasures)
            {
                if (row.TryGetValue(measureName, out var mv))
                {
                    aggs[measureName] = mv;
                }
            }

            groups.Add(new AggregationGroupRow(key, Count: 0, aggs));
        }

        int effectiveMinGroupSize = plan.MinGroupSizeOverride ?? 0;
        var metadata = new AggregationMetadata(
            MinimumGroupSize: effectiveMinGroupSize,
            Strategy: plan.SmallGroupStrategyOverride ?? SmallGroupStrategy.Suppress,
            Suppressed: false,
            SuppressedGroupsCount: 0,
            SuppressedRowsCount: 0,
            MergedIntoOther: false,
            Truncated: false,
            MinimumGroupSizeSource: MinGroupSizeSource.Catalog);

        return new SemanticBackendResult(groups, Totals: null, metadata, BackendName, EnforcementMode);
    }

    internal static string BuildMetricViewSql(SemanticQueryPlan plan, TableMetadata table)
    {
        var sb = new StringBuilder();
        sb.Append("SELECT ");

        var selectParts = new List<string>();
        var groupByCols = new List<string>();

        foreach (var dim in plan.GroupByDimensions)
        {
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(plan.AnchorModel, leaf);
            var quotedCol = SemanticSqlColumnQualifier.FormatColumnExpression(null, physCol);
            var alias = QuoteIdentifier(dim);
            selectParts.Add(string.Equals(physCol, dim, StringComparison.OrdinalIgnoreCase) && SemanticSqlColumnQualifier.IsPlainIdentifier(physCol)
                ? quotedCol
                : $"{quotedCol} AS {alias}");
            groupByCols.Add(quotedCol);
        }

        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            var measureCol = ResolveMeasureColumnName(rm.Measure, table);
            selectParts.Add($"MEASURE({QuoteIdentifier(measureCol)}) AS {QuoteIdentifier(measureName)}");
        }

        sb.Append(string.Join(", ", selectParts));
        sb.Append(" FROM ");
        sb.Append(FormatTableIdentifier(table.Identifier));

        if (plan.Where is not null && !string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            sb.Append(" WHERE ");
            sb.Append(plan.Where.SqlPredicate);
        }

        if (groupByCols.Count > 0)
        {
            sb.Append(" GROUP BY ");
            sb.Append(string.Join(", ", groupByCols));
        }

        if (plan.Limit is > 0)
        {
            sb.Append(" LIMIT ");
            sb.Append(plan.Limit.Value);
        }

        return sb.ToString();
    }

    private static string ResolveMeasureColumnName(DbtMeasure measure, TableMetadata table)
    {
        if (!string.IsNullOrWhiteSpace(measure.Expr) && table.HasColumn(measure.Expr.Trim()))
        {
            return measure.Expr.Trim();
        }

        return measure.Name;
    }

    private static string FormatTableIdentifier(TableIdentifier id) =>
        $"{QuoteIdentifier(id.Domain)}.{QuoteIdentifier(id.Schema)}.{QuoteIdentifier(id.TableName)}";

    private static string QuoteIdentifier(string name) =>
        "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
}
