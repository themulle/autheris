namespace Autheris.Application.Analytics;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>The access decision for the base table of one semantic model a metric query reads.</summary>
public sealed record SemanticMetricTableAccess(TableMetadata Table, TableAccessDecision Decision);

/// <summary>
/// The access decisions of a metric query, one per semantic model it reads, in evaluation order. A denied entry ends the list, the same
/// point at which the query itself stops.
/// </summary>
public sealed record SemanticMetricAccessEvaluation(IReadOnlyList<SemanticMetricTableAccess> Tables)
{
    /// <summary>Allowed only when the query reads at least one model and every model is allowed.</summary>
    public bool IsAllowed => Tables.Count > 0 && Tables.All(static t => t.Decision.IsAllowed);
}

/// <summary>
/// Decides a semantic metric query for a caller exactly as <see cref="ISemanticMetricQueryService.QueryMetricsAsync"/> does before it reads
/// data: the metrics are resolved and planned (ratio and derived metrics with their inputs), and each involved model's base table is
/// decided with the table decision, the semantic-object and metric consents and the explicit Deny that always wins. Other surfaces (MCP)
/// gate on this decision instead of deciding the base tables on their own.
/// </summary>
public interface ISemanticMetricAccessEvaluator
{
    /// <summary>
    /// Throws the same exceptions the query throws before it reads data (unknown metric, invalid request, missing backing table);
    /// a denial is returned, not thrown.
    /// </summary>
    Task<SemanticMetricAccessEvaluation> EvaluateAccessAsync(ClaimsPrincipal principal, MetricQueryRequest request, CancellationToken ct = default);
}
