namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Mcp.Diagnostics;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class AiDataGuardrailService
{
    /// <summary>
    /// Decides a <c>query_metrics</c> call with the metric query path's own access evaluation, for the principal the tool executes as.
    /// Returns the base tables the call reads (each decision recorded in <paramref name="decisionsByTable"/>), or the deny result.
    /// Failures are answered like the executor answers them; a denied metric is answered like an unknown one.
    /// </summary>
    private async ValueTask<(IReadOnlyList<TableIdentifier>? Tables, McpToolCallResult? Denied)> DecideMetricQueryAsync(
        Activity? activity,
        McpToolDefinition tool,
        string? argumentsJson,
        McpSessionContext sessionContext,
        string deniedCode,
        Dictionary<TableIdentifier, TableAccessDecision> decisionsByTable,
        CancellationToken cancellationToken)
    {
        if (McpSemanticTools.TryParseQueryMetricsArguments(argumentsJson, out var arguments) is not null)
        {
            // The executor refuses these arguments without reading data.
            return ([], null);
        }

        SemanticMetricAccessEvaluation evaluation;
        try
        {
            var principal = McpToolExecutionHandler.BuildUserPrincipal(sessionContext, _timeProvider);
            evaluation = await _semanticMetricAccess!.EvaluateAccessAsync(
                principal, McpSemanticTools.ToMetricQueryRequest(arguments, limit: null), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (McpSemanticTools.IsMappedMetricQueryFailure(ex))
        {
            // The answer the executor gives for the same request (unknown, unresolvable and missing metrics are one code).
            var envelope = McpToolError.Normalize(McpToolError.MapMetricQueryFailure(ex));
            await DenyMetricQueryAsync(activity, tool, sessionContext, $"Metric query refused before execution ({ex.GetType().Name}).", cancellationToken).ConfigureAwait(false);
            return (null, new McpToolCallResult(IsSuccess: false, ContentJson: envelope, ErrorMessage: envelope));
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogError("MCP query_metrics access evaluation failed ({FailureType}); denying (fail-closed).", ex.GetType().Name);
            await DenyMetricQueryAsync(activity, tool, sessionContext, "Metric query access evaluation failed (fail-closed).", cancellationToken).ConfigureAwait(false);
            return (null, McpToolError.Fail(deniedCode));
        }

        if (evaluation.Tables.Count == 0)
        {
            await DenyMetricQueryAsync(activity, tool, sessionContext, "Tool execution denied: the tables behind the call could not be resolved (fail-closed).", cancellationToken).ConfigureAwait(false);
            return (null, McpToolError.Fail(deniedCode));
        }

        var tables = new List<TableIdentifier>(evaluation.Tables.Count);
        foreach (var access in evaluation.Tables)
        {
            var table = access.Table.Identifier;
            if (!access.Decision.IsAllowed)
            {
                return (null, await DenyByDecisionAsync(activity, tool, sessionContext, table, access.Decision, deniedCode, cancellationToken).ConfigureAwait(false));
            }

            decisionsByTable[table] = access.Decision;
            if (!tables.Contains(table))
            {
                tables.Add(table);
            }
        }

        return (tables, null);
    }

    private async ValueTask DenyMetricQueryAsync(Activity? activity, McpToolDefinition tool, McpSessionContext sessionContext, string reason, CancellationToken cancellationToken)
    {
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
        McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
        await RecordAuditEventAsync(tool.Name, sessionContext, "DENY", reason, false, false, 0, cancellationToken).ConfigureAwait(false);
    }
}
