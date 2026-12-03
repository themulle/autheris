namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Security;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class McpToolExecutionHandler
{
    private async Task<string> ExecuteAnalyzeQueryAsync(
        McpToolDefinition tool,
        JsonElement root,
        McpSessionContext sessionContext,
        ClaimsPrincipal userPrincipal,
        CancellationToken ct)
    {
        if (!root.TryGetProperty("sql", out var sqlProp) || sqlProp.ValueKind != JsonValueKind.String)
        {
            return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing required argument 'sql'.");
        }

        var sql = sqlProp.GetString();
        if (string.IsNullOrWhiteSpace(sql))
        {
            return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing required argument 'sql'.");
        }

        string? dataSource = null;
        if (root.TryGetProperty("dataSource", out var dataSourceProp) && dataSourceProp.ValueKind != JsonValueKind.Null)
        {
            if (dataSourceProp.ValueKind != JsonValueKind.String)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'dataSource' must be a string.");
            }

            dataSource = dataSourceProp.GetString();
        }

        string? targetScope = null;
        if (root.TryGetProperty("targetScope", out var targetScopeProp) && targetScopeProp.ValueKind != JsonValueKind.Null)
        {
            if (targetScopeProp.ValueKind != JsonValueKind.String)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'targetScope' must be a string.");
            }

            targetScope = targetScopeProp.GetString();
        }

        if (_queryAnalysisService is null)
        {
            return CreateMcpError(
                sessionContext.TenantId,
                tool.Name,
                McpErrorCodes.NotAvailable,
                McpErrorCodes.FixedMessage(McpErrorCodes.NotAvailable));
        }

        QueryAnalysisResult result;
        try
        {
            var items = new List<QueryAnalysisItem>
            {
                QueryAnalysisItem.FromSql(sql, dataSource: dataSource, name: McpDatasetTools.AnalyzeQuery)
            };
            result = await _queryAnalysisService
                .AnalyzeQueriesAsync(items, userPrincipal, targetPrincipal: null, targetScope: targetScope, ct)
                .ConfigureAwait(false);
        }
        catch (ArgumentException)
        {
            return CreateMcpError(
                sessionContext.TenantId,
                tool.Name,
                McpErrorCodes.InvalidTargetScope,
                McpErrorCodes.FixedMessage(McpErrorCodes.InvalidTargetScope));
        }
        catch (UnauthorizedAccessException)
        {
            return CreateMcpError(
                sessionContext.TenantId,
                tool.Name,
                ForbiddenCode,
                McpErrorCodes.FixedMessage(McpErrorCodes.Forbidden));
        }

        var allowed = result.ValidationReport.IsValid && result.AccessRequirements.IsFullyAuthorized;
        string? errorCode = null;
        string? message = null;
        if (!allowed)
        {
            var primary = result.ValidationReport.Diagnostics.FirstOrDefault(static d => d.BlocksExecution)
                          ?? result.ValidationReport.Diagnostics.FirstOrDefault();
            if (primary is not null)
            {
                errorCode = primary.Code;
                message = primary.Message;
            }
            else
            {
                errorCode = GovernedSqlErrorCodes.PolicyDenied;
                message = GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PolicyDenied);
            }
        }

        var cost = result.ValidationReport.CostEstimate;
        var diagnostics = !allowed && result.ValidationReport.Diagnostics.Count > 0
            ? result.ValidationReport.Diagnostics
                .Select(static d => new
                {
                    code = d.Code,
                    message = d.Message,
                    location = d.Location,
                    function = d.Function,
                    construct = d.Construct,
                    hint = d.Hint
                })
                .ToList()
            : null;

        McpResultMasking.Report(false);
        return JsonSerializer.Serialize(new
        {
            verdict = allowed ? "ALLOWED" : "DENIED",
            errorCode,
            message,
            targetScope = !string.IsNullOrWhiteSpace(targetScope) ? ScopeNames.ToBareName(targetScope.Trim()) : null,
            costEstimate = new
            {
                estimatedCost = cost.EstimatedCost,
                maxAllowedCost = cost.MaxAllowedCost,
                isWithinCostLimit = cost.IsWithinCostLimit,
                rowsPerRequest = cost.RowsPerRequest,
                requests = cost.Requests
            },
            indexHints = allowed && result.ValidationReport.IndexHints is { Count: > 0 } hints ? hints : null,
            diagnostics
        }, JsonOpts);
    }
}
