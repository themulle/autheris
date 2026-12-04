namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Diagnostics;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class AiDataGuardrailService
{
    private sealed record StepUpEvaluationOutcome(McpToolCallResult? BlockedResult, string StrippedArgumentsJson);

    private async ValueTask<StepUpEvaluationOutcome> EnforceHitLStepUpAsync(
        Activity? activity,
        McpToolDefinition tool,
        McpToolCallRequest request,
        McpSessionContext sessionContext,
        IReadOnlyList<TableIdentifier>? resolvedTables,
        IReadOnlyList<TableIdentifier>? gatedTables,
        bool checksUnderlyingTables,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisionsByTable,
        IReadOnlyDictionary<TableIdentifier, TableMetadata> metadataByTable,
        CancellationToken cancellationToken)
    {
        var rawArgsJson = request.ArgumentsJson ?? "{}";
        if (!_options.Value.HitLStepUp.Enabled || _stepUpApprovalService is null)
        {
            return new StepUpEvaluationOutcome(null, rawArgsJson);
        }

        if (!checksUnderlyingTables && tool.TargetTable is null)
        {
            return new StepUpEvaluationOutcome(null, rawArgsJson);
        }

        IReadOnlyList<TableIdentifier>? candidateTables = gatedTables ?? resolvedTables;
        if (candidateTables is null || candidateTables.Count == 0)
        {
            return new StepUpEvaluationOutcome(null, rawArgsJson);
        }

        var targets = new List<HitLStepUpTableTarget>();
        foreach (var table in candidateTables.Distinct())
        {
            if (table.Equals(McpDatasetTools.CatalogTable) ||
                IsCatalogToolTarget(tool, table) ||
                await IsValueFreeDescribeAsync(tool, rawArgsJson, sessionContext, table, cancellationToken).ConfigureAwait(false))
            {
                continue;
            }

            decisionsByTable.TryGetValue(table, out var decision);
            metadataByTable.TryGetValue(table, out var metadata);
            targets.Add(new HitLStepUpTableTarget(table, decision, metadata));
        }

        if (targets.Count == 0)
        {
            return new StepUpEvaluationOutcome(null, rawArgsJson);
        }

        ExtractStepUpTicket(request, rawArgsJson, out var suppliedTicketId, out var strippedArgsJson);
        var requesterSid = CallerSidOf(sessionContext);
        var tenantId = string.IsNullOrWhiteSpace(sessionContext.TenantId) ? TenantId.Platform.Value! : sessionContext.TenantId;
        var canonicalArgs = CanonicalizeJsonForDigest(strippedArgsJson);

        var outcome = await _stepUpEnforcer.EnforceAsync(
            new HitLStepUpRequest(
                Surface: tool.Name,
                Principal: null,
                TenantId: tenantId,
                RequesterSid: requesterSid,
                Tables: targets,
                SuppliedTicketId: suppliedTicketId,
                CanonicalPayload: canonicalArgs,
                RequireRestrictedScope: false,
                ThrowOnDeny: false),
            cancellationToken).ConfigureAwait(false);

        if (outcome.Allowed)
        {
            return new StepUpEvaluationOutcome(null, strippedArgsJson);
        }

        var blockedTable = outcome.BlockedTable ?? targets[0].Table;
        if (outcome.IsChallenge && !string.IsNullOrWhiteSpace(outcome.TicketId))
        {
            return new StepUpEvaluationOutcome(
                await BlockForStepUpChallengeAsync(activity, tool.Name, sessionContext, blockedTable, outcome.TicketId!, cancellationToken).ConfigureAwait(false),
                strippedArgsJson);
        }

        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
        McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
        await RecordAuditEventAsync(
            tool.Name,
            sessionContext,
            "DENY",
            $"Step-up approval validation failed for restricted table {blockedTable}.",
            false,
            false,
            0,
            cancellationToken).ConfigureAwait(false);
        return new StepUpEvaluationOutcome(McpToolError.Fail(McpErrorCodes.Forbidden), strippedArgsJson);
    }

    private async ValueTask<McpToolCallResult> BlockForStepUpChallengeAsync(
        Activity? activity,
        string toolName,
        McpSessionContext sessionContext,
        TableIdentifier table,
        string ticketId,
        CancellationToken cancellationToken)
    {
        activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
        McpDiagnostics.RecordGuardrailVerdict("deny", toolName, false, false);
        _logger.LogInformation(
            "HitL step-up approval required for tool '{ToolName}' on restricted table '{Table}' (TicketId={TicketId}).",
            toolName,
            table,
            ticketId);
        await RecordAuditEventAsync(
            toolName,
            sessionContext,
            "DENY",
            $"HitL step-up approval required for restricted table {table} (ticketId: {ticketId}).",
            false,
            false,
            0,
            cancellationToken).ConfigureAwait(false);
        return McpToolError.FailStepUpRequired(ticketId);
    }

    private static void ExtractStepUpTicket(
        McpToolCallRequest request,
        string rawArgsJson,
        out string? ticketId,
        out string strippedArgsJson)
    {
        ticketId = string.IsNullOrWhiteSpace(request.ApprovalTicketId) ? null : request.ApprovalTicketId.Trim();
        strippedArgsJson = rawArgsJson;

        if (string.IsNullOrWhiteSpace(rawArgsJson))
        {
            strippedArgsJson = "{}";
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawArgsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            var hasTicketProperty = false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (IsStepUpTicketProperty(prop.Name))
                {
                    hasTicketProperty = true;
                    if (ticketId is null && prop.Value.ValueKind == JsonValueKind.String)
                    {
                        var val = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            ticketId = val.Trim();
                        }
                    }
                }
            }

            if (!hasTicketProperty)
            {
                return;
            }

            using var ms = new System.IO.MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (!IsStepUpTicketProperty(prop.Name))
                    {
                        prop.WriteTo(writer);
                    }
                }
                writer.WriteEndObject();
            }

            strippedArgsJson = Encoding.UTF8.GetString(ms.ToArray());
        }
        catch (JsonException)
        {
            strippedArgsJson = rawArgsJson;
        }
    }

    private static bool IsStepUpTicketProperty(string propertyName) =>
        string.Equals(propertyName, "approvalTicketId", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(propertyName, "approvalId", StringComparison.OrdinalIgnoreCase);

    private static string CanonicalizeJsonForDigest(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return "{}";
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            using var ms = new System.IO.MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                WriteCanonicalElement(writer, doc.RootElement);
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }
        catch (JsonException)
        {
            return json.Trim();
        }
    }

    private static void WriteCanonicalElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonicalElement(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalElement(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }
}
