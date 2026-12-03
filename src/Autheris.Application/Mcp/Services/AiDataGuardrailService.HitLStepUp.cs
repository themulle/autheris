namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Mcp.Diagnostics;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class AiDataGuardrailService
{
    private static readonly string[] StepUpSensitiveCodes =
    [
        ClassificationScopes.PiiSpecialCode,
        "L4_STRICTLY_CONFIDENTIAL",
        "SECRET",
        "RESTRICTED"
    ];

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

        var restrictedTables = new List<TableIdentifier>();
        foreach (var table in candidateTables)
        {
            if (table.Equals(McpDatasetTools.CatalogTable) ||
                IsCatalogToolTarget(tool, table) ||
                await IsValueFreeDescribeAsync(tool, rawArgsJson, sessionContext, table, cancellationToken).ConfigureAwait(false))
            {
                continue;
            }

            decisionsByTable.TryGetValue(table, out var decision);
            metadataByTable.TryGetValue(table, out var metadata);
            if (await IsTableStepUpRestrictedAsync(table, decision, metadata, sessionContext.TenantId, cancellationToken).ConfigureAwait(false))
            {
                restrictedTables.Add(table);
            }
        }

        if (restrictedTables.Count == 0)
        {
            return new StepUpEvaluationOutcome(null, rawArgsJson);
        }

        ExtractStepUpTicket(request, rawArgsJson, out var suppliedTicketId, out var strippedArgsJson);
        var requesterSid = CallerSidOf(sessionContext);
        var tenantId = string.IsNullOrWhiteSpace(sessionContext.TenantId) ? TenantId.Platform.Value! : sessionContext.TenantId;

        foreach (var restrictedTable in restrictedTables.Distinct())
        {
            var justification = ComputeStepUpJustification(tool.Name, restrictedTable, strippedArgsJson);

            if (!string.IsNullOrWhiteSpace(suppliedTicketId))
            {
                var consumed = await _stepUpApprovalService.TryConsumeApprovedTicketAsync(
                    suppliedTicketId,
                    tool.Name,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    cancellationToken).ConfigureAwait(false);
                if (consumed)
                {
                    continue;
                }

                var pending = await _stepUpApprovalService.FindPendingTicketAsync(
                    tool.Name,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    cancellationToken).ConfigureAwait(false);
                if (pending is not null && string.Equals(pending.ApprovalId, suppliedTicketId, StringComparison.OrdinalIgnoreCase))
                {
                    return new StepUpEvaluationOutcome(
                        await BlockForStepUpChallengeAsync(activity, tool.Name, sessionContext, restrictedTable, pending.ApprovalId, cancellationToken).ConfigureAwait(false),
                        strippedArgsJson);
                }

                activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
                McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
                await RecordAuditEventAsync(
                    tool.Name,
                    sessionContext,
                    "DENY",
                    $"Step-up approval validation failed for restricted table {restrictedTable}.",
                    false,
                    false,
                    0,
                    cancellationToken).ConfigureAwait(false);
                return new StepUpEvaluationOutcome(McpToolError.Fail(McpErrorCodes.Forbidden), strippedArgsJson);
            }

            var approved = await _stepUpApprovalService.FindApprovedTicketAsync(
                tool.Name,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                cancellationToken).ConfigureAwait(false);
            if (approved is not null)
            {
                var consumed = await _stepUpApprovalService.TryConsumeApprovedTicketAsync(
                    approved.ApprovalId,
                    tool.Name,
                    tenantId,
                    requesterSid,
                    restrictedTable,
                    justification,
                    cancellationToken).ConfigureAwait(false);
                if (consumed)
                {
                    continue;
                }
            }

            var existingPending = await _stepUpApprovalService.FindPendingTicketAsync(
                tool.Name,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                cancellationToken).ConfigureAwait(false);
            var challenge = existingPending ?? await _stepUpApprovalService.CreateChallengeAsync(
                tool.Name,
                tenantId,
                requesterSid,
                restrictedTable,
                justification,
                cancellationToken).ConfigureAwait(false);

            return new StepUpEvaluationOutcome(
                await BlockForStepUpChallengeAsync(activity, tool.Name, sessionContext, restrictedTable, challenge.ApprovalId, cancellationToken).ConfigureAwait(false),
                strippedArgsJson);
        }

        return new StepUpEvaluationOutcome(null, strippedArgsJson);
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

    private async ValueTask<bool> IsTableStepUpRestrictedAsync(
        TableIdentifier table,
        TableAccessDecision? decision,
        TableMetadata? metadata,
        string? tenantId,
        CancellationToken cancellationToken)
    {
        if (decision is not null &&
            decision.Reasons.Any(r =>
                r.Step == DecisionStep.Protection &&
                string.Equals(r.SourceId, ProtectionClass.Secret.ToCanonicalName(), StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (_protectionProvider is not null && TenantId.TryParse(tenantId, out var parsedTenant))
        {
            var effective = await _protectionProvider.GetAsync(parsedTenant, table, cancellationToken).ConfigureAwait(false);
            if (SecretFourEyesRule.MaxEffectiveClass(effective) == ProtectionClass.Secret)
            {
                return true;
            }
        }

        if (metadata is null && _tableMetadataRepository is not null)
        {
            try
            {
                metadata = await _tableMetadataRepository.GetTableMetadataAsync(table, cancellationToken).ConfigureAwait(false);
            }
            catch (TableNotFoundException)
            {
                metadata = null;
            }
        }

        if (metadata is null)
        {
            return false;
        }

        var stepUpLevels = new HashSet<string>(StepUpSensitiveCodes, StringComparer.OrdinalIgnoreCase);
        foreach (var level in _options.Value.Classification.SensitivityLevels)
        {
            if (level.RequiresStepUpAuth || level.ProtectionClass.NormalizeOrConfidential() == ProtectionClass.Secret)
            {
                stepUpLevels.Add(level.Key);
            }
        }

        foreach (var (levelKey, protectionClass) in _options.Value.Classification.LevelProtectionClasses)
        {
            if (protectionClass.NormalizeOrConfidential() == ProtectionClass.Secret)
            {
                stepUpLevels.Add(levelKey);
            }
        }

        foreach (var classifications in metadata.ColumnClassifications.Values)
        {
            foreach (var cc in classifications)
            {
                if (!string.IsNullOrWhiteSpace(cc.Code) && stepUpLevels.Contains(cc.Code.Trim()))
                {
                    return true;
                }
            }
        }

        return false;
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

    private static string ComputeStepUpJustification(string toolName, TableIdentifier targetTable, string strippedArgsJson)
    {
        var canonicalArgs = CanonicalizeJsonForDigest(strippedArgsJson);
        var payload = $"{toolName.ToLowerInvariant()}|{targetTable}|{canonicalArgs}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return $"stepup:v1:{Convert.ToHexString(hash).ToLowerInvariant()}";
    }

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
