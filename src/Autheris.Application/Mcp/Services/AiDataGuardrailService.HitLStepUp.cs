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
using Autheris.Application.Runtime.Jobs.Services;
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
        if (IsQueryJobSubmit(tool))
        {
            // The job runs in a worker scope without this request: the supplied ticket travels with the queued request, and the worker
            // binds and consumes it for the caller and statement like a ticket sent with POST /api/v1/jobs/query. It is handed on whatever
            // the check below decides, because the worker validates it again.
            ExtractStepUpTicket(request, rawArgsJson, out var jobTicketId, out _);
            _stepUpTicketContext?.SetSuppliedTicketId(jobTicketId);
        }

        if (!_options.Value.HitLStepUp.Enabled)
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
        HitLStepUpOutcome outcome;
        try
        {
            outcome = await _stepUpEnforcer.EnforceAsync(
                StepUpRequestFor(tool, sessionContext, requesterSid, targets, suppliedTicketId, strippedArgsJson),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpUnavailableException)
        {
            // Fails closed and retryable: nothing was consumed, the caller retries once the cluster state is reachable again.
            activity?.SetTag(McpDiagnostics.GenAiGuardrailVerdictKey, "deny");
            McpDiagnostics.RecordGuardrailVerdict("deny", tool.Name, false, false);
            return new StepUpEvaluationOutcome(McpToolError.FailStepUpUnavailable(), strippedArgsJson);
        }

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

    private static bool IsQueryJobSubmit(McpToolDefinition tool) =>
        string.Equals(tool.Name, McpDatasetTools.SubmitQueryJob, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A tool call is bound to the tool and its canonical arguments and consumes the ticket here. A <c>submit_query_job</c> is bound to
    /// the statement exactly as its job will run it (SQL surface, raw SQL, the session principal), so the challenge raised here is the
    /// one the worker accepts. The worker enforces step-up for every caller, so the ticket is only validated here and the worker consumes
    /// it; nothing here vouches for the job.
    /// </summary>
    private HitLStepUpRequest StepUpRequestFor(
        McpToolDefinition tool,
        McpSessionContext sessionContext,
        string requesterSid,
        IReadOnlyList<HitLStepUpTableTarget> targets,
        string? suppliedTicketId,
        string strippedArgsJson)
    {
        if (IsQueryJobSubmit(tool) && McpDatasetTools.TryGetStringArgument(strippedArgsJson, "sql", out var sql) && sql is not null)
        {
            return new HitLStepUpRequest(
                Surface: HitLStepUpEnforcer.SqlSurface,
                Principal: McpProtocolHandler.BuildPrincipalFromSession(sessionContext, _timeProvider),
                RequesterSid: requesterSid,
                Tables: targets,
                SuppliedTicketId: suppliedTicketId,
                CanonicalPayload: HitLStepUpOperationPayload.ForSql(sql, null, null, null, Autheris.Application.Sql.Interfaces.SqlTransports.AsyncJob, null, AsyncJobLimits.RowLimitOfArguments(strippedArgsJson, _options.Value)),
                ThrowOnDeny: false,
                ConsumeTickets: false);
        }

        return new HitLStepUpRequest(
            Surface: tool.Name,
            Principal: null,
            RequesterSid: requesterSid,
            Tables: targets,
            SuppliedTicketId: suppliedTicketId,
            CanonicalPayload: CanonicalizeJsonForDigest(strippedArgsJson),
            ThrowOnDeny: false,
            // Every read the tool call performs afterwards is covered by the approval of this call, and only by it.
            ReplaceOperationBinding: true);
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
