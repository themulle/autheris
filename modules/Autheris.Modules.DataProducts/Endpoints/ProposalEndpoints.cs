namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Audit;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// The review of the changes an import proposes: list, decide one, decide a set. The rules, the catalog write and the audit of each decision live in the
/// core service; these routes bind and answer.
/// </summary>
internal static class ProposalEndpoints
{
    internal const string ListRouteId = "data-products.proposals";
    private const long MaxBodyBytes = 64 * 1024;
    private const int MaxFilterLength = 512;
    private const string TooLarge = "The decision request is too large.";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };

    public static void Map(RouteGroupBuilder group)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapGet("/proposals", ListAsync)
            .RequireAuthorization(ContractExportEndpoints.CatalogReadPolicy)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapPost("/proposals/{proposalId}/decision", DecideAsync)
            .RequireAuthorization(ContractResultEndpoints.GovernanceAdminPolicy)
            .WithModuleRequestBodyLimit(MaxBodyBytes)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.MetadataProposalDecided);

        group.MapPost("/proposals/decisions", DecideManyAsync)
            .RequireAuthorization(ContractResultEndpoints.GovernanceAdminPolicy)
            .WithModuleRequestBodyLimit(MaxBodyBytes)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.MetadataProposalsBulkDecided);
    }

    internal sealed record DecisionBody(string? Decision, string? Reason);

    internal sealed record FilterBody(string? Table, string? SourceDocument, string? RunId, string? Kind);

    internal sealed record BulkBody(string? Decision, string? Reason, FilterBody? Filter, string? SelectionHash);

    internal static async Task<IResult> ListAsync(
        HttpContext context,
        string? table,
        string? sourceDocument,
        string? runId,
        string? kind,
        string? status,
        bool? sourceDiffers,
        [FromServices] IMetadataProposalDecisionService service,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        if (!requestContext.TryReadListPage(context, ListRouteId, out var page, out var problem))
        {
            return problem!;
        }

        if (!TryStatus(status, out var wanted) || !IsFilter(table, sourceDocument, runId, kind) || !TryPosition(page!.Position, out var after))
        {
            return requestContext.BadRequest(ModuleErrorCodes.BadRequest, "A filter is invalid. status is PENDING, APPROVED, REJECTED or EXPIRED.", context);
        }

        var result = await service.ListAsync(context.User, new MetadataProposalFilter(table, sourceDocument, runId, kind, wanted) { SourceDiffers = sourceDiffers == true }, after, page.Limit, ct).ConfigureAwait(false);
        return requestContext.OkStorePage(
            context,
            page,
            [.. result.Items.Select(i => View(i))],
            result.Next is { } next ? next.TableKey + "\n" + next.Id : null);
    }

    internal static async Task<IResult> DecideAsync(
        HttpContext context,
        string proposalId,
        [FromServices] IMetadataProposalDecisionService service,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var audit = context.Features.Get<AuditContext>();
        var (body, error) = await ReadAsync<DecisionBody>(context, requestContext, ct).ConfigureAwait(false);
        if (error is not null)
        {
            return error;
        }

        if (!TryDecision(body?.Decision, out var approve) || proposalId.Length > 64)
        {
            return Invalid(requestContext, context);
        }

        if (audit is not null)
        {
            audit.AdditionalDetails["proposal_id"] = proposalId;
            audit.AdditionalDetails["decision"] = approve ? "APPROVE" : "REJECT";
        }

        var result = await service.DecideAsync(context.User, proposalId, approve, body!.Reason, requestContext.GetSecurityContext(context), ct).ConfigureAwait(false);
        if (result.Status == MetadataDecisionStatus.Decided)
        {
            audit?.Describe(result.Proposal!.TableKey);
            return Results.Ok(View(new MetadataProposalEntry(result.Proposal!)));
        }

        var reason = ContractImportEndpoints.Code(result.Status);
        audit?.Deny(reason);
        return result.Status switch
        {
            MetadataDecisionStatus.Forbidden => requestContext.Forbidden(context),
            MetadataDecisionStatus.NotFound => requestContext.NotFound("The proposal was not found.", context),
            MetadataDecisionStatus.InvalidReason => ReasonInvalid(requestContext, context),
            _ => requestContext.Problem(
                StatusCodes.Status409Conflict,
                ModuleErrorCodes.MetadataProposalConflict,
                Explain(result.Status),
                context,
                new Dictionary<string, object?> { ["reason"] = reason }),
        };
    }

    internal static async Task<IResult> DecideManyAsync(
        HttpContext context,
        [FromServices] IMetadataProposalDecisionService service,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var audit = context.Features.Get<AuditContext>();
        if (!ContractImportEndpoints.TryReadDryRun(context.Request, out var dryRun))
        {
            return requestContext.BadRequest(ModuleErrorCodes.BadRequest, "dryRun must be 'true' or 'false'.", context);
        }

        var (body, error) = await ReadAsync<BulkBody>(context, requestContext, ct).ConfigureAwait(false);
        if (error is not null)
        {
            return error;
        }

        var filter = body?.Filter;
        if (!TryDecision(body?.Decision, out var approve) || !IsFilter(filter?.Table, filter?.SourceDocument, filter?.RunId, filter?.Kind) || (!dryRun && string.IsNullOrEmpty(body!.SelectionHash)))
        {
            return Invalid(requestContext, context);
        }

        if (!await ContractImportEndpoints.Gate.WaitAsync(TimeSpan.Zero, ct).ConfigureAwait(false))
        {
            return requestContext.Problem(StatusCodes.Status429TooManyRequests, ModuleErrorCodes.ContractImportBusy, "Other imports or decisions are running. Retry later.", context);
        }

        MetadataBulkResult result;
        try
        {
            var security = requestContext.GetSecurityContext(context);
            var wanted = new MetadataProposalFilter(filter?.Table, filter?.SourceDocument, filter?.RunId, filter?.Kind);
            result = dryRun
                ? await service.PreviewAsync(context.User, wanted, approve, security, ct).ConfigureAwait(false)
                : await service.DecideManyAsync(context.User, wanted, approve, body!.SelectionHash!, body.Reason, security, ct).ConfigureAwait(false);
        }
        finally
        {
            ContractImportEndpoints.Gate.Release();
        }

        Describe(audit, result, approve, dryRun);
        switch (result.Status)
        {
            case MetadataBulkStatus.Previewed or MetadataBulkStatus.Decided:
                return Results.Ok(View(result, dryRun, approve));
            case MetadataBulkStatus.Forbidden:
                return requestContext.Forbidden(context);
            case MetadataBulkStatus.InvalidReason:
                return ReasonInvalid(requestContext, context);
            case MetadataBulkStatus.TooMany:
                return requestContext.BadRequest(ModuleErrorCodes.BadRequest, $"The filter matches more than {MetadataProposalLimits.MaxSelection} proposals. Narrow it.", context);
            case MetadataBulkStatus.Interrupted:
                return requestContext.Problem(
                    StatusCodes.Status503ServiceUnavailable,
                    ModuleErrorCodes.MetadataProposalsInterrupted,
                    "The run stopped early. What it decided is stored with its catalog changes; the rest is still pending. Preview again to continue.",
                    context,
                    new Dictionary<string, object?> { ["bulkId"] = result.BulkId, ["selected"] = result.Selected, ["decided"] = result.Decided });
            default:
                return requestContext.Problem(
                    StatusCodes.Status409Conflict,
                    ModuleErrorCodes.MetadataProposalSelectionChanged,
                    "The proposals changed since the preview and nothing was decided. Preview again.",
                    context);
        }
    }

    private static async Task<(T? Body, IResult? Error)> ReadAsync<T>(HttpContext context, IModuleRequestContext requestContext, CancellationToken ct)
        where T : class
    {
        var (text, error) = await requestContext.TryReadBodyAsync(context.Request, MaxBodyBytes, TooLarge, ct).ConfigureAwait(false);
        if (error is not null)
        {
            return (null, error);
        }

        try
        {
            return (JsonSerializer.Deserialize<T>(text ?? string.Empty, Json), null);
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private static IResult Invalid(IModuleRequestContext requestContext, HttpContext context) => requestContext.BadRequest(
        ModuleErrorCodes.BadRequest, "The decision request is invalid. decision is 'approve' or 'reject', and a decision on a set needs the selectionHash of its preview.", context);

    private static IResult ReasonInvalid(IModuleRequestContext requestContext, HttpContext context) => requestContext.BadRequest(
        ModuleErrorCodes.BadRequest, $"A rejection needs a reason of at most {MetadataProposalDecisionService.MaxReasonLength} characters on one line.", context);

    private static bool TryDecision(string? value, out bool approve)
    {
        approve = string.Equals(value, "approve", StringComparison.OrdinalIgnoreCase);
        return approve || string.Equals(value, "reject", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryStatus(string? value, out MetadataProposalStatus status)
    {
        status = MetadataProposalStatus.Pending;
        return value is null || (!char.IsAsciiDigit(value.FirstOrDefault('0')) && Enum.TryParse(value, ignoreCase: true, out status) && Enum.IsDefined(status));
    }

    private static bool IsFilter(params string?[] values) => values.All(v => v is null || (v.Length is > 0 and <= MaxFilterLength && !v.Any(char.IsControl)));

    private static bool TryPosition(string? raw, out MetadataProposalPosition? position)
    {
        position = null;
        if (raw is null)
        {
            return true;
        }

        if (raw.Split('\n') is not [{ Length: > 0 } table, { Length: > 0 } id])
        {
            return false;
        }

        position = new MetadataProposalPosition(table, id);
        return true;
    }

    private static string Explain(MetadataDecisionStatus status) => status switch
    {
        MetadataDecisionStatus.AlreadyDecided => "The proposal was already decided.",
        MetadataDecisionStatus.Expired => "The proposal has expired or was replaced by a later import. List the proposals again, or import the document again.",
        MetadataDecisionStatus.SelfDecision => "A proposal is decided by somebody other than its submitter.",
        MetadataDecisionStatus.StateChanged => "The catalog value changed since the proposal was made. Nothing was written. Import the document again.",
        MetadataDecisionStatus.TargetNotAvailable => "The object the proposal is for is not available. Nothing was written.",
        MetadataDecisionStatus.AlreadyInForce => "The catalog already holds the proposed value, so the proposal cannot be rejected. Approve it, or change the value in the catalog first.",
        MetadataDecisionStatus.Busy => "Another decision of this proposal is running. Retry later.",
        _ => "The proposed value cannot be written. Nothing was written.",
    };

    // Counts, codes and the hash only.
    private static void Describe(AuditContext? audit, MetadataBulkResult result, bool approve, bool dryRun)
    {
        if (audit is null)
        {
            return;
        }

        audit.Describe("contracts.proposals");
        audit.AdditionalDetails["decision"] = approve ? "APPROVE" : "REJECT";
        audit.AdditionalDetails["dry_run"] = dryRun;
        audit.AdditionalDetails["bulk_id"] = result.BulkId;
        audit.AdditionalDetails["selected"] = result.Selected;
        audit.AdditionalDetails["selection_hash"] = result.SelectionHash;
        audit.AdditionalDetails["decided"] = result.Decided;
        audit.AdditionalDetails["conflicts"] = result.ConflictCounts.Values.Sum();
        if (result.Status is not (MetadataBulkStatus.Previewed or MetadataBulkStatus.Decided))
        {
            audit.AdditionalDetails["failure"] = result.Failure?.GetType().Name;
            audit.Deny(ContractImportEndpoints.Code(result.Status));
        }
    }

    private static object View(MetadataProposalEntry entry) => View(entry.Proposal, entry.Run, entry.Text);

    private static object View(MetadataProposal p, MetadataImportRun? run, MetadataTextState? text) => new
    {
        id = p.Id,
        table = p.TableKey,
        column = p.ColumnName,
        kind = p.ChangeKind,
        status = ContractImportEndpoints.Code(p.Status),
        currentValue = p.CurrentValue,
        proposedValue = p.ProposedValue,
        justification = p.Justification,
        bulkApproval = MetadataProposalKinds.AllowsBulkApproval(p.ChangeKind),
        submittedBy = p.SubmittedBy,
        submittedAt = p.SubmittedAt,
        expiresAt = p.ExpiresAt,
        decidedBy = p.DecidedBy,
        decidedAt = p.DecidedAt,
        reason = p.Reason,
        runId = p.RunId,
        repository = run?.Repository,
        commit = run?.CommitId,
        inForce = text?.InForce,
        sourceText = text?.SourceText,
    };

    private static object View(MetadataBulkResult result, bool dryRun, bool approve) => new
    {
        dryRun,
        decision = approve ? "APPROVE" : "REJECT",
        bulkId = result.BulkId,
        selected = result.Selected,
        selectionHash = result.SelectionHash,
        kinds = result.Kinds,
        needSingleApproval = result.NeedSingleApproval,
        ownProposals = result.OwnProposals,
        decided = result.Decided,
        complete = !dryRun && result.Decided == result.Selected,
        conflictCounts = result.ConflictCounts.ToDictionary(c => ContractImportEndpoints.Code(c.Key), c => c.Value),
        conflicts = result.Conflicts.Select(c => new { id = c.ProposalId, reason = ContractImportEndpoints.Code(c.Status) }),
    };
}
