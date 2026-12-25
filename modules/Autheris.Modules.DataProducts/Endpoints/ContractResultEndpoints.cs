namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Results;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>Routes that take assertion results from dbt, Databricks or CI and show the evaluation history of a contract.</summary>
internal static class ContractResultEndpoints
{
    internal const string ProductSyncPolicy = "ProductSync";
    internal const string GovernanceAdminPolicy = "GovernanceAdmin";
    internal const long MaxBodyBytes = 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow };

    public static void Map(RouteGroupBuilder group)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapPost("/contracts/results", RecordAsync)
            .RequireAuthorization(ProductSyncPolicy)
            .WithModuleRequestBodyLimit(MaxBodyBytes)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.ContractResultsRecorded)
            .WithModuleIdempotencyKey();

        group.MapGet("/contracts/{contractId}/evaluations", ListAsync)
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
    }

    internal sealed record RequestBody(string? Source, string? RunId, List<RequestItem>? Results);

    internal sealed record RequestItem(string? ContractId, string? AssertionId, bool? Passed, string? ReasonCode, DateTimeOffset? EvaluatedAt);

    internal static async Task<IResult> RecordAsync(
        HttpContext context,
        [FromServices] ContractResultIntake intake,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var dryRunText = context.Request.Query["dryRun"].ToString();
        if (dryRunText.Length > 0 && !bool.TryParse(dryRunText, out _))
        {
            return Rejected(requestContext, context, "DRY_RUN_INVALID");
        }

        var dryRun = dryRunText.Length > 0 && bool.Parse(dryRunText);
        if (context.User.GetUserSid() is not { } sid)
        {
            return requestContext.Forbidden(context);
        }

        RequestBody? body;
        try
        {
            body = await context.Request.ReadFromJsonAsync<RequestBody>(Json, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or BadHttpRequestException)
        {
            return Rejected(requestContext, context, "BODY_INVALID");
        }

        if (body?.Source is null || body.RunId is null || body.Results is null
            || body.Results.Any(r => r is null || r.ContractId is null || r.AssertionId is null || r.Passed is null || r.EvaluatedAt is null))
        {
            return Rejected(requestContext, context, "BODY_INVALID");
        }

        var batch = new ContractResultBatch(
            body.Source,
            body.RunId,
            [.. body.Results.Select(r => new ContractResultInput(r.ContractId!, r.AssertionId!, r.Passed!.Value, r.ReasonCode, r.EvaluatedAt!.Value))]);
        try
        {
            var report = await intake.RecordAsync(batch, sid.Value, dryRun, ct).ConfigureAwait(false);
            return Results.Ok(new
            {
                dryRun = report.DryRun,
                applied = report.Count(ContractResultItemStatus.Applied),
                historyOnly = report.Count(ContractResultItemStatus.HistoryOnly),
                duplicates = report.Count(ContractResultItemStatus.Duplicate),
                unknownTargets = report.Count(ContractResultItemStatus.UnknownTarget),
                accepted = report.Count(ContractResultItemStatus.Accepted),
                items = report.Items.Select((status, index) => new { index, status = status.ToString().ToUpperInvariant() }),
            });
        }
        catch (ContractResultRejectedException ex)
        {
            return Rejected(requestContext, context, ex.Code, ex.Index);
        }
    }

    internal static async Task<IResult> ListAsync(
        HttpContext context,
        string contractId,
        string? assertionId,
        int? limit,
        [FromServices] IDataContractStore store,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var take = Math.Clamp(limit ?? 100, 1, 500);
        if (contractId.Length > DataContractKeys.MaxIdLength || await store.FindByIdAsync(contractId, ct).ConfigureAwait(false) is null)
        {
            return requestContext.NotFound("The contract was not found.", context);
        }

        var rows = await store.ListEvaluationsAsync(contractId, assertionId, take, ct).ConfigureAwait(false);
        return Results.Ok(rows.Select(r => new
        {
            r.AssertionId,
            r.Passed,
            r.ReasonCode,
            r.Source,
            r.RunId,
            r.EvaluatedAt,
        }));
    }

    private static IResult Rejected(IModuleRequestContext requestContext, HttpContext context, string code, int? index = null) =>
        requestContext.BadRequest("BAD_REQUEST", index is null ? $"The request was refused: {code}." : $"The request was refused: {code} (result {index}).", context);
}
