namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Plan;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

/// <summary>
/// The import route of ODCS contracts. One route plans and applies: <c>dryRun</c> defaults to true, and an apply needs the <c>planHash</c> the plan
/// returned. Like the product synchronisation it is callable by the synchronisation identity only.
/// </summary>
internal static partial class ContractImportEndpoints
{
    /// <summary>Imports and bulk decisions that run at the same time on this node; a further one is asked to retry instead of being held in memory.</summary>
    internal const int MaxConcurrentImports = 2;

    /// <summary>Why a planned control is not written.</summary>
    internal const string NoWritePath = "WRITE_PATH_NOT_AVAILABLE";

    private const string AmbiguousTable = "The schema and table name exists in several data sources. Name the data source of the contract server in " +
        DataProductsModuleOptions.SectionName + ":" + nameof(DataProductsModuleOptions.ServerDataSources) + ".";

    private const string TooLarge = "The import request is too large.";
    private const int MaxTextLength = 256;

    internal static readonly SemaphoreSlim Gate = new(MaxConcurrentImports, MaxConcurrentImports);
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };

    public static void Map(RouteGroupBuilder group, long maxRequestBytes)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapPost("/contracts/import", ImportAsync)
            .RequireAuthorization(ContractResultEndpoints.ProductSyncPolicy)
            .WithModuleRequestBodyLimit(maxRequestBytes)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.ContractImportApplied)
            .WithModuleIdempotencyKey();
    }

    internal sealed record DocumentBody(string? Path, string? Content);

    internal sealed record RequestBody(string? Commit, string? Repository, string? PlanHash, DocumentList? Documents);

    /// <summary>The documents of a request. The list refuses the first document above the hard maximum while the body is still being read.</summary>
    internal sealed class DocumentList : Collection<DocumentBody?>
    {
        protected override void InsertItem(int index, DocumentBody? item)
        {
            if (Count >= DataProductsModuleOptions.MaxAllowedDocumentsPerRequest)
            {
                throw new JsonException("Too many documents.");
            }

            base.InsertItem(index, item);
        }
    }

    internal static async Task<IResult> ImportAsync(
        HttpContext context,
        [FromServices] ContractImportService service,
        [FromServices] IOptions<DataProductsModuleOptions> options,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var audit = context.Features.Get<AuditContext>();
        if (!TryReadDryRun(context.Request, out var dryRun))
        {
            return requestContext.BadRequest(ModuleErrorCodes.BadRequest, "dryRun must be 'true' or 'false'.", context);
        }

        if (dryRun && audit is not null)
        {
            audit.AdditionalDetails["dry_run"] = true;
        }

        var security = requestContext.GetSecurityContext(context);
        if (!ControlPlanePrivileges.DataProductRolesOf(security).IsProductSync || context.User.GetUserSid() is not { } sid || (!dryRun && context.User.IsReadOnly()))
        {
            return requestContext.Forbidden(context);
        }

        if (!await Gate.WaitAsync(TimeSpan.Zero, ct).ConfigureAwait(false))
        {
            return requestContext.Problem(StatusCodes.Status429TooManyRequests, ModuleErrorCodes.ContractImportBusy, "Other imports are running. Retry later.", context);
        }

        try
        {
            var limits = options.Value;
            return requestContext.TryApplyBodyLimit(context.Request, limits.MaxRequestBytes, TooLarge)
                ?? await requestContext.WithBodyLimitAsync(() => RunAsync(context, service, limits, requestContext, audit, sid, dryRun, ct), TooLarge).ConfigureAwait(false);
        }
        finally
        {
            Gate.Release();
        }
    }

    private static async Task<IResult> RunAsync(
        HttpContext context,
        ContractImportService service,
        DataProductsModuleOptions limits,
        IModuleRequestContext requestContext,
        AuditContext? audit,
        Sid sid,
        bool dryRun,
        CancellationToken ct)
    {
        RequestBody? body;
        try
        {
            body = await JsonSerializer.DeserializeAsync<RequestBody>(context.Request.Body, Json, ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            body = null;
        }

        if (!TryValidate(body, limits, dryRun, out var request))
        {
            return requestContext.BadRequest(ModuleErrorCodes.BadRequest, "The import request is invalid.", context);
        }

        var outcome = await service.ImportAsync(request, context.User, sid, ct).ConfigureAwait(false);
        Describe(audit, outcome, request);
        switch (outcome.Status)
        {
            case ContractImportStatus.Planned:
                return new PlanResult(PlanView(outcome));
            case ContractImportStatus.Applied:
                return Results.Ok(AppliedView(outcome));
            case ContractImportStatus.Conflict:
                audit?.Deny("CONTRACT_CHANGED", AuditEventTypes.ContractImportRejected);
                return requestContext.Problem(
                    StatusCodes.Status409Conflict,
                    ModuleErrorCodes.ContractImportConflict,
                    "A contract was changed during the import. Plan the import again.",
                    context,
                    new Dictionary<string, object?> { ["runId"] = outcome.Applied!.RunId, ["contractsWritten"] = outcome.Applied.Contracts });
            default:
                var reason = Code(outcome.Status);
                audit?.Deny(reason, AuditEventTypes.ContractImportRejected);
                return requestContext.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ModuleErrorCodes.ContractImportRejected,
                    "The import was refused and nothing was written.",
                    context,
                    new Dictionary<string, object?> { ["reason"] = reason, ["rejections"] = Rejections(outcome) });
        }
    }

    /// <summary>A missing value plans. Only a single <c>true</c> or <c>false</c> is accepted, so a typo never applies.</summary>
    internal static bool TryReadDryRun(HttpRequest request, out bool dryRun)
    {
        dryRun = true;
        var values = request.Query["dryRun"];
        return values.Count == 0 || (values.Count == 1 && bool.TryParse(values[0], out dryRun));
    }

    private static bool TryValidate(RequestBody? body, DataProductsModuleOptions limits, bool dryRun, out ContractImportRequest request)
    {
        request = null!;
        if (body?.Documents is not { Count: > 0 } documents || documents.Count > limits.MaxDocumentsPerRequest
            || (body.Commit is { } commit && !Commit().IsMatch(commit))
            || !TryText(body.Repository, out var repository))
        {
            return false;
        }

        var list = new List<ImportDocument>(documents.Count);
        foreach (var document in documents)
        {
            if (document?.Content is not { } content || !TryText(document.Path, out var path))
            {
                return false;
            }

            list.Add(new ImportDocument(path, content));
        }

        // The body goes out of scope only after the import; the documents release their text one by one.
        documents.Clear();
        request = new ContractImportRequest(list, body.Commit, repository, body.PlanHash, dryRun);
        return true;
    }

    internal static bool TryText(string? raw, out string? text)
    {
        var check = UntrustedText.Normalize(raw, MaxTextLength, allowLineFeed: false);
        text = check.Value;
        return check.IsValid;
    }

    private static void Describe(AuditContext? audit, ContractImportOutcome outcome, ContractImportRequest request)
    {
        if (audit is null)
        {
            return;
        }

        audit.Describe("contracts.import");
        audit.AdditionalDetails["commit"] = request.Commit;
        audit.AdditionalDetails["plan_hash"] = outcome.Plan.PlanHash;
        audit.AdditionalDetails["documents"] = outcome.Documents.Count;
        audit.AdditionalDetails["rejected_documents"] = outcome.Documents.Count(d => d.Rejection is not null);
        audit.AdditionalDetails["tables"] = outcome.Plan.Targets.Count;
        audit.AdditionalDetails["run_id"] = outcome.Applied?.RunId;
        audit.AdditionalDetails["contracts_written"] = outcome.Applied?.Contracts ?? 0;
        audit.AdditionalDetails["proposals_stored"] = outcome.Applied?.Proposals ?? 0;
    }

    private static object PlanView(ContractImportOutcome outcome) => new
    {
        dryRun = true,
        applied = false,
        applicable = outcome.IsApplicable,

        // A plan with a refused document is incomplete, so it has no hash that could be applied.
        planHash = outcome.IsApplicable ? outcome.Plan.PlanHash : null,
        documents = outcome.Documents.Select(d => new
        {
            index = d.Index,
            path = d.Path,
            contractId = d.Contract?.Id,
            version = d.Contract?.Version,
            tables = d.Contract?.Schema.Count,
        }),
        counts = Counts(outcome.Plan),
        items = outcome.Plan.Items.Where(i => i.Action is not (PlanAction.Propose or PlanAction.Reject)).Select(ItemView),
        proposals = outcome.Plan.Items.Where(i => i.Action == PlanAction.Propose).Select(ItemView),
        notApplied = NotApplied(outcome.Plan),
        rejections = Rejections(outcome),
        findings = outcome.Documents.SelectMany(d => d.Findings.Select(f => new { document = d.Index, path = f.Path, code = Code(f.Code), term = (string?)null }))
            .Concat(outcome.UnknownTerms.Select(u => new { document = u.Document, path = u.Path, code = Code(DocumentFindingCode.UnknownTerm), term = (string?)u.Term })),
    };

    private static object AppliedView(ContractImportOutcome outcome) => new
    {
        dryRun = false,
        applied = true,
        planHash = outcome.Plan.PlanHash,
        runId = outcome.Applied!.RunId,
        contractsWritten = outcome.Applied.Contracts,
        proposalsStored = outcome.Applied.Proposals,
        counts = Counts(outcome.Plan),
        notApplied = NotApplied(outcome.Plan),
    };

    private static object Counts(ContractPlan plan) => new
    {
        apply = plan.Items.Count(i => i.Action == PlanAction.Apply && !i.IsUnappliedControl),
        notApplied = plan.Items.Count(i => i.IsUnappliedControl),
        propose = plan.Items.Count(i => i.Action == PlanAction.Propose),
        unchanged = plan.Items.Count(i => i.Action == PlanAction.Unchanged),
        ignored = plan.Items.Count(i => i.Action == PlanAction.Ignored),
        reject = plan.Items.Count(i => i.Action == PlanAction.Reject),
    };

    private static object ItemView(PlanItem item) => new
    {
        document = item.Document,
        path = item.Path,
        table = item.Table,
        column = item.Column,
        action = item.IsUnappliedControl ? "NOT_APPLIED" : Code(item.Action),
        field = item.Field,
        oldValue = item.HasCatalogText ? null : item.OldValue,
        newValue = item.NewValue,
        reason = item.ReasonCode,
        justification = item.Justification,
    };

    private static IEnumerable<object> NotApplied(ContractPlan plan) => plan.Items
        .Where(i => i.IsUnappliedControl)
        .GroupBy(i => i.Field, StringComparer.Ordinal)
        .Select(g => new { field = g.Key, count = g.Count(), reason = NoWritePath });

    private static List<object> Rejections(ContractImportOutcome outcome) =>
    [
        .. outcome.Documents.Where(d => d.Rejection is not null).Select(d => (object)new
        {
            document = d.Index,
            documentPath = d.Path,
            path = d.Rejection!.Path,
            code = Code(d.Rejection.Code),
            detail = d.Rejection.YamlError is { } yaml ? Code(yaml) : null,
            line = d.Rejection.Line,
            column = d.Rejection.Column,
            allowedValues = d.Rejection.AllowedValues,
        }),
        .. outcome.Plan.Items.Where(i => i.Action == PlanAction.Reject).Select(i => (object)new
        {
            document = i.Document,
            documentPath = outcome.Documents[i.Document].Path,
            path = i.Path,
            code = i.ReasonCode,
            detail = i.ReasonCode == PlanReasons.AmbiguousTable ? AmbiguousTable : null,
            table = i.Table,
            field = i.Field,
            oldValue = i.OldValue,
            newValue = i.NewValue,
        }),
    ];

    internal static string Code<T>(T value) where T : struct, Enum => JsonNamingPolicy.SnakeCaseUpper.ConvertName(value.ToString());

    [GeneratedRegex(@"\A[0-9a-fA-F]{7,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    internal static partial Regex Commit();

    /// <summary>
    /// The answer of a dry run. It is not one of the results the host keeps for an <c>Idempotency-Key</c>, so a plan is computed every time and never
    /// replayed as the answer of an apply.
    /// </summary>
    internal sealed class PlanResult(object view) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext) => Results.Ok(view).ExecuteAsync(httpContext);
    }
}
