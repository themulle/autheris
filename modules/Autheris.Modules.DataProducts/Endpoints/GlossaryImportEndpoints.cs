namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Glossaries;
using Autheris.Modules.DataProducts.Plan;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

/// <summary>The import route of a glossary. It follows the contract import: same caller, dry run by default, plan hash, limits and shared import slots.</summary>
internal static class GlossaryImportEndpoints
{
    private const string TooLarge = "The import request is too large.";

    public static void Map(RouteGroupBuilder group, long maxRequestBytes)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapPost("/glossary/import", ImportAsync)
            .RequireAuthorization(ContractResultEndpoints.ProductSyncPolicy)
            .WithModuleRequestBodyLimit(maxRequestBytes)
            .WithModuleAudit(AuditLevel.Full, AuditEventTypes.GlossaryImportApplied)
            .WithModuleIdempotencyKey();
    }

    internal sealed record RequestBody(string? Commit, string? Repository, string? PlanHash, ContractImportEndpoints.DocumentBody? Document);

    internal static async Task<IResult> ImportAsync(
        HttpContext context,
        [FromServices] GlossaryImportService service,
        [FromServices] IOptions<DataProductsModuleOptions> options,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var audit = context.Features.Get<AuditContext>();
        if (!ContractImportEndpoints.TryReadDryRun(context.Request, out var dryRun))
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

        if (!await ContractImportEndpoints.Gate.WaitAsync(TimeSpan.Zero, ct).ConfigureAwait(false))
        {
            return requestContext.Problem(StatusCodes.Status429TooManyRequests, ModuleErrorCodes.GlossaryImportBusy, "Other imports are running. Retry later.", context);
        }

        try
        {
            return requestContext.TryApplyBodyLimit(context.Request, options.Value.MaxRequestBytes, TooLarge)
                ?? await requestContext.WithBodyLimitAsync(() => RunAsync(context, service, requestContext, audit, sid, dryRun, ct), TooLarge).ConfigureAwait(false);
        }
        finally
        {
            ContractImportEndpoints.Gate.Release();
        }
    }

    private static async Task<IResult> RunAsync(
        HttpContext context, GlossaryImportService service, IModuleRequestContext requestContext, AuditContext? audit, Sid sid, bool dryRun, CancellationToken ct)
    {
        RequestBody? body;
        try
        {
            body = await JsonSerializer.DeserializeAsync<RequestBody>(context.Request.Body, ContractImportEndpoints.Json, ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            body = null;
        }

        if (body?.Document?.Content is not { } content
            || (body.Commit is { } commit && !ContractImportEndpoints.Commit().IsMatch(commit))
            || !ContractImportEndpoints.TryText(body.Repository, out var repository)
            || !ContractImportEndpoints.TryText(body.Document.Path, out var path))
        {
            return requestContext.BadRequest(ModuleErrorCodes.BadRequest, "The import request is invalid.", context);
        }

        var outcome = await service.ImportAsync(new GlossaryImportRequest(content, path, body.Commit, repository, body.PlanHash, dryRun), context.User, sid, ct).ConfigureAwait(false);
        if (audit is not null)
        {
            audit.Describe("glossary.import");
            audit.AdditionalDetails["commit"] = body.Commit;
            audit.AdditionalDetails["plan_hash"] = outcome.PlanHash;
            audit.AdditionalDetails["glossary_id"] = outcome.Glossary?.Id;
            audit.AdditionalDetails["terms_removed"] = outcome.Items.Count(i => i.Action == GlossaryChange.Remove);
            audit.AdditionalDetails["written"] = outcome.Written;
        }

        switch (outcome.Status)
        {
            case ContractImportStatus.Planned:
                return new ContractImportEndpoints.PlanResult(View(outcome, path, dryRun: true));
            case ContractImportStatus.Applied:
                return Results.Ok(View(outcome, path, dryRun: false));
            case ContractImportStatus.Conflict:
                audit?.Deny("GLOSSARY_CHANGED", AuditEventTypes.GlossaryImportRejected);
                return requestContext.Problem(
                    StatusCodes.Status409Conflict, ModuleErrorCodes.GlossaryImportConflict, "The glossary was changed during the import. Plan the import again.", context);
            default:
                var reason = ContractImportEndpoints.Code(outcome.Status);
                audit?.Deny(reason, AuditEventTypes.GlossaryImportRejected);
                return requestContext.Problem(
                    StatusCodes.Status422UnprocessableEntity,
                    ModuleErrorCodes.GlossaryImportRejected,
                    "The import was refused and nothing was written.",
                    context,
                    new Dictionary<string, object?> { ["reason"] = reason, ["rejections"] = Rejections(outcome) });
        }
    }

    private static object View(GlossaryImportOutcome outcome, string? path, bool dryRun) => new
    {
        dryRun,
        applied = !dryRun,
        written = outcome.Written,
        applicable = outcome.PlanHash is not null,
        planHash = outcome.PlanHash,
        glossary = outcome.Glossary is { } glossary ? new { path, id = glossary.Id, version = glossary.Version, terms = glossary.Concepts.Count } : null,
        counts = new
        {
            add = outcome.Items.Count(i => i.Action == GlossaryChange.Add),
            change = outcome.Items.Count(i => i.Action == GlossaryChange.Change),
            remove = outcome.Items.Count(i => i.Action == GlossaryChange.Remove),
            unchanged = outcome.Unchanged,
        },
        items = outcome.Items.Select(i => new
        {
            term = i.Term,
            action = ContractImportEndpoints.Code(i.Action),
            status = i.Status is { } status ? ContractImportEndpoints.Code(status) : null,
            affectedTables = i.AffectedTables,
        }),
        rejections = Rejections(outcome),
        findings = outcome.Findings.Select(f => new { path = f.Path, code = ContractImportEndpoints.Code(f.Code) }),
    };

    // The import covers every glossary, so its caller may know in which one a term is.
    private static List<object> Rejections(GlossaryImportOutcome outcome) => outcome.Rejection is { } r
        ?
        [
            new
            {
                path = r.Path,
                code = ContractImportEndpoints.Code(r.Code),
                detail = r.YamlError is { } yaml ? ContractImportEndpoints.Code(yaml) : null,
                line = r.Line,
                column = r.Column,
                allowedValues = r.AllowedValues,
            },
        ]
        : [.. outcome.Conflicts.Select(c => (object)new { code = "TERM_IN_OTHER_GLOSSARY", term = c.Term, glossaryId = c.GlossaryId })];
}
