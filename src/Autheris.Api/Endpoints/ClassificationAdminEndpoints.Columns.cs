namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

public static partial class ClassificationAdminEndpoints
{
    private static IEndpointRouteBuilder MapClassificationColumnEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPatch(ColumnRoute + "/classification", PatchColumnClassificationAsync)
        .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
        .WithAudit(AuditLevel.Full, AuditEventTypes.ColumnClassificationChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapPut(ColumnRoute + "/mask-overrides/{code}", async (
            string columnId,
            string code,
            MaskRuleRequest? body,
            string? scope,
            HttpContext http,
            [FromServices] IClassificationAdminService service,
            [FromServices] IGovernanceCapabilities capabilities,
            [FromServices] IGovernanceDomainRepository domainRepo,
            [FromServices] IClassificationRepository classificationRepo,
            [FromServices] ITableMetadataRepository tableMetadataRepo,
            CancellationToken ct) =>
        {
            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (body is null || !TryParseMaskRule(body, out var input))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The mask override is not valid.", http);
            }

            if (await AuthorizeColumnWriteAsync(http, columnId, capabilities, domainRepo, classificationRepo, tableMetadataRepo, ct).ConfigureAwait(false) is { } denied)
            {
                return denied;
            }

            var result = await service.UpsertMaskOverrideAsync(
                BuildColumnCaller(http), columnId, ClassificationAdminService.ParseOverrideCode(code), input, parsedScope, ct).ConfigureAwait(false);
            return ToResult(result, http, static o => new
            {
                scope = o.Scope,
                columnId = o.TableColumnId,
                code = o.Code,
                maskFunction = ClassificationMaskFunctions.ToCode(o.MaskFunction),
                keyRef = o.KeyRef,
                catalogText = ClassificationCatalogTextVisibilities.ToCode(o.CatalogText)
            });
        })
        .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
        .WithAudit(AuditLevel.Full, AuditEventTypes.MaskOverrideChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapDelete(ColumnRoute + "/mask-overrides/{code}", async (
            string columnId,
            string code,
            string? scope,
            HttpContext http,
            [FromServices] IClassificationAdminService service,
            [FromServices] IGovernanceCapabilities capabilities,
            [FromServices] IGovernanceDomainRepository domainRepo,
            [FromServices] IClassificationRepository classificationRepo,
            [FromServices] ITableMetadataRepository tableMetadataRepo,
            CancellationToken ct) =>
        {
            if (!TryParseScope(scope, out var parsedScope))
            {
                return InvalidScope(http);
            }

            if (await AuthorizeColumnWriteAsync(http, columnId, capabilities, domainRepo, classificationRepo, tableMetadataRepo, ct).ConfigureAwait(false) is { } denied)
            {
                return denied;
            }

            var result = await service.DeleteMaskOverrideAsync(
                BuildColumnCaller(http), columnId, ClassificationAdminService.ParseOverrideCode(code), parsedScope, ct).ConfigureAwait(false);
            return result.IsOk ? Results.NoContent() : ToResult(result, http, static _ => new { });
        })
        .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
        .WithAudit(AuditLevel.Full, AuditEventTypes.MaskOverrideChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        return app;
    }

    internal static async Task<IResult> PatchColumnClassificationAsync(
        string columnId,
        string? scope,
        HttpContext http,
        [FromServices] IColumnClassificationService service,
        CancellationToken ct)
    {
        var security = EndpointSecurity.GetSecurityContext(http);
        if (!security.IsAuthenticated || security.TenantClaimInvalid)
        {
            return ApiProblems.Unauthorized(httpContext: http);
        }

        if (!TryParseScope(scope, out var parsedScope))
        {
            return InvalidScope(http);
        }

        if (!DryRunQuery.TryRead(http, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        DryRunQuery.MarkAudit(http, dryRun);

        // A malformed body is reported by the service only after it has authorized the caller for the column.
        ColumnClassificationEdit edit;
        try
        {
            var body = await http.Request.ReadFromJsonAsync<JsonElement>(ct).ConfigureAwait(false);
            edit = ColumnClassificationEdit.FromJson(body);
        }
        catch (JsonException)
        {
            edit = ColumnClassificationEdit.Malformed("The request body is not valid JSON.");
        }
        catch (InvalidOperationException)
        {
            edit = ColumnClassificationEdit.Malformed("The request body must be a JSON object.");
        }

        var result = await service.ApplyAsync(
            ColumnClassificationCaller.Manual(security, parsedScope), ColumnRef.ById(columnId), edit, dryRun, ct).ConfigureAwait(false);
        return result.Status switch
        {
            DomainServiceStatus.Ok => Results.Ok(ToColumnClassificationResponse(result.Value!)),
            DomainServiceStatus.NotFound => ApiProblems.NotFound(result.ErrorCode ?? ClassificationAdminErrorCodes.ColumnNotFound, result.ErrorMessage ?? "The column was not found.", http),
            DomainServiceStatus.Forbidden => ApiProblems.Forbidden(result.ErrorCode ?? ApiErrorCodes.AccessDenied, "The caller is not permitted to perform this classification change.", http),
            _ => ApiProblems.Unprocessable(result.ErrorCode ?? ApiErrorCodes.UnprocessableEntity, result.ErrorMessage ?? "The classification change is not valid.", http)
        };
    }

    private static object ToColumnClassificationResponse(ColumnClassificationOutcome outcome) => new
    {
        columnId = outcome.ColumnId,
        outcome = outcome.Outcome.ToString(),
        dryRun = outcome.DryRun,
        codes = outcome.State.Codes.Select(static c => new { scope = c.Scope, code = c.Code, source = c.Source }).ToArray(),
        protection = outcome.State.Protection is { } p
            ? new { @class = p.Class?.ToCanonicalName(), maskCategory = p.MaskCategory, source = p.Source }
            : null
    };

    private static ClassificationAdminCaller BuildColumnCaller(HttpContext http) =>
        BuildCaller(http) with { IsContainerOwnerAuthorized = true };

    private static async Task<IResult?> AuthorizeColumnWriteAsync(
        HttpContext http,
        string columnId,
        IGovernanceCapabilities capabilities,
        IGovernanceDomainRepository domainRepo,
        IClassificationRepository classificationRepo,
        ITableMetadataRepository tableMetadataRepo,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(columnId))
        {
            return ApiProblems.BadRequest(ClassificationAdminErrorCodes.Invalid, "The column id is required.", http);
        }

        var table = await classificationRepo.GetTableIdentifierByColumnIdAsync(columnId, ct).ConfigureAwait(false);
        if (table is null)
        {
            return ApiProblems.NotFound(ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.", http);
        }

        var meta = await tableMetadataRepo.GetTableMetadataAsync(table.Value, ct).ConfigureAwait(false);
        if (meta is null)
        {
            return ApiProblems.NotFound(ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.", http);
        }

        var security = EndpointSecurity.GetSecurityContext(http);
        TenantId objectTenant;
        if (!string.IsNullOrWhiteSpace(meta.OwnerTenantId) && !ClassificationScopes.IsGlobal(meta.OwnerTenantId))
        {
            if (!TenantId.TryParse(meta.OwnerTenantId, out objectTenant))
            {
                return ApiProblems.NotFound(ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.", http);
            }
        }
        else if (security.ResolvedTenant is { } resolvedTenant && resolvedTenant.Value is not null)
        {
            objectTenant = resolvedTenant;
        }
        else
        {
            return ApiProblems.Forbidden(ClassificationAdminErrorCodes.AuthorityRequired, "The caller is not permitted to perform this classification change.", http);
        }

        var containerDefaults = await domainRepo.GetContainerForTableAsync(objectTenant, meta.Table.Id, ct).ConfigureAwait(false);
        var containerRef = containerDefaults.IsValid ? containerDefaults.Container : ContainerDefaults.Unassigned.Container;

        if (!await capabilities.CanClassifyAsync(security, containerRef, objectTenant, ct).ConfigureAwait(false))
        {
            if (security.ResolvedTenant is { } callerTenant && objectTenant != callerTenant)
            {
                return ApiProblems.NotFound(ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.", http);
            }

            return ApiProblems.Forbidden(ClassificationAdminErrorCodes.AuthorityRequired, "The caller is not permitted to perform this classification change.", http);
        }

        return null;
    }
}
