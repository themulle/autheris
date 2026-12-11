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
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.ColumnClassificationChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapPut(ColumnRoute + "/mask-overrides/{code}", PutColumnMaskOverrideAsync)
        .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.MaskOverrideChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        app.MapDelete(ColumnRoute + "/mask-overrides/{code}", DeleteColumnMaskOverrideAsync)
        .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
        .WithTenantSelectionInHandler(GlobalOrTenantScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.MaskOverrideChanged)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Governance");

        return app;
    }

    internal static async Task<IResult> PutColumnMaskOverrideAsync(
        string columnId,
        string code,
        MaskRuleRequest? body,
        string? scope,
        HttpContext http,
        [FromServices] IClassificationAdminService service,
        [FromServices] IGovernanceCapabilities capabilities,
        [FromServices] IGovernanceDomainRepository domainRepo,
        [FromServices] ITableMetadataRepository tableMetadataRepo,
        CancellationToken ct)
    {
        if (!TryParseScope(scope, out var parsedScope))
        {
            return InvalidScope(http);
        }

        if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
        {
            return selection;
        }

        if (body is null || !TryParseMaskRule(body, out var input))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The mask override is not valid.", http);
        }

        var (denied, address) = await AuthorizeColumnWriteAsync(http, columnId, capabilities, domainRepo, tableMetadataRepo, ct).ConfigureAwait(false);
        if (denied is not null)
        {
            return denied;
        }

        var canonicalColumnId = address!.Canonical;
        var result = await service.UpsertMaskOverrideAsync(
            BuildColumnCaller(http), address.Column.Id.ToString("D"), ClassificationAdminService.ParseOverrideCode(code), input, parsedScope, ct).ConfigureAwait(false);
        return ToResult(result, http, o => new
        {
            scope = o.Scope,
            columnId = canonicalColumnId,
            code = o.Code,
            maskFunction = ClassificationMaskFunctions.ToCode(o.MaskFunction),
            keyRef = o.KeyRef,
            catalogText = ClassificationCatalogTextVisibilities.ToCode(o.CatalogText)
        });
    }

    internal static async Task<IResult> DeleteColumnMaskOverrideAsync(
        string columnId,
        string code,
        string? scope,
        HttpContext http,
        [FromServices] IClassificationAdminService service,
        [FromServices] IGovernanceCapabilities capabilities,
        [FromServices] IGovernanceDomainRepository domainRepo,
        [FromServices] ITableMetadataRepository tableMetadataRepo,
        CancellationToken ct)
    {
        if (!TryParseScope(scope, out var parsedScope))
        {
            return InvalidScope(http);
        }

        if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
        {
            return selection;
        }

        var (denied, address) = await AuthorizeColumnWriteAsync(http, columnId, capabilities, domainRepo, tableMetadataRepo, ct).ConfigureAwait(false);
        if (denied is not null)
        {
            return denied;
        }

        var result = await service.DeleteMaskOverrideAsync(
            BuildColumnCaller(http), address!.Column.Id.ToString("D"), ClassificationAdminService.ParseOverrideCode(code), parsedScope, ct).ConfigureAwait(false);
        return result.IsOk ? Results.NoContent() : ToResult(result, http, static _ => new { });
    }

    internal static async Task<IResult> PatchColumnClassificationAsync(
        string columnId,
        string? scope,
        HttpContext http,
        [FromServices] IColumnClassificationService service,
        [FromServices] ITableMetadataRepository tables,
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

        if (RequireScopeTenantSelection(http, parsedScope) is { } selection)
        {
            return selection;
        }

        // The global-scope rule does not depend on the column, so a known and an unknown column are answered identically.
        if (parsedScope == ClassificationAdminScope.Global && !security.IsClusterAdmin)
        {
            return ColumnScopeForbiddenResult(http);
        }

        if (!DryRunQuery.TryRead(http, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        DryRunQuery.MarkAudit(http, dryRun);

        var (unresolved, address) = await ResolveColumnAsync(http, columnId, tables, ct).ConfigureAwait(false);
        if (unresolved is not null)
        {
            return unresolved;
        }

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
            ColumnClassificationCaller.Manual(security, parsedScope), ColumnRef.ById(address!.Column.Id.ToString("D")), edit, dryRun, ct).ConfigureAwait(false);
        return result.Status switch
        {
            DomainServiceStatus.Ok => Results.Ok(ToColumnClassificationResponse(result.Value!, address.Canonical)),
            DomainServiceStatus.NotFound => ColumnNotFoundResult(http),
            // Missing authority on the column is the unknown-column answer; only the existence-independent scope rule stays a 403.
            DomainServiceStatus.Forbidden when result.ErrorCode == ColumnClassificationService.AuthorityRequiredCode => ColumnNotFoundResult(http),
            DomainServiceStatus.Forbidden when result.ErrorCode == ColumnClassificationService.ScopeForbiddenCode => ColumnScopeForbiddenResult(http),
            DomainServiceStatus.Forbidden => ApiProblems.Forbidden(result.ErrorCode ?? ApiErrorCodes.AccessDenied, "The caller is not permitted to perform this classification change.", http),
            _ => ApiProblems.Unprocessable(result.ErrorCode ?? ApiErrorCodes.UnprocessableEntity, result.ErrorMessage ?? "The classification change is not valid.", http)
        };
    }

    private static object ToColumnClassificationResponse(ColumnClassificationOutcome outcome, string canonicalColumnId) => new
    {
        columnId = canonicalColumnId,
        outcome = outcome.Outcome.ToWire(),
        dryRun = outcome.DryRun,
        codes = outcome.State.Codes.Select(static c => new { scope = c.Scope, code = c.Code, source = c.Source }).ToArray(),
        protection = outcome.State.Protection is { } p
            ? new { @class = p.Class?.ToCanonicalName(), maskCategory = p.MaskCategory, source = p.Source }
            : null
    };

    private static ClassificationAdminCaller BuildColumnCaller(HttpContext http) =>
        BuildCaller(http) with { IsContainerOwnerAuthorized = true };

    private static IResult ColumnScopeForbiddenResult(HttpContext http) =>
        ApiProblems.Forbidden(ColumnClassificationService.ScopeForbiddenCode, "The caller is not permitted to perform this classification change.", http);

    private static IResult ColumnNotFoundResult(HttpContext http) =>
        ApiProblems.NotFound(ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.", http);

    /// <summary>
    /// Parses and resolves the dotted column address. A malformed address is 400 (the input is never echoed); an unknown dataset or column is the
    /// same 404 every later denial returns.
    /// </summary>
    private static async Task<(IResult? Failure, ColumnAddress? Address)> ResolveColumnAsync(
        HttpContext http,
        string columnId,
        ITableMetadataRepository tableMetadataRepo,
        CancellationToken ct)
    {
        var audit = http.Features.Get<AuditContext>();
        if (!Autheris.Domain.Common.ColumnId.TryParse(columnId, out var table, out var column))
        {
            audit?.Describe(CatalogApiEndpoints.InvalidIdentifierAuditTarget);
            return (ApiProblems.BadRequest(ClassificationAdminErrorCodes.Invalid, "The column identifier is invalid.", http), null);
        }

        var address = await ColumnIdResolver.ResolveAsync(table, column, tableMetadataRepo, ct).ConfigureAwait(false);
        if (address is null)
        {
            audit?.Describe(DatasetId.Format(table));
            return (ColumnNotFoundResult(http), null);
        }

        audit?.Describe(address.Canonical);
        return (null, address);
    }

    private static async Task<(IResult? Denied, ColumnAddress? Address)> AuthorizeColumnWriteAsync(
        HttpContext http,
        string columnId,
        IGovernanceCapabilities capabilities,
        IGovernanceDomainRepository domainRepo,
        ITableMetadataRepository tableMetadataRepo,
        CancellationToken ct)
    {
        var (failure, address) = await ResolveColumnAsync(http, columnId, tableMetadataRepo, ct).ConfigureAwait(false);
        if (failure is not null)
        {
            return (failure, null);
        }

        var meta = address!.Meta;
        var security = EndpointSecurity.GetSecurityContext(http);
        TenantId objectTenant;
        if (!string.IsNullOrWhiteSpace(meta.OwnerTenantId) && !ClassificationScopes.IsGlobal(meta.OwnerTenantId))
        {
            if (!TenantId.TryParse(meta.OwnerTenantId, out objectTenant))
            {
                return (ColumnNotFoundResult(http), null);
            }

            if (!security.IsClusterAdmin && security.ResolvedTenant != objectTenant)
            {
                return (ColumnNotFoundResult(http), null);
            }
        }
        else if (security.ResolvedTenant is { } resolvedTenant && resolvedTenant.Value is not null)
        {
            objectTenant = resolvedTenant;
        }
        else
        {
            return (ColumnNotFoundResult(http), null);
        }

        var containerDefaults = await domainRepo.GetContainerForTableAsync(objectTenant, meta.Table.Id, ct).ConfigureAwait(false);
        var containerRef = containerDefaults.IsValid ? containerDefaults.Container : ContainerDefaults.Unassigned.Container;

        // Every denial is the unknown-column answer: a guessable name must not confirm that a column exists.
        return await capabilities.CanClassifyAsync(security, containerRef, objectTenant, ct).ConfigureAwait(false)
            ? (null, address)
            : (ColumnNotFoundResult(http), null);
    }
}
