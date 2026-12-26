namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Data products: administration API. Creation authority is decided by <see cref="ProductAuthorityService"/> (ownership of every
/// base object, data-source ownership, <c>DataProductAdmin</c>); the product owner only manages its own product. The sync role is limited
/// to the sync endpoints and is refused here.
/// </summary>
public static partial class ProductEndpoints
{
    private const int MaxBodyBytes = 256 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { Autheris.Api.Serialization.ApiJson.CreateEnumConverter() }
    };

    public static IEndpointRouteBuilder MapProductEndpoints(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var group = app.MapGroup("/api/v1/products")
            .WithIngressTransport(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Full, AuditEventTypes.ProductDefinitionChanged);

        group.MapGet("/", (HttpContext context, DataProductService service) => ListAsync(context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapGet("{productId}", (string productId, HttpContext context, DataProductService service) => GetAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapPut("{productId}", (string productId, HttpContext context, DataProductService service) => PutAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithIfMatch();
        group.MapPut("{productId}/owner-group", (string productId, HttpContext context, DataProductService service) => SetOwnerGroupAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithIfMatch()
            .WithAudit(AuditLevel.Full, AuditEventTypes.OwnerGroupAssigned);
        group.MapPost("{productId}/retire", (string productId, HttpContext context, DataProductService service) => RetireAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Full, AuditEventTypes.ProductRetired);
        group.MapPut("{productId}/settings", (string productId, HttpContext context, DataProductService service) => SettingsAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithIfMatch()
            .WithAudit(AuditLevel.Full, AuditEventTypes.ProductSettingsChanged);
        group.MapPost("{productId}/columns/{column}/classification", (string productId, string column, HttpContext context, DataProductService service) => ClassifyAsync(productId, column, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithRequestBodyLimit(MaxBodyBytes)
            .WithAudit(AuditLevel.Full, AuditEventTypes.ProductColumnClassificationChanged);

        MapDiscoveryRoutes(group);
        MapSyncRoutes(app, group);

        return app;
    }

    internal sealed record LoadBody(LoadMode Mode, int TtlMinutes = 0, int? IntervalMinutes = null, int IdleDropMinutes = 0, int? MaxStalenessMinutes = null)
    {
        public LoadSettings ToModel() => new(Mode, TtlMinutes, IntervalMinutes is { } m ? TimeSpan.FromMinutes(m) : null, IdleDropMinutes, MaxStalenessMinutes);
    }

    internal sealed record LimitsBody(long MaxRows = 0, long MaxBytes = 0, int MaxRuntimeSeconds = 0);

    internal sealed record PutBody(
        DataProductKind Kind,
        string? Definition,
        string? OwnerGroupSid,
        LoadBody? Load,
        LimitsBody? Limits,
        string? Description,
        string? DefaultClass = null,
        string? Visibility = null);

    internal sealed record OwnerGroupBody(string? OwnerGroupSid);

    internal sealed record SettingsBody(string? Description, LoadBody? Load);

    internal sealed record ClassifyBody(ProductColumnClass Class, string? Reason);

    /// <summary>The caller of a product route, or null when it must be refused (the sync role is limited to the sync endpoints).</summary>
    private static ProductCaller? CallerOf(SecurityPrincipalContext security) =>
        ProductAuthorityService.ForRestRoute(security.UserSid, Autheris.Application.Security.ControlPlanePrivileges.DataProductRolesOf(security), security);

    /// <summary>
    /// Parses the routed product id before any caller check or lookup. A malformed id is 400 with a fixed body (the input is never echoed); the audit
    /// target is the canonical id, or a fixed literal when the id does not parse.
    /// </summary>
    private static Task<IResult> WithProductAsync(string productId, HttpContext context, Func<string, string, Task<IResult>> action)
    {
        var audit = context.Features.Get<AuditContext>();
        if (!ProductId.TryParse(productId, out var schema, out var name))
        {
            audit?.Describe(CatalogApiEndpoints.InvalidIdentifierAuditTarget);
            return Task.FromResult(ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The product identifier is invalid.", context));
        }

        audit?.Describe(ProductId.Format(schema, name));
        return action(schema, name);
    }

    private static async Task<IResult> RunAsync(HttpContext context, Func<ProductCaller, Task<IResult>> action)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        var caller = CallerOf(security);
        if (caller is null)
        {
            return ApiProblems.Forbidden(ProductErrorCodes.CreationNotAuthorized, "The synchronisation identity may only call the synchronisation endpoints.", context);
        }

        return await MapErrorsAsync(() => action(caller), context).ConfigureAwait(false);
    }

    private static async Task<IResult> MapErrorsAsync(Func<Task<IResult>> action, HttpContext context)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (ProductException ex)
        {
            return ex.Failure switch
            {
                ProductFailure.NotFound => ApiProblems.NotFound(ex.Code, "The data product was not found.", context),
                ProductFailure.Conflict => ApiProblems.Conflict(ex.Code, "The data product operation conflicts with its current state.", context),
                ProductFailure.Invalid => ApiProblems.Unprocessable(ex.Code, "The data product request is invalid.", context),
                _ when ex.Code == ProductErrorCodes.OwnerMustDiffer => ApiProblems.Unprocessable(ex.Code, "The product owner must differ from the creator.", context),
                _ => ApiProblems.Forbidden(ex.Code, "The caller is not allowed to perform this data product operation.", context)
            };
        }
        catch (ResourcePreconditionFailedException)
        {
            return IfMatchPrecondition.Failed(context);
        }
        catch (ProductSyncRejectedException ex)
        {
            return ApiProblems.Unprocessable(
                ApiErrorCodes.ProductSyncRejected,
                $"The commit was rejected ({ex.Reason}{(ex.FileIndex >= 0 ? $", file {ex.FileIndex}" : string.Empty)}{(ex.ProductCode is null ? string.Empty : $", {ex.ProductCode}")}{(ex.Detail is null ? string.Empty : $": {ex.Detail}")}); nothing was applied.",
                context,
                SyncRejectionProblem.Extensions(ex.Reason, ex.FileIndex));
        }
        catch (Autheris.Application.Catalog.Sync.HttpApiSyncPartialApplyException ex)
        {
            ApiProblems.LogFailure(context, ex, Autheris.Application.Catalog.Sync.HttpApiSyncPartialApplyException.StableCode);
            return BuildHttpApiPartialApplyResult(ex.Compensation);
        }
        catch (Autheris.Application.Catalog.Sync.HttpApiSyncRejectedException ex)
        {
            var filePart = ex.FileIndex is >= 0 ? $", file {ex.FileIndex}" : string.Empty;
            return ApiProblems.Unprocessable(
                ApiErrorCodes.HttpApiSyncRejected,
                $"The commit was rejected ({ex.Reason}{filePart}); nothing was applied.",
                context,
                SyncRejectionProblem.Extensions(ex.Reason, ex.FileIndex));
        }
        catch (JsonException ex)
        {
            ApiProblems.LogFailure(context, ex, ApiErrorCodes.InvalidJson);
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidJson, "The request body is not valid JSON.", context);
        }
        catch (InvalidCursorException)
        {
            // Tampered, foreign and malformed cursors share one fixed answer.
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidCursor, "The cursor is invalid.", context);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            ApiProblems.LogFailure(context, ex, ApiErrorCodes.BadRequest);
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The request is invalid.", context);
        }
    }

    private static async Task<T> ReadAsync<T>(HttpContext context) =>
        await JsonSerializer.DeserializeAsync<T>(context.Request.Body, JsonOptions, context.RequestAborted).ConfigureAwait(false)
        ?? throw new ArgumentException("The request body is empty.");

    internal static object View(DataProduct p) => new
    {
        id = p.Id,
        product_id = ProductId.Format(p.Schema, p.Name),
        schema = p.Schema,
        name = p.Name,
        kind = p.Kind.ToWire(),
        definition = p.Definition,
        definition_hash = p.DefinitionHash,
        base_objects = p.BaseObjects.Select(static o => o.ToString()),
        columns = p.Columns.Select(static c => new
        {
            name = c.Name,
            data_type = c.DataType,
            @class = c.Class.ToWire(),
            lineage = c.Lineage.Select(static l => new { table = l.Table.ToString(), column = l.Column }),
            declassified_by = c.DeclassifiedBy,
            declassification_reason = c.DeclassificationReason
        }),
        created_by = p.CreatedBy.Value,
        authority = p.Authority.ToWire(),
        status = p.Status.ToWire(),
        managed_by = p.ManagedBy,
        load = p.Load,
        limits = p.Limits,
        description = p.Description,
        owner_group_sid = p.OwnerGroupSid?.Value,
        default_class = p.DefaultClass?.ToCanonicalName(),
        visibility = p.Visibility.ToCanonicalName(),
        version = p.Version,
        created_at = p.CreatedAt,
        updated_at = p.UpdatedAt
    };
}
