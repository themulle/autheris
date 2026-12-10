namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

public static partial class UsageEndpoints
{
    public sealed record CreateTariffVersionHttpRequest(
        DateOnly ValidFrom,
        decimal BasePerQuery = 0m,
        decimal PerRow = 0m,
        decimal PerMib = 0m,
        decimal PerComputeSecond = 0m,
        decimal PerAnalysisCost = 0m,
        decimal SourceCostFactor = 0m,
        string? SourceCostUnit = null,
        string UnitLabel = "credits",
        short ComputeBasis = 0,
        string Reason = "",
        DateOnly? ValidUntil = null);

    private const string TariffScope = "The route also serves the cluster-wide bucket (scope=global); the handler requires the tenant header for the tenant form.";

    private static void MapTariffEndpoints(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/usage/tariffs", (
            HttpContext httpContext,
            [FromServices] IUsageTariffService tariffService,
            string? dataSource = null,
            string? at = null,
            string? scope = null,
            CancellationToken ct = default) =>
            HandleGetTariffsAsync(httpContext, tariffService, dataSource, at, scope, ct))
        .RequireAuthorization(GatewayPolicies.UsageAdmin)
        .WithTenantSelectionInHandler(TariffScope)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Usage");

        app.MapGet("/api/v1/usage/tariffs/{dataSource}/versions", (
            string dataSource,
            HttpContext httpContext,
            [FromServices] IUsageTariffService tariffService,
            string? scope = null,
            CancellationToken ct = default) =>
            HandleGetTariffVersionsAsync(dataSource, httpContext, tariffService, scope, ct))
        .RequireAuthorization(GatewayPolicies.UsageAdmin)
        .WithTenantSelectionInHandler(TariffScope)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead)
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Usage");

        app.MapPost("/api/v1/usage/tariffs/{dataSource}/versions", (
            string dataSource,
            CreateTariffVersionHttpRequest? request,
            HttpContext httpContext,
            [FromServices] IUsageTariffService tariffService,
            string? scope = null,
            CancellationToken ct = default) =>
            HandleAddTariffVersionAsync(dataSource, request, httpContext, tariffService, scope, ct))
        .RequireAuthorization(GatewayPolicies.UsageAdmin)
        .WithTenantSelectionInHandler(TariffScope)
        .WithAudit(AuditLevel.Full, AuditEventTypes.UsageTariffVersionAdded)
        .WithIfMatch()
        .WithIngressTransport(DataSourceTransportFlags.Rest)
        .WithTags("Usage");
    }

    private const string GlobalTariffScope = "global";

    /// <summary>Entity tag of the version list of one scope and data source: its latest version number; null while it has none.</summary>
    internal static string? TariffListETag(IReadOnlyList<UsageTariffVersion> versions, string targetTenant)
    {
        var latest = 0;
        foreach (var version in versions)
        {
            if (string.Equals(version.TenantId, targetTenant, StringComparison.Ordinal) && version.Version > latest)
            {
                latest = version.Version;
            }
        }

        return latest == 0 ? null : ContentEntityTag.Format(latest);
    }

    private static IResult? CheckTariffScope(HttpContext httpContext, string? scope, out bool global)
    {
        global = false;
        if (scope is not null
            && EndpointSecurity.ValidateBucketScope(httpContext, scope, GlobalTariffScope, "Only a canonical ClusterAdmin may use the global tariff scope.") is { } problem)
        {
            return problem;
        }

        var query = httpContext.Request.Query;
        if (query.ContainsKey("tenant") || query.ContainsKey("tenantId"))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "Query parameter 'tenant' is not supported; use the X-Tenant-ID header or scope=global.", httpContext);
        }

        global = scope is not null;

        // The tenant form acts on the request tenant: a ClusterAdmin names it with the tenant header (the global bucket takes none).
        return global ? null : EndpointSecurity.RequireTenantSelectionForClusterAdmin(httpContext);
    }

    internal static async Task<IResult> HandleGetTariffsAsync(
        HttpContext httpContext,
        IUsageTariffService tariffService,
        string? dataSource = null,
        string? at = null,
        string? scope = null,
        CancellationToken ct = default)
    {
        if (CheckTariffScope(httpContext, scope, out bool global) is { } scopeProblem)
        {
            return scopeProblem;
        }

        var targetTenant = global ? TenantId.Platform : EndpointSecurity.GetRequestTenant(httpContext);
        bool filterWildcardOnly = global;

        var timeProvider = httpContext.RequestServices?.GetService<TimeProvider>() ?? TimeProvider.System;
        DateOnly atDate;
        if (string.IsNullOrWhiteSpace(at))
        {
            atDate = DateOnly.FromDateTime(timeProvider.GetUtcNow().UtcDateTime);
        }
        else if (!DateOnly.TryParseExact(at.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out atDate))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "Query parameter 'at' must be a UTC date in yyyy-MM-dd format.", httpContext);
        }

        var tariffs = await tariffService.GetEffectiveTariffsAsync(targetTenant, atDate, dataSource, ct).ConfigureAwait(false);
        if (filterWildcardOnly)
        {
            tariffs = tariffs.Where(t => string.Equals(t.TenantId, "*", StringComparison.Ordinal)).ToList();
        }

        httpContext.Response.Headers.CacheControl = "no-store";
        return Results.Ok(new { effectiveAt = atDate, tariffs });
    }

    internal static async Task<IResult> HandleGetTariffVersionsAsync(
        string dataSource,
        HttpContext httpContext,
        IUsageTariffService tariffService,
        string? scope = null,
        CancellationToken ct = default)
    {
        if (CheckTariffScope(httpContext, scope, out bool global) is { } scopeProblem)
        {
            return scopeProblem;
        }

        string targetTenant = global ? "*" : EndpointSecurity.GetRequestTenant(httpContext).Value;
        if (string.IsNullOrWhiteSpace(dataSource))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "DataSource is required.", httpContext);
        }

        var versions = await tariffService.GetVersionsAsync(targetTenant, dataSource, ct).ConfigureAwait(false);
        if (TariffListETag(versions, targetTenant) is { } eTag)
        {
            httpContext.Response.Headers.ETag = IfMatchPrecondition.ToETag(eTag);
        }

        httpContext.Response.Headers.CacheControl = "no-store";
        return Results.Ok(new { dataSource = dataSource.Trim(), versions });
    }

    internal static async Task<IResult> HandleAddTariffVersionAsync(
        string dataSource,
        CreateTariffVersionHttpRequest? request,
        HttpContext httpContext,
        IUsageTariffService tariffService,
        string? scope = null,
        CancellationToken ct = default)
    {
        if (CheckTariffScope(httpContext, scope, out bool global) is { } scopeProblem)
        {
            return scopeProblem;
        }

        if (request is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidJson, "A JSON tariff version payload is required.", httpContext);
        }

        string? callerIdentity = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(callerIdentity))
        {
            return ApiProblems.Unauthorized(detail: "An authenticated caller identity is required.", httpContext: httpContext);
        }

        string targetTenant = global ? "*" : EndpointSecurity.GetRequestTenant(httpContext).Value;
        if (string.Equals(dataSource.Trim(), "*", StringComparison.Ordinal) && !EndpointSecurity.IsCanonicalClusterAdmin(httpContext.User))
        {
            return ApiProblems.Forbidden(
                ApiErrorCodes.AccessDenied,
                "Only a canonical ClusterAdmin may add wildcard data source tariff versions.",
                httpContext);
        }

        if (!IfMatchPrecondition.TryRead(httpContext, required: false, out var ifMatch, out var ifMatchError))
        {
            return ifMatchError!;
        }

        try
        {
            // The version list is the guarded state: a version added since the caller's read fails the precondition.
            if (ifMatch is not null)
            {
                var current = await tariffService.GetVersionsAsync(targetTenant, dataSource, ct).ConfigureAwait(false);
                if (!EntityTagMatch.Matches(ifMatch, TariffListETag(current, targetTenant)))
                {
                    return IfMatchPrecondition.Failed(httpContext);
                }
            }

            var command = new CreateUsageTariffVersionRequest(
                TenantId: targetTenant,
                DataSource: dataSource,
                ValidFrom: request.ValidFrom,
                BasePerQuery: request.BasePerQuery,
                PerRow: request.PerRow,
                PerMib: request.PerMib,
                PerComputeSecond: request.PerComputeSecond,
                PerAnalysisCost: request.PerAnalysisCost,
                SourceCostFactor: request.SourceCostFactor,
                SourceCostUnit: request.SourceCostUnit,
                UnitLabel: request.UnitLabel,
                ComputeBasis: request.ComputeBasis,
                CreatedBy: callerIdentity,
                Reason: request.Reason,
                ValidUntil: request.ValidUntil,
                TraceId: httpContext.TraceIdentifier);

            var created = await tariffService.AddVersionAsync(command, ct).ConfigureAwait(false);
            httpContext.Response.Headers.ETag = IfMatchPrecondition.ToETag(ContentEntityTag.Format(created.Version));
            return Results.Created($"/api/v1/usage/tariffs/{Uri.EscapeDataString(created.DataSource)}/versions", created);
        }
        catch (UsageTariffValidationException ex)
        {
            var logger = (httpContext.RequestServices?.GetService(typeof(Microsoft.Extensions.Logging.ILoggerFactory)) as Microsoft.Extensions.Logging.ILoggerFactory)
                ?.CreateLogger("Autheris.Api.Endpoints.UsageEndpoints");
            if (logger is not null) Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, ex, "Usage tariff request validation failed.");
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The usage tariff request is invalid.", httpContext);
        }
        catch (AuditUnavailableException)
        {
            return ApiProblems.ServiceUnavailable(
                ApiErrorCodes.UsageAuditUnavailable,
                "The audit store is temporarily unavailable. Retry later.",
                httpContext);
        }
    }
}
