namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using Autheris.Application.Tenancy;
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Localization;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

public static partial class CatalogApiEndpoints
{
    private const string DataSourceScope = "A ClusterAdmin acts on every data source; a tenant administrator is confined to its own tenant by the service.";

    public static IEndpointRouteBuilder MapCatalogEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/catalog").WithIngressTransport(DataSourceTransportFlags.Rest);

        group.MapGet("/datasets", (
            ICatalogDiscoveryService discoveryService,
            HttpContext httpContext,
            CancellationToken ct) =>
            CatalogDiscoveryApiHelpers.ListDatasetsAsync(discoveryService, httpContext, ApplyCatalogLanguageAndVary, CreateRequestContext, ct))
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/datasets/{*datasetId}", (
            string datasetId,
            ICatalogDiscoveryService discoveryService,
            HttpContext httpContext,
            CancellationToken ct) =>
            CatalogDiscoveryApiHelpers.GetDatasetDetailAsync(datasetId, discoveryService, httpContext, ApplyCatalogLanguageAndVary, CreateRequestContext, ct))
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/containers", ListContainersAsync)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapGet("/containers/{kind}/{id:guid}", GetContainerAsync)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // Issue #802: whether the served GraphQL schema is behind the catalog. Authenticated: the answer reveals write timing.
        group.MapGet("/graphql-schema-status", (
            [Microsoft.AspNetCore.Mvc.FromServices] Autheris.GraphQL.Catalog.ICatalogSchemaFreshness? freshness,
            [Microsoft.AspNetCore.Mvc.FromServices] SchemaStatusAuditSampler? sampler,
            HttpContext httpContext,
            CancellationToken ct) => GetGraphQlSchemaStatusAsync(freshness, httpContext, sampler, ct))
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // Data sources disclose endpoint base URLs and authentication state: administrators only. A tenant-scoped GovernanceAdmin
        // is further confined to the tables of its tenant by the service. Any authenticated caller without a resolvable scope
        // (such as a tenantless GovernanceAdmin or TenantAdmin) is answered with a stable 403 instead of a 500 or empty list.
        group.MapGet("/datasources", async (
            ICatalogDiscoveryService discoveryService,
            IOptions<GatewayOptions> gatewayOptions,
            HttpContext httpContext,
            CancellationToken ct) =>
        {
            var scope = CallerScopeResolver.Resolve(httpContext.User, TenantResolver.EffectiveDefaultOf(gatewayOptions.Value.Tenancy));
            if (scope == CallerScope.None && httpContext.User.Identity?.IsAuthenticated == true)
            {
                return CallerScopeResolver.HasInvalidTenantClaim(httpContext.User)
                    ? ApiProblems.Forbidden(ApiErrorCodes.TenantClaimInvalid, "The tenant claim of the caller is invalid.", httpContext)
                    : ApiProblems.Forbidden(
                        ApiErrorCodes.TenantUnresolved,
                        "The principal has no resolvable tenant: carry a tenant claim or configure Gateway:Tenancy:DefaultTenantId.",
                        httpContext);
            }

            RequestContext context;
            if (scope == CallerScope.Global)
            {
                TenantId globalTenant;
                try
                {
                    globalTenant = EndpointSecurity.GetRequestTenant(httpContext);
                }
                catch (TenantUnresolvedException)
                {
                    globalTenant = TenantId.Platform;
                }

                context = new RequestContext(
                    globalTenant,
                    httpContext.User.GetUserSid() ?? new Sid("anonymous"),
                    httpContext.User.GetUserRoles(),
                    httpContext.TraceIdentifier,
                    httpContext.User);
            }
            else
            {
                context = CreateRequestContext(httpContext);
            }

            var datasources = await discoveryService.ListDatasourcesAsync(context, ct);
            return Results.Ok(datasources);
        })
        .RequireAuthorization(GatewayPolicies.AdminOnly)
        .WithClusterWideScope(DataSourceScope)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapPost("/datasources", RegisterDatasourceHandler)
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithClusterWideScope("The body names the domain; only a ClusterAdmin may name another tenant's domain.")
        .WithAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        group.MapGet("/search", (
            string? q,
            string? domain,
            int? limit,
            string? mode,
            ICatalogDiscoveryService discoveryService,
            HttpContext httpContext,
            CancellationToken ct) =>
            CatalogDiscoveryApiHelpers.SearchAsync(q, domain, limit, mode, discoveryService, httpContext, ApplyCatalogLanguageAndVary, CreateRequestContext, ct))
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // R-61: GET /api/v1/governance/principals?q=
        app.MapGet("/api/v1/governance/principals", async (
            string? q,
            IPrincipalResolverService resolverService,
            HttpContext httpContext,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(q))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The query parameter is required.", httpContext);
            }

            var context = CreateRequestContext(httpContext);
            var results = await resolverService.ResolvePrincipalAsync(q, context, ct);
            return Results.Ok(results);
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        // R-55: POST /api/v1/catalog/datasources/{id}/test
        group.MapPost("/datasources/{id}/test", async (
            string id,
            DatasourceTestRequest? request,
            IDatasourceTestingService testingService,
            HttpContext httpContext,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(id) || !DatasourceTestingService.IsValidDatasourceId(id))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The datasource identifier is invalid.", httpContext);
            }
            if (ResolveTenantRestriction(httpContext, out var restrictToTenant) is { } denied)
            {
                return denied;
            }

            try
            {
                var effectiveRequest = request ?? new DatasourceTestRequest();
                var result = await testingService.TestDatasourceAsync(id, effectiveRequest, httpContext.User, restrictToTenant, ct);
                return Results.Ok(result);
            }
            catch (System.Collections.Generic.KeyNotFoundException)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The datasource was not found.", httpContext);
            }
        })
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithClusterWideScope(DataSourceScope)
        .WithAudit(AuditLevel.Delegated, AuditEventTypes.DatasourceTested);

        // PUT /api/v1/catalog/datasets/{datasetId}/definition
        group.MapPut("/datasets/{datasetId}/definition", PutDatasetDefinitionHandler)
        .WithRequestBodyLimit(1024 * 1024)
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogKeyDefinitionChanged);

        // Discovery Artifacts (samples + column/table statistics)
        group.MapPut("/datasets/{datasetId}/discovery-artifacts", PutDiscoveryArtifactsHandler)
        .WithRequestBodyLimit(Autheris.Application.Catalog.Services.CatalogDiscoverySettings.HardMaxArtifactBytes)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Delegated, AuditEventTypes.CatalogDiscoveryArtifactsChanged);

        group.MapDelete("/datasets/{datasetId}/discovery-artifacts", DeleteDiscoveryArtifactsHandler)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Delegated, AuditEventTypes.CatalogDiscoveryArtifactsChanged);

        group.MapGet("/datasets/{datasetId}/samples", GetDiscoverySamplesHandler)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Delegated, AuditEventTypes.MetadataSampleRead);

        // Issue #111: dataset tags and discovery flags. RequireAuthorization() only: owners must reach the routes, so the
        // decision (admin class, owner or delegate) is taken inside DatasetCatalogAdminService.
        MapDatasetCatalogRoutes(group);

        group.MapPut("/relations/{relationId:guid}/cross-data-source", SetRelationCrossDataSourceAsync)
        .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
        .WithAudit(AuditLevel.Full, AuditEventTypes.CrossSourceOptInChanged);

        return app;
    }

    internal static async Task<IResult> SetRelationCrossDataSourceAsync(
        Guid relationId,
        SetRelationCrossDataSourceDto request,
        HttpContext context,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Common.Interfaces.ITableRelationRepository relationRepo,
        CancellationToken ct)
    {
        if (!EndpointSecurity.IsCanonicalClusterAdmin(context.User))
        {
            return ApiProblems.Forbidden(httpContext: context);
        }

        var updated = await relationRepo.SetRelationCrossDataSourceOptInAsync(relationId, request.AllowCrossDataSource, ct);
        if (!updated)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The relation was not found.");
        }
        return Results.Ok(new { relationId, allowCrossDataSource = request.AllowCrossDataSource });
    }

    private static void MapDatasetCatalogRoutes(IEndpointRouteBuilder group)
    {
        group.MapGet("/datasets/{datasetId}/catalog-settings", GetDatasetCatalogSettingsHandler)
        .RequireAuthorization()
        .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapPatch("/datasets/{datasetId}/catalog-settings", PatchDatasetCatalogSettingsHandler)
        .WithRequestBodyLimit(PatchBodyLimitBytes)
        .RequireAuthorization()
        .WithIfMatch()
        .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogSettingsChanged);
    }

    /// <summary>
    /// The one strict parse of a routed dataset address. A malformed value (a table GUID included) answers a fixed 400 that never echoes the input,
    /// and the audit target is a fixed literal; a valid value sets the canonical form as the audit target.
    /// </summary>
    internal static bool TryParseDatasetRoute(string? datasetId, HttpContext httpContext, out string canonical, out IResult? problem) =>
        TryParseDatasetRoute(datasetId, httpContext, out _, out canonical, out problem);

    /// <summary>The same strict parse, also returning the parsed identifier.</summary>
    internal static bool TryParseDatasetRoute(string? datasetId, HttpContext httpContext, out TableIdentifier parsed, out string canonical, out IResult? problem)
    {
        var audit = httpContext.Features.Get<AuditContext>();
        // A short product or semantic-model name names the object of the request tenant.
        if (!RequestCatalogNames.TryParseRoute(httpContext, datasetId, out parsed))
        {
            audit?.Describe(InvalidIdentifierAuditTarget);
            canonical = string.Empty;
            problem = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The dataset identifier is invalid.", httpContext);
            return false;
        }

        canonical = DatasetId.Format(parsed);
        audit?.Describe(canonical);
        problem = null;
        return true;
    }

    internal const string InvalidIdentifierAuditTarget = "invalid-identifier";

    internal static async Task<IResult> GetDatasetCatalogSettingsHandler(
        string datasetId,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService service,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!TryParseDatasetRoute(datasetId, httpContext, out var dataset, out var invalid))
        {
            return invalid!;
        }

        return MapCatalogResult(await service.GetAsync(httpContext.User, dataset, ct).ConfigureAwait(false), httpContext);
    }

    /// <summary>
    /// One mapping for GET and PATCH catalog-settings; NotFound has one fixed body so unknown, inactive and non-manageable datasets cannot be told
    /// apart. Every outcome is mapped explicitly: an unknown outcome is a 500, never a 200.
    /// </summary>
    private static IResult MapCatalogResult(Autheris.Application.Governance.Interfaces.DatasetCatalogResult result, HttpContext httpContext)
    {
        switch (result.Outcome)
        {
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Applied:
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Unchanged:
                var settings = result.Settings!;
                if (result.ETag is not null)
                {
                    httpContext.Response.Headers.ETag = IfMatchPrecondition.ToETag(result.ETag);
                }

                // The structural members go only to a caller that holds governance capacity; everyone else gets the catalog members alone.
                var snapshot = result.StructuralVisible ? result.Snapshot : null;
                return Results.Ok(new DatasetCatalogSettingsDto(
                    result.Table!.Value.ToString(),
                    [.. settings.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).Select(t => new DatasetTagDto(t.Tag, t.Source == DatasetTagSource.Dbt ? "dbt" : "admin"))],
                    settings.MinGroupSize,
                    settings.NonPersonal,
                    result.Warning,
                    snapshot?.RequiredFilters.Columns,
                    snapshot?.RequiredFilters.Groups,
                    snapshot?.State,
                    snapshot is null ? null : Autheris.Application.Governance.Interfaces.DatasetSettingsView.Keys(snapshot.Keys),
                    result.Protection is { } protection ? GovernanceDomainEndpoints.ToProtectionDto(protection) : null));
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Forbidden:
                return result.RequiredPolicy is { } policy
                    ? ApiProblems.Problem(
                        StatusCodes.Status403Forbidden,
                        ApiErrorCodes.AccessDenied,
                        "Access to the dataset is denied.",
                        httpContext,
                        title: "Forbidden",
                        extraExtensions: new Dictionary<string, object?> { ["requiredPolicy"] = policy })
                    : ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to the dataset is denied.");
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidTag:
                return ApiProblems.BadRequest(ApiErrorCodes.InvalidTag, "The tag is invalid.");
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.TagLimitExceeded:
                return ApiProblems.BadRequest(ApiErrorCodes.TagLimitExceeded, "The tag limit is exceeded.");
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidColumns:
                return ApiProblems.BadRequest(ApiErrorCodes.InvalidColumns, "One or more column names are invalid.");
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidRequest:
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The request is invalid.");
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidKeyDefinition:
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The table key or index definition is invalid.", httpContext);
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.PreconditionFailed:
                return IfMatchPrecondition.Failed(httpContext);
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Unavailable:
                return ApiProblems.ServiceUnavailable();
            case Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.NotFound:
                return ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The dataset was not found.");
            default:
                return ApiProblems.Problem(StatusCodes.Status500InternalServerError, ApiErrorCodes.InternalError, "The request could not be completed.", httpContext);
        }
    }

    private static IResult DatasetKeysNotFound() => ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The dataset was not found.");

    /// <summary>Resolves the tenant a governance admin is confined to (null for global scope); returns a denial result when the tenant cannot be resolved.</summary>
    private static IResult? ResolveTenantRestriction(HttpContext httpContext, out TenantId? restrictToTenant)
    {
        restrictToTenant = null;
        var gatewayOptions = (httpContext.RequestServices?.GetService(typeof(IOptions<GatewayOptions>)) as IOptions<GatewayOptions>)?.Value ?? new GatewayOptions();
        var defaultTenant = TenantResolver.EffectiveDefaultOf(gatewayOptions.Tenancy);
        var scope = CallerScopeResolver.Resolve(httpContext.User, defaultTenant);

        if (scope == CallerScope.None && httpContext.User.Identity?.IsAuthenticated == true &&
            CallerScopeResolver.HoldsGovernanceAdminRole(httpContext.User))
        {
            return CallerScopeResolver.HasInvalidTenantClaim(httpContext.User)
                ? ApiProblems.Forbidden(ApiErrorCodes.TenantClaimInvalid, "The tenant claim of the caller is invalid.", httpContext)
                : ApiProblems.Forbidden(
                    ApiErrorCodes.TenantUnresolved,
                    "The principal has no resolvable tenant: carry a tenant claim or configure Gateway:Tenancy:DefaultTenantId.",
                    httpContext);
        }

        restrictToTenant = scope == CallerScope.Tenant
            ? CallerScopeResolver.ResolutionOf(httpContext.User, defaultTenant).Tenant
            : null;

        return null;
    }

    internal static async Task<IResult> PutDiscoveryArtifactsHandler(
        string datasetId,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Catalog.Discovery.IDiscoveryArtifactService artifactService,
        [Microsoft.AspNetCore.Mvc.FromServices] Microsoft.Extensions.Options.IOptions<Autheris.Application.Catalog.Services.CatalogDiscoveryOptions>? discoveryOptions,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!TryParseDatasetRoute(datasetId, httpContext, out var dataset, out var invalid))
        {
            return invalid!;
        }

        var configuredMax = discoveryOptions?.Value.Discovery.MaxArtifactBytes ?? Autheris.Application.Catalog.Services.CatalogDiscoverySettings.HardMaxArtifactBytes;
        var hardCap = Math.Clamp(configuredMax, 1L, Autheris.Application.Catalog.Services.CatalogDiscoverySettings.HardMaxArtifactBytes);
        var (rawBytes, limitExceeded) = await ReadBoundedBodyAsync(httpContext.Request.Body, hardCap, ct).ConfigureAwait(false);
        if (limitExceeded)
        {
            return ApiProblems.BadRequest(
                ApiErrorCodes.InvalidArtifact,
                $"Artifact payload exceeds the configured limit of {hardCap} bytes.",
                httpContext,
                new Dictionary<string, object?> { ["violation"] = "BODY_TOO_LARGE" });
        }

        var result = await artifactService.UpsertAsync(httpContext.User, dataset, rawBytes, source: "rest", ct).ConfigureAwait(false);
        return MapArtifactWriteResult(result, httpContext);
    }

    internal static async Task<IResult> DeleteDiscoveryArtifactsHandler(
        string datasetId,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Catalog.Discovery.IDiscoveryArtifactService artifactService,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!TryParseDatasetRoute(datasetId, httpContext, out var dataset, out var invalid))
        {
            return invalid!;
        }

        var result = await artifactService.DeleteAsync(httpContext.User, dataset, source: "rest", ct).ConfigureAwait(false);
        return MapArtifactWriteResult(result, httpContext);
    }

    internal static async Task<IResult> GetDiscoverySamplesHandler(
        string datasetId,
        [Microsoft.AspNetCore.Mvc.FromQuery] int? limit,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Catalog.Discovery.IDiscoveryArtifactService artifactService,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!TryParseDatasetRoute(datasetId, httpContext, out var dataset, out var invalid))
        {
            return invalid!;
        }

        var result = await artifactService.GetSamplesAsync(
            httpContext.User,
            dataset,
            limit,
            Autheris.Application.Catalog.Discovery.DiscoverySurface.Rest,
            ct).ConfigureAwait(false);

        return result.Outcome switch
        {
            Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Unauthenticated =>
                ApiProblems.Unauthorized(result.ErrorCode ?? ApiErrorCodes.Unauthorized, result.Message ?? "Authentication is required.", httpContext),
            Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Forbidden =>
                ApiProblems.Forbidden(result.ErrorCode ?? ApiErrorCodes.DiscoveryNotPermitted, result.Message ?? "Catalog discovery is not permitted.", httpContext),
            Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Unavailable =>
                ApiProblems.ServiceUnavailable(result.ErrorCode ?? ApiErrorCodes.ServiceUnavailable, result.Message ?? "Catalog discovery is temporarily unavailable.", httpContext),
            _ => Results.Ok(result.Payload ?? new Autheris.Application.Catalog.Discovery.DiscoverySamplesResponse(false, []))
        };
    }

    private static IResult MapArtifactWriteResult(
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactWriteResult result,
        HttpContext httpContext) => result.Outcome switch
    {
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Ok => Results.Ok(new
        {
            dataset = result.DatasetId,
            contentSha256 = result.ContentSha256,
            sampleRowCount = result.SampleRowCount,
            statisticsColumnCount = result.StatisticsColumnCount
        }),
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.NoContent => Results.NoContent(),
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Unauthenticated =>
            ApiProblems.Unauthorized(ApiErrorCodes.Unauthorized, result.Message ?? "Authentication is required.", httpContext),
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.NotFound => DatasetKeysNotFound(),
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.Forbidden =>
            ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, result.Message ?? "Access denied.", httpContext),
        Autheris.Application.Catalog.Discovery.DiscoveryArtifactOutcome.InvalidArtifact =>
            ApiProblems.BadRequest(
                ApiErrorCodes.InvalidArtifact,
                result.Message ?? "Artifact payload is invalid.",
                httpContext,
                string.IsNullOrEmpty(result.ViolationCode) ? null : new Dictionary<string, object?> { ["violation"] = result.ViolationCode }),
        _ => ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, result.Message ?? "The service is temporarily unavailable.", httpContext)
    };

    private static async Task<(byte[] Bytes, bool LimitExceeded)> ReadBoundedBodyAsync(
        System.IO.Stream body,
        long maxBytes,
        CancellationToken ct)
    {
        using var ms = new System.IO.MemoryStream();
        var buffer = new byte[Math.Min(16384, (int)Math.Min(maxBytes + 1, int.MaxValue))];
        long total = 0;
        while (true)
        {
            var read = await body.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0)
            {
                return (ms.ToArray(), false);
            }

            total += read;
            if (total > maxBytes)
            {
                return ([], true);
            }

            ms.Write(buffer, 0, read);
        }
    }

    internal static async Task<IResult> RegisterDatasourceHandler(
        DatasourceRegistrationRequest request,
        ICatalogDiscoveryService discoveryService,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.Domain))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The name and the domain are required.", httpContext);
        }

        var context = CreateRequestContext(httpContext);

        // GHSA-v5c2: the domain must be the caller's own tenant unless the caller is a canonical ClusterAdmin.
        if (!EndpointSecurity.IsCanonicalClusterAdmin(httpContext.User) &&
            !string.Equals(request.Domain.Trim(), context.TenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            return ApiProblems.Forbidden(httpContext: httpContext);
        }

        try
        {
            var result = await discoveryService.RegisterDatasourceAsync(request, context, ct);
            return Results.Ok(result);
        }
        catch (ArgumentException ex) when (ex.ParamName == "secretRef")
        {
            ApiProblems.LogFailure(httpContext, ex, ApiErrorCodes.InvalidSecretRef);
            return ApiProblems.BadRequest(ApiErrorCodes.InvalidSecretRef, "The secret reference is invalid.", httpContext);
        }
        catch (ArgumentException ex)
        {
            ApiProblems.LogFailure(httpContext, ex, ApiErrorCodes.BadRequest);
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The datasource registration request is invalid.", httpContext);
        }
    }

    internal static string ApplyCatalogLanguageAndVary(HttpContext httpContext)
    {
        var lang = httpContext.Request.Query.TryGetValue("lang", out var langVal) ? langVal.ToString() : null;
        var acceptLanguage = httpContext.Request.Headers.AcceptLanguage.ToString();
        var requestedLang = !string.IsNullOrWhiteSpace(lang) ? lang : (!string.IsNullOrWhiteSpace(acceptLanguage) ? acceptLanguage : null);
        var languageNegotiator = httpContext.RequestServices?.GetService(typeof(ILanguageNegotiator)) as ILanguageNegotiator ?? new LanguageNegotiator();
        var localizationOptions = (httpContext.RequestServices?.GetService(typeof(IOptions<CatalogLocalizationOptions>)) as IOptions<CatalogLocalizationOptions>)?.Value ?? new CatalogLocalizationOptions();
        var targetLang = languageNegotiator.NegotiateLanguage(requestedLang, localizationOptions.SupportedLanguages, localizationOptions.DefaultLanguage);
        httpContext.Response.Headers.Append("Content-Language", targetLang);
        httpContext.Response.Headers.Append("Vary", "Accept-Language");
        if (httpContext.Request.Headers.ContainsKey("X-Gateway-Contract") ||
            httpContext.Items.ContainsKey(Autheris.Application.Governance.Contracts.SchemaContractConstants.ContractItemKey))
        {
            httpContext.Response.Headers.Append("Vary", "X-Gateway-Contract");
        }
        return targetLang;
    }

    private static RequestContext CreateRequestContext(HttpContext httpContext, string? language = null)
    {
        var tenant = EndpointSecurity.GetRequestTenant(httpContext);
        var sid = httpContext.User.GetUserSid() ?? new Sid("anonymous");
        var roles = httpContext.User.GetUserRoles();
        return new RequestContext(tenant, sid, roles, httpContext.TraceIdentifier, httpContext.User, Language: language);
    }
}
