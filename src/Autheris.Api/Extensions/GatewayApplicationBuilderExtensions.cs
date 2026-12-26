using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Prometheus;
using System;
using System.Linq;
using ChilliCream.Nitro.App;
using Autheris.Domain.Audit;

namespace Autheris.Api.Extensions;

public static class GatewayApplicationBuilderExtensions
{
    public static WebApplication UseGatewayPipeline(this WebApplication app, GatewayOptions gatewayOptions)
    {
        // SR-L-02 / G-4: outside Development the host allow-list is mandatory (fail-closed).
        Autheris.Api.Extensions.DependencyInjection.GatewayStartupValidator.ValidateAllowedHosts(gatewayOptions, app.Environment);
        var hostAllowList = Autheris.Api.Security.HostAllowList.Resolve(gatewayOptions.Hosting, app.Environment.IsDevelopment());

        // O9: first middleware, so it catches everything below it. In Development ASP.NET Core puts the developer
        // exception page in front of the pipeline; it never sees an exception because this handler answers first.
        app.UseExceptionHandler();
        app.UseMiddleware<TraceIdentifierMiddleware>();

        // Capture physical TCP remote IP before UseForwardedHeaders() overrides it with X-Forwarded-For, and resolve correlation ID.
        app.UseMiddleware<CorrelationIdMiddleware>();

        if (gatewayOptions.ReverseProxy.Enabled)
        {
            // A connection without a remote address (Unix domain socket, in-process host) cannot be matched against
            // KnownProxies/KnownNetworks, and ForwardedHeadersMiddleware would accept its X-Forwarded-* headers.
            // Such a peer is not a known proxy: drop the headers so they cannot spoof host, scheme or client IP.
            app.UseMiddleware<UntrustedProxyHeaderStrippingMiddleware>();
            app.UseForwardedHeaders();
        }

        // SR-L-02: validate Host (the forwarded host when the reverse proxy is enabled) before CORS/CSRF.
        app.UseMiddleware<HostAllowListMiddleware>(hostAllowList);
        app.UseCors();

        // SEC C-1 Edge Stripping: Strip any client-supplied x-autheris-* headers from untrusted clients
        app.UseMiddleware<EdgeHeaderStrippingMiddleware>();

        // 04 / ARC-A-10: Rewrite /graphql/{domain} to /graphql and set DomainScope + X-Autheris-Domain
        // BEFORE CSRF, authentication, authorization, rate limiting, and audit middlewares run.
        app.UseMiddleware<DomainScopeRewriteMiddleware>(gatewayOptions);

        // HTTP Security Response Headers (MED-01), OData v4 Protocol Compliance, and Dev Insecure Mode banner
        app.UseMiddleware<SecurityHeadersMiddleware>(gatewayOptions, app.Environment);

        // #1854: several replicas without shared cluster state (runtime peer detection) fail every request closed except probes and metrics.
        app.UseMiddleware<ClusterTopologyGateMiddleware>();

        if (!app.Environment.IsDevelopment())
        {
            app.UseHsts();
            app.UseHttpsRedirection();
        }

        // SEC M-05: MCP JSON-RPC POSTs must be sent as application/json.
        app.UseMiddleware<StrictMcpGuardMiddleware>(gatewayOptions);

        // Anti-CSRF Middleware: Enforce custom preflight header and Origin validation on GraphQL and state-changing REST requests
        app.UseMiddleware<GatewayCorsCsrfMiddleware>(gatewayOptions, hostAllowList, app.Environment);

        Prometheus.Metrics.ConfigureMeterAdapter(o =>
        {
            o.InstrumentFilterPredicate = Autheris.Api.Telemetry.AutherisTelemetrySources.IsExposedMeter;
            o.ResolveHistogramBuckets = instrument => Autheris.Infrastructure.Telemetry.TelemetryViews.BucketsFor(instrument.Name) ?? Autheris.Infrastructure.Telemetry.TelemetryViews.DurationBucketsSeconds;
        });
        Prometheus.Metrics.SuppressDefaultMetrics();
        if (DevFeatures.Resolve(gatewayOptions, app.Environment.IsDevelopment()).VerboseErrors)
        {
            // F-AUTH-DX: bodyless 403s get a diagnostic problem+json (never outside Development)
            app.UseMiddleware<DevForbiddenDiagnosticsMiddleware>();
        }

        app.UseMiddleware<AccessAuditMiddleware>();
        app.UseMiddleware<PreAuthIpRateLimitingMiddleware>();
        app.UseAuthentication();
        // SR-M-02: IP-limit Bearer-exempted but unauthenticated requests before authorization can short-circuit with 401/403
        app.UseMiddleware<UnauthenticatedBearerIpRateLimitingMiddleware>();
        app.UseMiddleware<TokenRevocationMiddleware>();
        // F-AUTH-DX: issue the session cookie after a Basic login (no-op unless BasicAuth.Session is allowed)
        app.UseMiddleware<BasicAuthSessionMiddleware>();
        // 115 A-9: only while the REST data family is switched off (no pipeline element otherwise).
        if (!ResolveReadPathSwitches(app.Services, gatewayOptions).RestDataEndpointEnabled)
        {
            app.UseMiddleware<DisabledReadPathObserverMiddleware>();
        }

        // Enforce per-SID rate limits as soon as authentication has resolved the principal, before
        // ReadOnlyTokenMiddleware and UseAuthorization can generate unbounded 403 loops.
        app.UseMiddleware<PostAuthSidRateLimitingMiddleware>();
        // Single governance domain: X-Tenant-ID and the retired tenant query selectors answer 400, for anonymous callers too. Placed after the
        // rate limits, so every refused request is charged to its caller or client IP.
        app.UseMiddleware<TenantHeaderRejectionMiddleware>();

        // Finding 3.3 / R13: read-only agent and app tokens may only reach the query endpoints
        app.UseMiddleware<ReadOnlyTokenMiddleware>(
            new PathString(ResolveGraphQlPath(gatewayOptions)),
            new PathString(ResolveMcpBasePath(gatewayOptions)));
        // Issue #447: stamp the ingress transport from endpoint metadata only, after routing and before endpoint code runs
        app.UseMiddleware<IngressTransportMiddleware>();
        // Unmapped/removed routes return 404 NotFound for both authenticated and anonymous callers
        // before AuthorizationMiddleware's FallbackPolicy challenges unmatched endpoints with 401.
        app.Use(static (context, next) =>
        {
            if (context.GetEndpoint() is null)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return Task.CompletedTask;
            }

            return next(context);
        });
        app.UseAuthorization();
        // Every request is one step-up operation (an entry point may bind a more specific one); see HttpStepUpOperationBindingMiddleware.
        app.Use(Autheris.Api.Middleware.HttpStepUpOperationBindingMiddleware.BindAsync);
        // Idempotency-Key routes: buffer the body (after authorization, under the route body limit) so the filter can hash it.
        app.Use(Autheris.Api.Endpoints.IdempotencyKeyEndpointFilter.EnableRequestBufferingAsync);
        // WebSQL OpenAPI document: while WebSQL is disabled the answer is the bare 404 of an unmatched route.
        app.Use(Autheris.Api.Endpoints.WebSqlEndpoints.DisabledOpenApiGuardAsync);
        app.Use(Autheris.Api.Endpoints.ScimEndpointGuard.MiddlewareAsync);
        app.UseMiddleware<SecurityContextResolutionMiddleware>();
        app.UseMiddleware<SubjectLockoutMiddleware>();
        app.UseMiddleware<ResourceGroupMiddleware>();
        app.UseMiddleware<UsageMeteringMiddleware>();
        app.UseMiddleware<StaleReadsHeaderMiddleware>();
        app.UseMiddleware<SchemaContractMiddleware>();
        app.UseMiddleware<IncrementalDeliveryMiddleware>();
        // F-DATA-01: Parquet output negotiation is the outermost output transformation around the governed JSON
        // (egress interceptors / audit below still operate on JSON).
        app.UseMiddleware<ParquetGraphQLResponseMiddleware>();
        app.UseMiddleware<GatewayExtensibilityMiddleware>();
        // Agent tokens get the MCP output guardrails on GraphQL and WebSQL too; innermost, so egress interceptors and Parquet see guarded JSON.
        app.UseMiddleware<AgentOutputGuardMiddleware>();

        return app;
    }

    internal static string ResolveGraphQlPath(GatewayOptions gatewayOptions) =>
        gatewayOptions.GraphQL.EndpointPath.StartsWith('/', StringComparison.Ordinal)
            ? gatewayOptions.GraphQL.EndpointPath
            : "/" + gatewayOptions.GraphQL.EndpointPath;

    internal static string ResolveMcpBasePath(GatewayOptions gatewayOptions) =>
        McpPathResolver.Resolve(gatewayOptions);

    internal static bool IsJsonContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return false;
        }

        var mediaType = contentType.Split(';', 2)[0].Trim();
        return string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase);
    }

    public static WebApplication MapGatewayEndpoints(this WebApplication app, GatewayOptions gatewayOptions)
    {
        // 115 C-115-8: the route mapping, the MCP registry and the startup line all read the one startup snapshot.
        var switches = ResolveReadPathSwitches(app.Services, gatewayOptions);
        var effectiveOptions = app.Services.GetService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>()?.Value ?? gatewayOptions;
        LogReadPathInventory(app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Autheris.ReadPaths"), effectiveOptions);

        app.MapMetrics().RequireAuthorization(GatewayPolicies.MetricsScrape).WithMetricsEndpoint().WithAuditExemption("Prometheus scrape endpoint");

        // 1. Health & Readiness Probes
        app.MapHealthEndpoints(gatewayOptions, app.Environment);

        // 2. Core GraphQL Engine & Dynamic Plugins
        var endpoint = ResolveGraphQlPath(gatewayOptions);

        var pluginManager = app.Services.GetService<Autheris.Application.Plugins.IPluginManager>();
        if (pluginManager != null && !string.IsNullOrWhiteSpace(gatewayOptions.Plugins.Directory))
        {
            pluginManager.LoadPluginsFromDirectory(gatewayOptions.Plugins.Directory);
        }

        var authPluginHost = app.Services.GetService<Autheris.Application.Plugins.Auth.IAuthPluginHost>();
        if (authPluginHost != null && !string.IsNullOrWhiteSpace(gatewayOptions.Plugins.Directory))
        {
            authPluginHost.LoadPluginsFromDirectory(gatewayOptions.Plugins.Directory);
        }

        app.UseWebSockets();
        // GraphQL API endpoint: Nitro (Banana Cake Pop) UI is disabled on /graphql so it serves strictly as
        // a headless, deterministic machine-to-machine API without HTML multiplexing.
        var gqlEndpoint = app.MapGraphQL(endpoint)
            .WithOptions((NitroAppOptions nitro) => nitro.Enable = false)
            .WithIngressTransport(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.GraphQL) // Issue #447
            .WithReadOnlyTokenAccess(HttpMethods.Post).WithUpgradeAccepted()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.TableQuery);
        // SEC H-02: Only the Development-only anonymous mode allows anonymous /graphql.
        // (SEC M-03: with the authenticated-user FallbackPolicy the anonymous mode must opt out explicitly.)
        if (gatewayOptions.IsAnonymousAccessAllowed)
        {
            gqlEndpoint.AllowAnonymous();
        }
        else
        {
            gqlEndpoint.RequireAuthorization();
        }

        // Dedicated Banana Cake Pop endpoint for development and staging (/ui/bcp).
        // In production, administrators and developers use the standalone Banana Cake Pop desktop app.
        if (gatewayOptions.GraphQL.EnableBananaCakePop)
        {
            var bcpPath = gatewayOptions.GraphQL.BananaCakePopPath.StartsWith('/', StringComparison.Ordinal)
                ? gatewayOptions.GraphQL.BananaCakePopPath
                : "/" + gatewayOptions.GraphQL.BananaCakePopPath;

            var bcpEndpoint = app.MapNitroApp(bcpPath, endpoint)
                .WithOptions((NitroAppOptions nitro) =>
                {
                    nitro.ServeMode = ServeMode.Embedded;
                    nitro.GraphQLEndpoint = endpoint;
                    // /graphql enforces a CSRF preflight header (see the CSRF middleware above); Nitro sends none by default.
                    nitro.HttpHeaders = new HeaderDictionary { ["GraphQL-Preflight"] = "1" };
                    // The strict CSP (connect-src 'self') blocks the vendor telemetry calls anyway; do not attempt them.
                    nitro.DisableTelemetry = true;
                    nitro.Title = "Autheris GraphQL";
                    nitro.Document = "{\n  catalog(first: 5) {\n    domain\n    schema\n    tableName\n    description\n  }\n}\n";
                })
                .WithAuditExemption("Embedded developer tool UI");

            if (gatewayOptions.IsAnonymousAccessAllowed)
            {
                bcpEndpoint.AllowAnonymous();
            }
            else
            {
                bcpEndpoint.RequireAuthorization();
            }
        }

        // 3. Modular Feature Endpoints (Route Groups)
        app.MapAuthEndpoints();
        app.MapWebhookEndpoints(gatewayOptions);
        app.MapGovernanceEndpoints();
        app.MapAccessPolicyEndpoints();
        app.MapGovernanceDomainEndpoints();
        app.MapAuthorizationExplainEndpoints();
        app.MapGrantListEndpoints();
        app.MapEffectiveAccessEndpoints();
        app.MapCallerLimitsEndpoints();
        app.MapApprovalInboxEndpoints();
        app.MapDataContractEndpoints();
        app.MapDocIngestionEndpoints();
        app.MapDocLinkEndpoints();
        app.MapGovernanceClassificationEndpoints();
        app.MapClassificationAdminEndpoints();
        app.MapCatalogEndpoints();
        app.MapExternalCatalogApiEndpoints();
        app.MapSystemEndpoints();
        app.MapOpenApiDocumentEndpoints();
        if (gatewayOptions.OData.Enabled)
        {
            app.MapODataEndpoints(gatewayOptions);
        }
        app.MapMcpEndpoints(gatewayOptions);
        app.MapHitLEndpoints();
        app.MapGovernanceApiEndpoints();
        app.MapGovernancePlanEndpoints();
        app.MapQueryAnalysisAndProfilingEndpoints(
            mapSampleRows: switches.RestDataEndpointEnabled,
            mapQueryAnalysis: switches.QueryAnalysisEnabled);
        app.MapTokenRevocationEndpoints(); // SEC M-14 (GAP-B)
        app.MapAuthzMigrationReportEndpoints();
        app.MapAdminWritePrivilegesEndpoints();
        app.MapProvisioningEndpoints();
        app.MapTrustedDocumentAdminEndpointsWhenEnabled(gatewayOptions); // Issue #281

        app.MapUsageEndpoints();
        app.MapVirtualFilterEndpoints();
        app.MapProductEndpoints();
        app.MapCallerAttributeAdminEndpoints();
        app.MapConsentWorkflowAdminEndpoints();
        app.MapConsentApiEndpoints();
        app.MapScimUsersEndpoints();
        app.MapScimGroupsEndpoints();
        app.MapScimDiscoveryEndpoints();
        app.MapSubjectLifecycleEndpoints();
        app.MapFunctionalRightEndpoints();
        app.MapArrowExportEndpoints();
        if (gatewayOptions.DuckDbOlap.Enabled)
        {
            app.MapDuckDbOlapEndpoints();
        }
        app.MapEnvoyExtAuthzEndpoints();
        app.MapWebSqlEndpoints(gatewayOptions);
        app.MapTrinoProtocolEndpoints(gatewayOptions);
        if (switches.RestDataEndpointEnabled)
        {
            app.MapDatasetDataEndpoints();
        }
        if (switches.RestDataEndpointEnabled && gatewayOptions.IsWebSqlDmlAllowed)
        {
            // Row writes share the bounded write path of the GraphQL row mutations; off unless DML is enabled.
            app.MapDatasetRowWriteEndpoints();
        }
        if (switches.BulkStreamEnabled)
        {
            app.MapTableStreamEndpoints();
        }

        app.MapAnalyticsEndpoints();
        if (switches.RestDataEndpointEnabled)
        {
            app.MapChangeDetectionEndpoints();
        }

        app.MapSqlEndpoints(gatewayOptions);
        app.MapProcedureEndpoints(gatewayOptions);
        if (app.Environment.IsDevelopment())
        {
            app.MapDevEndpoints(gatewayOptions); // F-AUTH-DX: Development only (no routes elsewhere)
        }
        if (switches.AsyncJobsEnabled)
        {
            app.MapAsyncJobEndpoints();
        }
        app.Services.GetService<Autheris.Api.Hosting.ModuleLoadResult>()?.MapEndpoints(app);

        LoadSqlEndpoints(app.Services, gatewayOptions);

        return app;
    }

    /// <summary>FR-115-6: one secret-free line that lets an operator verify the hardened profile from the log.</summary>
    internal static void LogReadPathInventory(ILogger logger, GatewayOptions options) =>
        logger.LogInformation("{ReadPaths}", Autheris.Application.Mcp.Services.ReadPathInventory.Describe(options));

    /// <summary>The registered startup snapshot; a hand-built host without the registration falls back to a snapshot of the passed options.</summary>
    private static Autheris.Application.Mcp.Interfaces.IReadPathSwitches ResolveReadPathSwitches(IServiceProvider services, GatewayOptions gatewayOptions) =>
        services.GetService<Autheris.Application.Mcp.Interfaces.IReadPathSwitches>()
        ?? Autheris.Application.Mcp.Services.ReadPathSwitches.From(gatewayOptions);

    /// <summary>
    /// Loads declarative SQL endpoints. Fail-closed: when enabled, a missing loader registration aborts startup.
    /// </summary>
    public static void LoadSqlEndpoints(IServiceProvider services, GatewayOptions gatewayOptions)
    {
        if (!gatewayOptions.SqlEndpoints.Enabled)
        {
            return;
        }

        var loader = services.GetRequiredService<Autheris.Application.Sql.Endpoints.Services.SqlEndpointLoader>();
        loader.LoadFromDirectory(gatewayOptions.SqlEndpoints.Directory, gatewayOptions.SqlEndpoints.EnableHotReload);
    }
}
