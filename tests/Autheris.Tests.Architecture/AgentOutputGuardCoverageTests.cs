namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Configuration;
using Autheris.Api.Endpoints;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Modules.Events;
using Autheris.Modules.Lakehouse;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Runtime architecture ratchet for <see cref="AgentOutputGuardMiddleware"/>: enumerates all real
/// <see cref="RouteEndpoint"/> instances registered in the host <see cref="EndpointDataSource"/> and verifies
/// that every data-bearing endpoint is either guarded (<see cref="AgentOutputGuardMiddleware.AgentRouteDisposition.GuardJson"/>),
/// rejected as streaming (<see cref="AgentOutputGuardMiddleware.AgentRouteDisposition.RejectStreaming"/>), or refused
/// (<see cref="AgentOutputGuardMiddleware.AgentRouteDisposition.RefuseBinaryExport"/>) for agent-scoped callers.
/// </summary>
[Collection("HostStartupSequential")]
[Trait("Category", "Security")]
public sealed class AgentOutputGuardCoverageTests
{
    private static readonly HashSet<string> DataAuditEventTypes = new(StringComparer.Ordinal)
    {
        AuditEventTypes.TableQuery,
        AuditEventTypes.WebSqlQuery,
        AuditEventTypes.AggregateQuery,
        AuditEventTypes.MetricQuery,
        AuditEventTypes.MetadataSampleRead,
        AuditEventTypes.AsyncJobDownloaded
    };

    [Fact]
    public void Every_data_bearing_endpoint_is_guarded_or_refused_for_agent_tokens()
    {
        var endpoints = EnumerateRuntimeEndpoints();
        endpoints.Count.ShouldBeGreaterThanOrEqualTo(90);

        var middleware = CreateMiddleware();
        var dataEndpointsChecked = 0;

        foreach (var endpoint in endpoints)
        {
            var rawPattern = NormalizePattern(endpoint);
            var transport = endpoint.Metadata.GetMetadata<IngressTransportMetadata>()?.Transport ?? DataSourceTransportFlags.None;
            var auditEventType = endpoint.Metadata.GetMetadata<AuditPolicy>()?.EventType;
            var methods = ResolveMethods(endpoint);

            if (transport == DataSourceTransportFlags.Mcp)
            {
                foreach (var method in methods)
                {
                    var ctx = BuildContext(endpoint, method, MaterializeSamplePath(rawPattern));
                    middleware.ClassifyRoute(ctx).ShouldBe(
                        AgentOutputGuardMiddleware.AgentRouteDisposition.AllowListPassThrough,
                        $"MCP endpoint {method} {rawPattern} enforces guardrails internally and uses Streamable HTTP SSE.");
                }

                continue;
            }

            if (!IsDataBearingEndpoint(rawPattern, auditEventType))
            {
                continue;
            }

            foreach (var method in methods)
            {
                dataEndpointsChecked++;
                var samplePath = MaterializeSamplePath(rawPattern);
                var ctx = BuildContext(endpoint, method, samplePath);
                var disposition = middleware.ClassifyRoute(ctx);

                disposition.ShouldNotBe(
                    AgentOutputGuardMiddleware.AgentRouteDisposition.AllowListPassThrough,
                    $"Data-bearing route {method} {rawPattern} (sample {samplePath}) must never bypass AgentOutputGuardMiddleware.");

                if (string.Equals(method, HttpMethods.Post, StringComparison.OrdinalIgnoreCase) &&
                    (rawPattern.EndsWith("/stream", StringComparison.OrdinalIgnoreCase) ||
                     rawPattern.EndsWith("/bulk", StringComparison.OrdinalIgnoreCase)))
                {
                    disposition.ShouldBe(
                        AgentOutputGuardMiddleware.AgentRouteDisposition.RejectStreaming,
                        $"Bulk/stream route {method} {rawPattern} must reject agent callers with 406 Not Acceptable.");
                }
                else if (rawPattern.StartsWith("/api/v1/export/arrow", StringComparison.OrdinalIgnoreCase))
                {
                    disposition.ShouldBe(
                        AgentOutputGuardMiddleware.AgentRouteDisposition.RefuseBinaryExport,
                        $"Binary export route {method} {rawPattern} must refuse agent callers with 403 Forbidden.");
                }
            }
        }

        dataEndpointsChecked.ShouldBeGreaterThanOrEqualTo(25, "Expected at least 25 data-bearing route checks across REST, GraphQL, WebSQL, Trino, OData, OLAP, Analytics, Procedures, and Queries.");
    }

    [Theory]
    [InlineData("GET", "/health/live")]
    [InlineData("GET", "/health/ready")]
    [InlineData("GET", "/metrics")]
    [InlineData("GET", "/api/v1/me/session")]
    [InlineData("GET", "/api/v1/openapi/external.json")]
    [InlineData("GET", "/api/v1/sql/openapi.json")]
    [InlineData("GET", "/api/v1/queries/openapi.json")]
    [InlineData("GET", "/api/v1/procedures/openapi.json")]
    [InlineData("GET", "/odata/$metadata")]
    [InlineData("GET", "/odata/v4/$metadata")]
    [InlineData("GET", "/api/v1/catalog/datasets")]
    public void Allowlisted_non_data_routes_pass_through(string method, string path)
    {
        var middleware = CreateMiddleware();
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        middleware.ClassifyRoute(ctx).ShouldBe(AgentOutputGuardMiddleware.AgentRouteDisposition.AllowListPassThrough);
    }

    private static AgentOutputGuardMiddleware CreateMiddleware()
    {
        var options = Options.Create(new GatewayOptions());
        var guard = new AgentOutputGuard(new SemanticPromptGuardrail(), options);
        return new AgentOutputGuardMiddleware(_ => Task.CompletedTask, guard, options, NullLogger<AgentOutputGuardMiddleware>.Instance);
    }

    private static bool IsDataBearingEndpoint(string rawPattern, string? auditEventType)
    {
        if (auditEventType is not null && DataAuditEventTypes.Contains(auditEventType))
        {
            return true;
        }

        if (rawPattern.StartsWith("/graphql", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.StartsWith("/api/v1/data", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.StartsWith("/api/v1/export/arrow", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.StartsWith("/api/v1/olap", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.StartsWith("/v1/statement", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.StartsWith("/api/v1/jobs", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if ((rawPattern.StartsWith("/api/v1/sql", StringComparison.OrdinalIgnoreCase) ||
             rawPattern.StartsWith("/api/sql", StringComparison.OrdinalIgnoreCase)) &&
            !rawPattern.EndsWith("/openapi.json", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if ((rawPattern.StartsWith("/api/v1/procedures/{", StringComparison.OrdinalIgnoreCase) ||
             rawPattern.StartsWith("/api/v1/queries/{", StringComparison.OrdinalIgnoreCase)) &&
            !rawPattern.EndsWith("/openapi.json", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rawPattern.Equals("/api/v1/analytics/aggregate", StringComparison.OrdinalIgnoreCase) ||
            rawPattern.Equals("/api/v1/analytics/metrics/query", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rawPattern.StartsWith("/odata", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Equals("/odata", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Equals("/odata/v4", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Contains("$metadata", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Contains("$batch", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Contains("$openapi", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Contains("$swagger", StringComparison.OrdinalIgnoreCase) &&
            !rawPattern.Contains("openapi.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static string NormalizePattern(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        return raw.StartsWith('/') ? raw : "/" + raw;
    }

    private static IReadOnlyList<string> ResolveMethods(RouteEndpoint endpoint)
    {
        var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
        return methods is { Count: > 0 } ? methods.ToList() : [HttpMethods.Get, HttpMethods.Post];
    }

    private static string MaterializeSamplePath(string pattern)
    {
        var path = pattern
            .Replace("{domain}", "sales", StringComparison.OrdinalIgnoreCase)
            .Replace("{schema}", "public", StringComparison.OrdinalIgnoreCase)
            .Replace("{table}", "customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{tableName}", "customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{id:guid}", "11111111-1111-1111-1111-111111111111", StringComparison.OrdinalIgnoreCase)
            .Replace("{id}", "42", StringComparison.OrdinalIgnoreCase)
            .Replace("{dataset}", "sales.public.customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{datasetId}", "sales.public.customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{*datasetId}", "sales.public.customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{name}", "sample_exec", StringComparison.OrdinalIgnoreCase)
            .Replace("{statementId}", "stmt_1", StringComparison.OrdinalIgnoreCase)
            .Replace("{token:long:min(0)}", "1", StringComparison.OrdinalIgnoreCase)
            .Replace("{handle}", "hdl_1", StringComparison.OrdinalIgnoreCase)
            .Replace("{jobId}", "job_1", StringComparison.OrdinalIgnoreCase)
            .Replace("{entitySetName}", "sales_public_customers", StringComparison.OrdinalIgnoreCase)
            .Replace("{**slug}", string.Empty, StringComparison.OrdinalIgnoreCase);

        if (path.Length > 1 && path.EndsWith('/'))
        {
            path = path.TrimEnd('/');
        }

        return path;
    }

    private static DefaultHttpContext BuildContext(RouteEndpoint endpoint, string method, string path)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = method;
        ctx.Request.Path = path;
        ctx.SetEndpoint(endpoint);
        return ctx;
    }

    private static List<RouteEndpoint> EnumerateRuntimeEndpoints()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Development,
            ContentRootPath = RepositoryScan.RepoRoot
        });

        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = "Host=localhost;Port=5432;Database=autheris_arch;Username=autheris;Password=test",
            ["Gateway:OData:Enabled"] = "true",
            ["Gateway:DuckDbOlap:Enabled"] = "true",
            ["Gateway:Mcp:Enabled"] = "true",
            ["Gateway:GraphQL:EnableBananaCakePop"] = "true",
            ["Gateway:GraphQL:PersistedQueriesOnly"] = "true",
            ["Gateway:GraphQL:AppScopedTrustedDocuments:Enabled"] = "true",
            ["Gateway:SqlEndpoints:Enabled"] = "false",
            ["Gateway:SqlEndpoints:Procedures:Enabled"] = "true",
            ["Gateway:DataSources:Allowlist:0"] = "procedures",
            ["Gateway:DataSources:Connections:procedures:Provider"] = "PostgreSql",
            ["Gateway:DataSources:Connections:procedures:ConnectionString"] = "Host=localhost;Port=5432;Database=autheris_proc;Username=autheris;Password=test",
            ["Gateway:DataSources:Connections:procedures:DefaultSchema"] = "public",
            ["Gateway:Plugins:Directory"] = string.Empty
        });

        var devReport = DevConfiguration.Apply(builder.Configuration, builder.Environment);
        builder.Services.AddSingleton(devReport);

        builder.Services.AddGatewayTelemetry(builder.Configuration);
        builder.Services.AddDataSourceHierarchicalConfiguration(builder.Configuration);
        var gatewayOptions = builder.Services.AddGatewayOptions(builder.Configuration, builder.Environment);
        builder.Services.AddGatewayInfrastructure(gatewayOptions, builder.Environment);
        builder.Services.AddGatewayAuth(gatewayOptions, builder.Environment);
        var demoDataEnabled = DemoDataSwitch.Resolve(gatewayOptions, builder.Environment.EnvironmentName);
        builder.Services.AddSingleton<IDemoDataSwitch>(new DemoDataSwitch(demoDataEnabled));
        builder.Services.AddGatewayGraphQL(gatewayOptions);
        builder.Services.AddAsyncJobsAndDatasourceTesting(builder.Configuration);
        using var bootstrapLoggerFactory = LoggerFactory.Create(_ => { });
        builder.Services.AddGatewayModules(builder.Configuration, builder.Environment, gatewayOptions, bootstrapLoggerFactory);
        builder.Services.AddEventsModule(builder.Configuration);

        using var app = builder.Build();
        app.UseGatewayPipeline(gatewayOptions);
        app.MapGatewayEndpoints(gatewayOptions);
        new LakehouseModule().MapEndpoints(new ModuleEndpointRegistrar(app, "lakehouse"));
        new Autheris.Modules.Dbt.DbtModule().MapEndpoints(new ModuleEndpointRegistrar(app, "dbt"));
        new EventsModule().MapEndpoints(new ModuleEndpointRegistrar(app, "events"));

        return ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .ToList();
    }
}
