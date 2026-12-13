namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GovernanceClassificationProposalAccessTests
{
    private static readonly Sid AdminSid = new("S-1-5-21-1001-10");
    private static readonly Sid OwnerSid = new("S-1-5-21-1001-20");
    private static readonly Sid ConsumerSid = new("S-1-5-21-1001-30");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-1001-512");
    private static readonly TableIdentifier SharedTable = new("crm", "public", "customers");

    [Fact]
    public async Task Endpoints_EnforceNamedAuthPolicies_AndProposalAccess()
    {
        var harness = BuildHarness();
        await using var _ = harness.Provider;

        var proposal = CreateProposal(OwnerSid.Value);
        await harness.Store.SaveProposalAsync(proposal);

        // Route-level authorization metadata must not have bare RequireAuthorization() and must reject anonymous / unauthorized roles.
        var getByIdEndpoint = harness.FindEndpoint("GET", "/api/v1/governance/classification/proposals/{proposalId:guid}");
        var authData = getByIdEndpoint.Metadata.GetOrderedMetadata<IAuthorizeData>();
        authData.ShouldNotBeEmpty();
        authData.ShouldAllBe(a => !string.IsNullOrWhiteSpace(a.Policy));

        var authz = harness.Provider.GetRequiredService<IAuthorizationService>();
        var anon = new ClaimsPrincipal(new ClaimsIdentity());
        (await authz.AuthorizeAsync(anon, new DefaultHttpContext { User = anon }, GatewayPolicies.AuthenticatedCaller)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(anon, new DefaultHttpContext { User = anon }, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        var (consumerUser, consumerSec) = BuildPrincipal(ConsumerSid, ["Consumer"]);
        (await authz.AuthorizeAsync(consumerUser, new DefaultHttpContext { User = consumerUser, Items = { [SecurityPrincipalContext.ItemKey] = consumerSec } }, GatewayPolicies.GovernanceAdmin))
            .Succeeded.ShouldBeFalse();

        // An unknown proposal answers 404 with the generic code.
        var unknown = await harness.InvokeAsync(
            "GET",
            "/api/v1/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = Guid.NewGuid().ToString() },
            BuildPrincipal(ConsumerSid, ["Consumer"]));
        unknown.Status.ShouldBe(StatusCodes.Status404NotFound);
        JsonCode(unknown.Body).ShouldBe("RESOURCE_NOT_FOUND");

        // A Consumer without reviewer capability gets 403 Forbidden.
        var consumerGet = await harness.InvokeAsync(
            "GET",
            "/api/v1/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposal.ProposalId.ToString() },
            BuildPrincipal(ConsumerSid, ["Consumer"]));
        consumerGet.Status.ShouldBe(StatusCodes.Status403Forbidden);

        // A GovernanceAdmin and the verified data owner get 200 OK.
        var adminGet = await harness.InvokeAsync(
            "GET",
            "/api/v1/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposal.ProposalId.ToString() },
            BuildPrincipal(AdminSid, ["GovernanceAdmin"]));
        adminGet.Status.ShouldBe(StatusCodes.Status200OK);

        var ownerGet = await harness.InvokeAsync(
            "GET",
            "/api/v1/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposal.ProposalId.ToString() },
            BuildPrincipal(OwnerSid, ["Consumer"], new HashSet<Sid> { OwnerGroupSid }));
        ownerGet.Status.ShouldBe(StatusCodes.Status200OK);
    }

    private static readonly JsonSerializerOptions JsonWebOptions = new(JsonSerializerDefaults.Web);

    private static string? JsonCode(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("code").GetString();
    }

    private static TableClassificationProposal CreateProposal(string? ownerSid) =>
        new(
            Guid.NewGuid(),
            SharedTable,
            ownerSid,
            "PENDING_OWNER_REVIEW",
            [new ColumnClassificationProposal("email", "varchar(255)", "L2_INTERNAL", 2, "EMAIL", "EMAIL_DOMAIN_RETAIN", 0.95, false)],
            DateTimeOffset.UtcNow);

    private static (ClaimsPrincipal User, SecurityPrincipalContext SecCtx) BuildPrincipal(
        Sid sid,
        string[] roles,
        IReadOnlySet<Sid>? groupSids = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid.Value)
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var secCtx = SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupSids = groupSids ?? new HashSet<Sid>(),
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        return (principal, secCtx);
    }

    private static TestHarness BuildHarness()
    {
        var store = new InMemoryClassificationProposalStore();
        var options = new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Classification = new ClassificationOptions() });
        var engine = new ClassificationEngine(options, NullLogger<ClassificationEngine>.Instance, proposalStore: store);
        var domainId = Guid.NewGuid();
        var tableId = Guid.NewGuid();
        var domains = new StubDomainRepo(domainId, OwnerGroupSid);
        var tables = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = SharedTable,
            Table = new Table { Id = tableId, SourceName = "crm", SchemaName = "public", TableName = "customers", IsActive = true },
            Columns = [new TableColumn { ColumnName = "email", DataType = "varchar(255)" }]
        });
        var capabilities = new GovernanceCapabilities(domainRepository: domains);
        var stateMachine = new ClassificationWorkflowStateMachine(
            options,
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            store,
            capabilities: capabilities,
            domainRepository: domains,
            tableMetadataRepository: tables);

        var services = new ServiceCollection();
        services.AddRouting();
        services.AddAuthorization(GatewayPolicies.Configure);
        services.AddLogging();
        services.Configure<RouteHandlerOptions>(o => o.ThrowOnBadRequest = true);
        services.AddSingleton<IClassificationProposalStore>(store);
        services.AddSingleton<IClassificationEngine>(engine);
        services.AddSingleton<IClassificationWorkflowStateMachine>(stateMachine);
        services.AddSingleton<IGovernanceCapabilities>(capabilities);
        services.AddSingleton<IGovernanceDomainRepository>(domains);
        services.AddSingleton<ITableMetadataRepository>(tables);
        services.AddSingleton<IWormConfigurationAuditService>(new StubWormAuditService());

        var sp = services.BuildServiceProvider();
        var routes = new TestRoutes(new PermissiveProvider(sp));
        routes.MapGovernanceClassificationEndpoints();
        return new TestHarness(sp, routes, store);
    }

    private sealed class TestHarness(ServiceProvider provider, TestRoutes routes, InMemoryClassificationProposalStore store)
    {
        public ServiceProvider Provider { get; } = provider;
        public InMemoryClassificationProposalStore Store { get; } = store;

        public RouteEndpoint FindEndpoint(string method, string routePattern) =>
            routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()
                .Single(e => string.Equals(e.RoutePattern.RawText, routePattern, StringComparison.Ordinal) &&
                             (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(method, StringComparer.OrdinalIgnoreCase) ?? false));

        public async Task<(int Status, string Body)> InvokeAsync(
            string method,
            string routePattern,
            Dictionary<string, string> routeValues,
            (ClaimsPrincipal User, SecurityPrincipalContext SecCtx) caller,
            string? jsonBody = null)
        {
            var endpoint = FindEndpoint(method, routePattern);
            var ctx = new DefaultHttpContext
            {
                RequestServices = Provider,
                User = caller.User,
                TraceIdentifier = "fixed-trace"
            };
            ctx.Items[SecurityPrincipalContext.ItemKey] = caller.SecCtx;
            ctx.Request.Method = method;
            ctx.Request.Path = routePattern;
            foreach (var (k, v) in routeValues)
            {
                ctx.Request.RouteValues[k] = v;
            }

            if (jsonBody is not null)
            {
                ctx.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetectionFeature(true));
                ctx.Request.ContentType = "application/json";
                var bytes = Encoding.UTF8.GetBytes(jsonBody);
                ctx.Request.Body = new MemoryStream(bytes);
                ctx.Request.ContentLength = bytes.Length;
            }

            ctx.Response.Body = new MemoryStream();
            await endpoint.RequestDelegate!(ctx);
            ctx.Response.Body.Position = 0;
            var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
            return (ctx.Response.StatusCode, body);
        }
    }

    private sealed class StubDomainRepo(Guid domainId, Sid ownerGroupSid) : IGovernanceDomainRepository
    {
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>([]);
        public Task<GovernanceDomain?> GetAsync(Guid id, CancellationToken ct = default) =>
            Task.FromResult<GovernanceDomain?>(id == domainId
                ? new GovernanceDomain(domainId, "Sales", null, null, ownerGroupSid, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow)
                : null);
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteAsync(Guid id, int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task AssignTablesAsync(Guid id, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult(new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domainId), ownerGroupSid, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: true));
    }

    private sealed class StubWormAuditService : IWormConfigurationAuditService
    {
        public string? CurrentConfigHash => null;
        public string ComputeCanonicalHash(ClassificationOptions options) => string.Empty;
        public ValueTask<WormConfigurationRecord?> AuditConfigurationSnapshotAsync(string trigger, string actorSid = "SYSTEM", CancellationToken ct = default) =>
            ValueTask.FromResult<WormConfigurationRecord?>(null);
    }

    private sealed class BodyDetectionFeature(bool canHaveBody) : IHttpRequestBodyDetectionFeature
    {
        public bool CanHaveBody { get; } = canHaveBody;
    }

    private sealed class PermissiveProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) => serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);
        public bool IsService(Type serviceType) => serviceType.IsInterface || inner.GetService(serviceType) != null;
        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class TestRoutes(IServiceProvider sp) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = sp;
        public ICollection<EndpointDataSource> DataSources { get; } = [];
        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
