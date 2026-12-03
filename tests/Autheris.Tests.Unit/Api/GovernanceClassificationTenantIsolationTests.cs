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
public sealed class GovernanceClassificationTenantIsolationTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid AdminASid = new("S-1-5-21-1001-10");
    private static readonly Sid AdminBSid = new("S-1-5-21-1002-10");
    private static readonly Sid OwnerASid = new("S-1-5-21-1001-20");
    private static readonly Sid ConsumerASid = new("S-1-5-21-1001-30");
    private static readonly Sid ConsumerBSid = new("S-1-5-21-1002-30");
    private static readonly Sid OwnerGroupASid = new("S-1-5-21-1001-512");
    private static readonly TableIdentifier SharedTable = new("crm", "public", "customers");

    [Fact]
    public async Task ProposalStore_ScopesAllReadsByTenant_AndRejectsCrossTenantOverwrite()
    {
        var store = new InMemoryClassificationProposalStore();
        var proposalA = CreateProposal(TenantA, OwnerASid.Value);
        var proposalB = CreateProposal(TenantB, "S-1-5-21-1002-20");
        var legacyNullTenant = CreateProposal(tenantId: null, ownerSid: OwnerASid.Value);

        await store.SaveProposalAsync(proposalA);
        await store.SaveProposalAsync(proposalB);
        await store.SaveProposalAsync(legacyNullTenant);

        (await store.GetProposalByIdAsync(proposalA.ProposalId, TenantA)).ShouldBe(proposalA);
        (await store.GetProposalByIdAsync(proposalA.ProposalId, TenantB)).ShouldBeNull();
        (await store.GetProposalByIdAsync(proposalA.ProposalId, default)).ShouldBeNull();
        (await store.GetProposalByIdAsync(legacyNullTenant.ProposalId, TenantA)).ShouldBeNull();
        (await store.GetProposalByIdAsync(legacyNullTenant.ProposalId, default)).ShouldBeNull();

        var pendingA = await store.GetPendingProposalsAsync(TenantA);
        pendingA.Select(p => p.ProposalId).ShouldBe([proposalA.ProposalId]);

        var pendingB = await store.GetPendingProposalsAsync(TenantB);
        pendingB.Select(p => p.ProposalId).ShouldBe([proposalB.ProposalId]);

        (await store.GetPendingProposalsAsync(default)).ShouldBeEmpty();

        (await store.GetProposalByTableAsync(SharedTable, TenantA))!.ProposalId.ShouldBe(proposalA.ProposalId);
        (await store.GetProposalByTableAsync(SharedTable, TenantB))!.ProposalId.ShouldBe(proposalB.ProposalId);
        (await store.GetProposalByTableAsync(SharedTable, default)).ShouldBeNull();

        await Should.ThrowAsync<InvalidOperationException>(() =>
            store.SaveProposalAsync(proposalA with { TenantId = TenantB }));
    }

    [Fact]
    public async Task ClassificationEngine_PopulatesTenantId_FromContext()
    {
        var store = new InMemoryClassificationProposalStore();
        var engine = new ClassificationEngine(
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Classification = new ClassificationOptions() }),
            NullLogger<ClassificationEngine>.Instance,
            proposalStore: store);

        var proposal = await engine.ClassifyTableAsync(new TableClassificationContext(
            SharedTable,
            [new ColumnMetadataContext("email", "varchar(255)")],
            ExistingDataOwnerSid: OwnerASid.Value,
            TenantId: TenantA));

        proposal.TenantId.ShouldBe(TenantA);
        var storedInA = await store.GetProposalByIdAsync(proposal.ProposalId, TenantA);
        storedInA.ShouldNotBeNull();
        storedInA.TenantId.ShouldBe(TenantA);
        (await store.GetProposalByIdAsync(proposal.ProposalId, TenantB)).ShouldBeNull();
    }

    [Fact]
    public async Task StateMachine_RejectsCrossTenantAndMissingTenantTransitions()
    {
        var store = new InMemoryClassificationProposalStore();
        var smWithStore = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Classification = new ClassificationOptions() }),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            store);

        var proposalA = CreateProposal(TenantA, OwnerASid.Value);
        await store.SaveProposalAsync(proposalA);

        var wrongTenantResult = await smWithStore.TransitionAsync(
            proposalA,
            new TableClassificationApprovalRequest(
                proposalA.ProposalId,
                proposalA.TableIdentifier,
                OwnerASid,
                "DATA_OWNER",
                "APPROVE",
                [],
                TenantId: TenantB));

        wrongTenantResult.Success.ShouldBeFalse();
        (await store.GetProposalByIdAsync(proposalA.ProposalId, TenantA))!.Status.ShouldBe("PENDING_OWNER_REVIEW");

        var missingTenantResult = await smWithStore.TransitionAsync(
            proposalA,
            new TableClassificationApprovalRequest(
                proposalA.ProposalId,
                proposalA.TableIdentifier,
                OwnerASid,
                "DATA_OWNER",
                "APPROVE",
                [],
                TenantId: null));

        missingTenantResult.Success.ShouldBeFalse();
        missingTenantResult.ErrorCode.ShouldBe("PROPOSAL_TENANT_MISMATCH");

        var smWithoutStore = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Classification = new ClassificationOptions() }),
            NullLogger<ClassificationWorkflowStateMachine>.Instance);

        var directMismatch = await smWithoutStore.TransitionAsync(
            proposalA,
            new TableClassificationApprovalRequest(
                proposalA.ProposalId,
                proposalA.TableIdentifier,
                OwnerASid,
                "DATA_OWNER",
                "APPROVE",
                [],
                TenantId: TenantB));

        directMismatch.Success.ShouldBeFalse();
        directMismatch.ErrorCode.ShouldBe("PROPOSAL_TENANT_MISMATCH");
    }

    [Fact]
    public async Task Endpoints_EnforceNamedAuthPolicies_AndTenantScopedProposalAccess()
    {
        var harness = BuildHarness();
        await using var _ = harness.Provider;

        var proposalA = CreateProposal(TenantA, OwnerASid.Value);
        var proposalB = CreateProposal(TenantB, "S-1-5-21-1002-20");
        await harness.Store.SaveProposalAsync(proposalA);
        await harness.Store.SaveProposalAsync(proposalB);

        // Route-level authorization metadata must not have bare RequireAuthorization() and must reject anonymous / unauthorized roles.
        var getByIdEndpoint = harness.FindEndpoint("GET", "/api/governance/classification/proposals/{proposalId:guid}");
        var authData = getByIdEndpoint.Metadata.GetOrderedMetadata<IAuthorizeData>();
        authData.ShouldNotBeEmpty();
        authData.ShouldAllBe(a => !string.IsNullOrWhiteSpace(a.Policy));

        var pendingEndpoint = harness.FindEndpoint("GET", "/api/governance/classification/proposals/pending");
        pendingEndpoint.Metadata.GetOrderedMetadata<IAuthorizeData>()
            .ShouldContain(a => a.Policy == GatewayPolicies.GovernanceAdmin);

        var authz = harness.Provider.GetRequiredService<IAuthorizationService>();
        var anon = new ClaimsPrincipal(new ClaimsIdentity());
        (await authz.AuthorizeAsync(anon, new DefaultHttpContext { User = anon }, GatewayPolicies.AuthenticatedCaller)).Succeeded.ShouldBeFalse();
        (await authz.AuthorizeAsync(anon, new DefaultHttpContext { User = anon }, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        var (consumerBUser, consumerBSec) = BuildPrincipal(ConsumerBSid, TenantB, ["Consumer"]);
        (await authz.AuthorizeAsync(consumerBUser, new DefaultHttpContext { User = consumerBUser, Items = { [SecurityPrincipalContext.ItemKey] = consumerBSec } }, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();
        var (adminBUser, _) = BuildPrincipal(AdminBSid, TenantB, ["GovernanceAdmin"]);
        var spoofHeaderCtx = new DefaultHttpContext { User = adminBUser };
        spoofHeaderCtx.Request.Headers[SecurityContextFactory.TenantHeaderName] = TenantA.Value;
        (await authz.AuthorizeAsync(adminBUser, spoofHeaderCtx, GatewayPolicies.GovernanceAdmin)).Succeeded.ShouldBeFalse();

        // Tenant-B Consumer gets 404 on Tenant-A proposal, identical to an unknown GUID.
        var consumerBGetA = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(ConsumerBSid, TenantB, ["Consumer"]));
        var consumerBUnknown = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = Guid.NewGuid().ToString() },
            BuildPrincipal(ConsumerBSid, TenantB, ["Consumer"]));

        consumerBGetA.Status.ShouldBe(StatusCodes.Status404NotFound);
        consumerBUnknown.Status.ShouldBe(StatusCodes.Status404NotFound);
        JsonCode(consumerBGetA.Body).ShouldBe("RESOURCE_NOT_FOUND");
        JsonCode(consumerBUnknown.Body).ShouldBe("RESOURCE_NOT_FOUND");
        consumerBGetA.Body.ShouldBe(consumerBUnknown.Body);

        // Tenant-B GovernanceAdmin also gets 404 on Tenant-A proposal.
        var adminBGetA = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(AdminBSid, TenantB, ["GovernanceAdmin"]));
        adminBGetA.Status.ShouldBe(StatusCodes.Status404NotFound);

        // Tenant-A Consumer without reviewer capability gets 403 Forbidden on Tenant-A proposal.
        var consumerAGetA = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(ConsumerASid, TenantA, ["Consumer"]));
        consumerAGetA.Status.ShouldBe(StatusCodes.Status403Forbidden);

        // Tenant-A GovernanceAdmin and verified Tenant-A Data Owner get 200 OK.
        var adminAGetA = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(AdminASid, TenantA, ["GovernanceAdmin"]));
        adminAGetA.Status.ShouldBe(StatusCodes.Status200OK);

        var ownerAGetA = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/{proposalId:guid}",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(OwnerASid, TenantA, ["Consumer"], new HashSet<Sid> { OwnerGroupASid }));
        ownerAGetA.Status.ShouldBe(StatusCodes.Status200OK);

        // Tenant-B GovernanceAdmin pending list excludes Tenant-A proposals.
        var adminBPending = await harness.InvokeAsync(
            "GET",
            "/api/governance/classification/proposals/pending",
            new(),
            BuildPrincipal(AdminBSid, TenantB, ["GovernanceAdmin"]));
        adminBPending.Status.ShouldBe(StatusCodes.Status200OK);
        var listed = JsonSerializer.Deserialize<List<TableClassificationProposal>>(adminBPending.Body, JsonWebOptions)!;
        listed.Select(p => p.ProposalId).ShouldBe([proposalB.ProposalId]);
    }

    [Fact]
    public async Task Endpoints_CrossTenantApproveRejectTransition_Return404AndLeaveProposalUnchanged()
    {
        var harness = BuildHarness();
        await using var _ = harness.Provider;

        var proposalA = CreateProposal(TenantA, OwnerASid.Value);
        await harness.Store.SaveProposalAsync(proposalA);

        var adminB = BuildPrincipal(AdminBSid, TenantB, ["GovernanceAdmin"]);
        var consumerB = BuildPrincipal(ConsumerBSid, TenantB, ["Consumer"]);

        // Cross-tenant approve returns 404.
        var approveByAdminB = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/proposals/{proposalId:guid}/approve",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            adminB,
            """{"columnDecisions":[]}""");
        approveByAdminB.Status.ShouldBe(StatusCodes.Status404NotFound);

        var approveByConsumerB = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/proposals/{proposalId:guid}/approve",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            consumerB,
            """{"columnDecisions":[]}""");
        approveByConsumerB.Status.ShouldBe(StatusCodes.Status404NotFound);

        // Cross-tenant reject returns 404.
        var rejectByAdminB = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/proposals/{proposalId:guid}/reject",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            adminB,
            """{"reason":"nope"}""");
        rejectByAdminB.Status.ShouldBe(StatusCodes.Status404NotFound);

        // Cross-tenant transition returns 404.
        var transitionPayload = JsonSerializer.Serialize(new TableClassificationTransitionPayload(
            null,
            new TableClassificationApprovalRequest(
                proposalA.ProposalId,
                proposalA.TableIdentifier,
                default,
                string.Empty,
                "APPROVE",
                [])));
        var transitionByAdminB = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/transition",
            new(),
            adminB,
            transitionPayload);
        transitionByAdminB.Status.ShouldBe(StatusCodes.Status404NotFound);

        var stillOpen = await harness.Store.GetProposalByIdAsync(proposalA.ProposalId, TenantA);
        stillOpen.ShouldNotBeNull();
        stillOpen.Status.ShouldBe("PENDING_OWNER_REVIEW");

        // Classify-table ignores any client-supplied TenantId and stamps the authenticated request tenant.
        var spoofedContext = JsonSerializer.Serialize(new TableClassificationContext(
            SharedTable,
            [new ColumnMetadataContext("email", "varchar(255)")],
            ExistingDataOwnerSid: OwnerASid.Value,
            TenantId: TenantB));
        var classifyResp = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/classify-table",
            new(),
            BuildPrincipal(AdminASid, TenantA, ["GovernanceAdmin"]),
            spoofedContext);
        classifyResp.Status.ShouldBe(StatusCodes.Status200OK);
        var created = JsonSerializer.Deserialize<TableClassificationProposal>(classifyResp.Body, JsonWebOptions)!;
        created.TenantId.ShouldBe(TenantA);
        (await harness.Store.GetProposalByIdAsync(created.ProposalId, TenantA)).ShouldNotBeNull();
        (await harness.Store.GetProposalByIdAsync(created.ProposalId, TenantB)).ShouldBeNull();

        // Same-tenant GovernanceAdmin can approve.
        var approveByAdminA = await harness.InvokeAsync(
            "POST",
            "/api/governance/classification/proposals/{proposalId:guid}/approve",
            new() { ["proposalId"] = proposalA.ProposalId.ToString() },
            BuildPrincipal(AdminASid, TenantA, ["GovernanceAdmin"]),
            """{"columnDecisions":[]}""");
        approveByAdminA.Status.ShouldBe(StatusCodes.Status200OK);
        (await harness.Store.GetProposalByIdAsync(proposalA.ProposalId, TenantA))!.Status.ShouldBe("CLASSIFIED");
    }

    private static readonly JsonSerializerOptions JsonWebOptions = new(JsonSerializerDefaults.Web);

    private static string? JsonCode(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("code").GetString();
    }

    private static TableClassificationProposal CreateProposal(TenantId? tenantId, string? ownerSid) =>
        new(
            Guid.NewGuid(),
            SharedTable,
            ownerSid,
            "PENDING_OWNER_REVIEW",
            [new ColumnClassificationProposal("email", "varchar(255)", "L2_INTERNAL", 2, "EMAIL", "EMAIL_DOMAIN_RETAIN", 0.95, false)],
            DateTimeOffset.UtcNow,
            TenantId: tenantId);

    private static (ClaimsPrincipal User, SecurityPrincipalContext SecCtx) BuildPrincipal(
        Sid sid,
        TenantId tenant,
        string[] roles,
        IReadOnlySet<Sid>? groupSids = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid.Value),
            new("tenant_id", tenant.Value)
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var secCtx = SecurityPrincipalContext.FromPrincipal(principal, tenant) with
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
        var domains = new StubDomainRepo(domainId, OwnerGroupASid);
        var tables = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = SharedTable,
            OwnerTenantId = TenantA.Value,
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
            ctx.Items[SecurityPrincipalContext.TenantIdItemKey] = caller.SecCtx.TenantId;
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
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>([]);
        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid id, CancellationToken ct = default) =>
            Task.FromResult<GovernanceDomain?>(id == domainId
                ? new GovernanceDomain(domainId, tenant, "Sales", null, null, ownerGroupSid, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow)
                : null);
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteAsync(TenantId tenant, Guid id, int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) => throw new NotSupportedException();
        public Task AssignTablesAsync(TenantId tenant, Guid id, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult(tenant == TenantA
                ? new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domainId), ownerGroupSid, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: true)
                : ContainerDefaults.Unassigned);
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
