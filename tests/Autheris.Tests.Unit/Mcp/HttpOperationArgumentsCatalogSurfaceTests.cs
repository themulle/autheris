namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class HttpOperationArgumentsCatalogSurfaceTests
{
    private const string Tenant = "tenant-a";
    private const string UserSid = "S-1-5-21-USER";
    private static readonly TableIdentifier TasksId = new("jobs", "api", "tasks");
    private static readonly TableIdentifier HiddenTasksId = new("jobs", "api", "hidden_tasks");

    private static TableMetadata CreateTasksTable(TableIdentifier? id = null, bool hidden = false) => new()
    {
        Identifier = id ?? TasksId,
        OwnerTenantId = Tenant,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = "jobs",
            SchemaName = (id ?? TasksId).Schema,
            TableName = (id ?? TasksId).TableName,
            DisplayName = "Job Tasks",
            Description = "Tasks of a job",
            DataSourceType = DataSourceType.HttpDeclarative,
            IsActive = true,
            DiscoveryHidden = hidden,
            HttpEndpoint = new HttpEndpointDescriptor
            {
                BaseUrl = "https://jobs.example.com",
                PathTemplate = "/jobs/{jobId}/tasks",
                Parameters =
                [
                    new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true, Format: "uuid", Description: "Job UUID"),
                    new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: false, Description: "Optional task status"),
                    new HttpEndpointParameter("tenant_id", HttpParameterLocation.Query, "string", Required: false)
                ]
            }
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "varchar", Description = "Task id" },
            new TableColumn { ColumnName = "title", DataType = "varchar", Description = "Task title" }
        ]
    };

    private static ClaimsPrincipal Caller() => DiscoveryTestBuilder.User(UserSid, Tenant);

    private static (
        McpDatasetCatalog McpWithDiscovery,
        McpDatasetCatalog McpFallback,
        CatalogDiscoveryService DiscoveryApi,
        ExternalCatalogReader ExternalReader) BuildSurfaces(TableMetadata[] tables, bool grantConsent = true)
    {
        var opts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            Mcp = new McpOptions { Enabled = true },
            Catalog = new DataCatalogOptions()
        };
        var gwOpts = Options.Create(opts);

        var consents = new InMemoryConsentRepository();
        if (grantConsent)
        {
            foreach (var t in tables)
            {
                consents.Add(new Consent
                {
                    Id = Guid.NewGuid(),
                    GranteeSid = new Sid(UserSid),
                    TenantId = new TenantId(Tenant),
                    TableIdentifier = t.Identifier,
                    Effect = ConsentEffect.Allow,
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                    ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                    ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
                });
            }
        }

        var repo = new InMemoryTableMetadataRepository(tables);
        var relRepo = new InMemoryTableRelationRepository();
        var graphQlMap = new CatalogGraphQlMap(repo, relRepo);
        var visibility = CatalogVisibilityTestFactory.Create(repo, consents, opts);
        var auditRepo = new InMemoryAuditLogRepository();
        var auditWriter = new InMemoryAuditWriter();

        var discoveryRepo = new FakeDiscoveryTableRepository();
        discoveryRepo.Tables.AddRange(tables);
        var pdp = new FakeAccessDecisionPoint(req =>
            grantConsent
                ? TableAccessDecision.Allowed(
                    req.Object.Identifier,
                    new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["id"] = ColumnAccessLevel.Clear,
                        ["title"] = ColumnAccessLevel.Clear
                    },
                    hasUnconstrainedColumnAllow: true)
                : TableAccessDecision.Denied(req.Object.Identifier, "Denied"));

        var discovery = new DiscoveryService(
            discoveryRepo,
            pdp,
            consents,
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            auditWriter,
            gwOpts,
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance);

        var mcpWithDiscovery = new McpDatasetCatalog(
            repo,
            consents,
            new StubGatewayExecutionService(),
            auditRepo,
            options: gwOpts,
            graphQlMap: graphQlMap,
            visibilityService: visibility,
            discoveryService: discovery,
            switches: ReadPathSwitches.From(opts));

        var mcpFallback = new McpDatasetCatalog(
            repo,
            consents,
            new StubGatewayExecutionService(),
            auditRepo,
            options: gwOpts,
            graphQlMap: graphQlMap,
            visibilityService: visibility,
            discoveryService: null,
            switches: ReadPathSwitches.From(opts));

        var catalogDiscovery = new CatalogDiscoveryService(
            repo,
            auditWriter,
            gwOpts,
            visibilityService: visibility,
            graphQlMap: graphQlMap,
            discoveryService: discovery);

        var externalReader = new ExternalCatalogReader(
            discoveryRepo,
            discovery,
            consents,
            new FakeDiscoveryOwnershipRepository(),
            new NoopWorkflowConfigRepo(),
            new NoopCatalogChangeStore(),
            gwOpts,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        return (mcpWithDiscovery, mcpFallback, catalogDiscovery, externalReader);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DescribeDataset_FullAndBrief_ExposesOperationArguments_AndGraphQlListArguments(bool useDiscovery)
    {
        var tasks = CreateTasksTable();
        var (mcpWithDiscovery, mcpFallback, catalogDiscovery, externalReader) = BuildSurfaces([tasks]);
        var mcp = useDiscovery ? mcpWithDiscovery : mcpFallback;

        var desc = await mcp.DescribeDatasetAsync(Caller(), TasksId.ToString(), language: null, brief: false);
        desc.OperationArguments.ShouldNotBeNull();
        desc.OperationArguments!.Select(static a => (a.Name, a.Location, a.Type, a.Format, a.Required, a.Description)).ShouldBe(
        [
            ("jobId", "path", "string", "uuid", true, "Job UUID"),
            ("status", "query", "string", (string?)null, false, "Optional task status")
        ]);

        desc.GraphQl.ShouldNotBeNull();
        desc.GraphQl!.Variables!.Select(static a => a.Name).ShouldBe(["jobId", "status", "where", "orderBy", "first", "offset"]);

        var fullJson = JsonSerializer.Serialize(desc, McpResultJson.Options);
        fullJson.ShouldContain("\"operationArguments\"");

        var brief = await mcp.DescribeDatasetAsync(Caller(), TasksId.ToString(), language: null, brief: true);
        var briefWire = McpCatalogWire.Brief(brief);
        briefWire.OperationArguments.ShouldNotBeNull();
        briefWire.OperationArguments!.Count.ShouldBe(2);
        JsonSerializer.Serialize(briefWire, McpResultJson.Options).ShouldContain("\"operationArguments\"");

        var detail = await catalogDiscovery.GetDatasetDetailAsync(
            TasksId, new RequestContext(Caller(), new TenantId(Tenant), null));
        detail.ShouldNotBeNull();
        detail!.OperationArguments.ShouldNotBeNull();
        detail.OperationArguments!.Count.ShouldBe(2);

        var ext = await externalReader.GetObjectAsync(Caller(), new TenantId(Tenant), TasksId.ToString());
        ext.IsSuccess.ShouldBeTrue();
        ext.Value!.OperationArguments.ShouldNotBeNull();
        ext.Value.OperationArguments!.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenOrDeniedHttpDataset_DoesNotLeakOperationArguments()
    {
        var visible = CreateTasksTable(TasksId);
        var hidden = CreateTasksTable(HiddenTasksId, hidden: true);
        var (mcpWithDiscovery, mcpFallback, catalogDiscovery, externalReader) = BuildSurfaces([visible, hidden], grantConsent: false);

        await Should.ThrowAsync<TableNotFoundException>(() =>
            mcpWithDiscovery.DescribeDatasetAsync(Caller(), HiddenTasksId.ToString()));
        await Should.ThrowAsync<TableNotFoundException>(() =>
            mcpFallback.DescribeDatasetAsync(Caller(), TasksId.ToString()));

        var detail = await catalogDiscovery.GetDatasetDetailAsync(
            HiddenTasksId, new RequestContext(Caller(), new TenantId(Tenant), null));
        detail.ShouldBeNull();

        var ext = await externalReader.GetObjectAsync(Caller(), new TenantId(Tenant), HiddenTasksId.ToString());
        ext.IsSuccess.ShouldBeFalse();
        ext.Error!.Code.ShouldBe("OBJECT_NOT_FOUND");
    }

    private sealed class NoopWorkflowConfigRepo : IConsentWorkflowConfigRepository
    {
        public Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<ConsentWorkflowRoute?>(null);
        public Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(TenantId tenantId, Guid systemId, CancellationToken ct = default) =>
            Task.FromResult<ExternalWorkflowSystem?>(null);
    }

    private sealed class NoopCatalogChangeStore : ICatalogChangeStore
    {
        public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(new Dictionary<string, CatalogObjectVersionRow>());
        public Task<long> ApplyVersionChangesAsync(TenantId tenantId, IReadOnlyList<CatalogVersionUpsert> upserts, DateTimeOffset changedAt, CancellationToken ct = default) =>
            Task.FromResult(0L);
        public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(TenantId tenantId, long sinceSeq, int limit, CancellationToken ct = default) =>
            Task.FromResult(new CatalogChangesFeedResult([], 0));
        public Task<IReadOnlyList<TenantId>> ListKnownTenantIdsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TenantId>>([]);
    }
}
