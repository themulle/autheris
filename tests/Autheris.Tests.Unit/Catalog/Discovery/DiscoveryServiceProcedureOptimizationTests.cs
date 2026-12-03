namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DiscoveryServiceProcedureOptimizationTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");

    private sealed class CountingProcedureExecutionService(Func<RegisteredProcedure, bool> isVisible) : IProcedureExecutionService
    {
        public ConcurrentBag<string> EvaluatedProcedures { get; } = [];

        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            EvaluatedProcedures.Add(procedure.Definition.Name);
            return Task.FromResult(isVisible(procedure));
        }

        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class CountingMetadataRepository : ITableMetadataRepository
    {
        public List<TableMetadata> Tables { get; } = [];
        public int GetTableMetadataCalls => _getTableMetadataCalls;
        private int _getTableMetadataCalls;

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _getTableMetadataCalls);
            return Task.FromResult(Tables.FirstOrDefault(t => t.Identifier.Equals(table)));
        }

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<long> FlushCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(1L);

        public Task<DatasetCatalogSettings?> GetDatasetCatalogSettingsAsync(TableIdentifier table, bool strict = true, CancellationToken ct = default) =>
            Task.FromResult<DatasetCatalogSettings?>(null);
    }

    private sealed class ThreadSafeAllowAllPdp : IAccessDecisionPoint
    {
        public ConcurrentBag<(AccessOperation Operation, AccessTransport Transport, TableIdentifier ObjectId)> Requests { get; } = [];

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Requests.Add((request.Operation, request.Transport, request.Object.Identifier));
            return ValueTask.FromResult(TableAccessDecision.Allowed(
                request.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(),
                hasUnconstrainedColumnAllow: true));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default)
        {
            var results = new List<TableAccessDecision>(objects.Count);
            foreach (var obj in objects)
            {
                Requests.Add((operation, transport, obj.Identifier));
                results.Add(TableAccessDecision.Allowed(
                    obj.Identifier,
                    new Dictionary<string, ColumnAccessLevel>(),
                    hasUnconstrainedColumnAllow: true));
            }

            return ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(results);
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class NoopProcedureInvoker : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition,
            IReadOnlyDictionary<string, object?> clientValues,
            ProcedureSecurityContext security,
            int rowBudget,
            CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private static ProcedureDefinition MakeDefinition(string name, string domain, string? tenantId, string resultTable = "dbo.orders") =>
        new(
            Name: name,
            Summary: $"Summary for {name}",
            ProcedureName: $"dbo.usp_{name}",
            Mode: ProcedureMode.Read,
            DataSource: domain,
            Parameters: [new ProcedureParameter("id", "int", typeof(int), IsRequired: true)],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: resultTable,
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30)
        {
            TenantId = tenantId
        };

    private static ProcedureValidationResult ValidFor(params string[] tables) =>
        new(true, [], ["id"], tables, new Dictionary<string, string>());

    private static void RegisterActive(InMemoryProcedureRegistry registry, TenantId tenant, ProcedureDefinition definition, params string[] referencedTables)
    {
        registry.Register(tenant, definition);
        registry.TryGet(tenant, definition.Name, out var registered).ShouldBeTrue();
        registry.TryMarkActive(registered!.Definition, ValidFor(referencedTables)).ShouldBeTrue();
    }

    [Fact]
    public async Task GetAsync_SingleProcedureAmongMany_EvaluatesOnlyThatProcedure()
    {
        var repo = new CountingMetadataRepository();
        var orders = DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: TenantA.Value);
        var employees = DiscoveryTestBuilder.MakeTable("hr", "employees", ownerTenantId: TenantA.Value);
        repo.Tables.AddRange([orders, employees]);

        var registry = new InMemoryProcedureRegistry();
        const int totalInTenantA = 25;
        for (var i = 0; i < totalInTenantA; i++)
        {
            var domain = i % 2 == 0 ? "sales" : "hr";
            var table = domain == "sales" ? "dbo.orders" : "dbo.employees";
            RegisterActive(registry, TenantA, MakeDefinition($"proc_{i:D2}", domain, TenantA.Value, table), table);
        }

        for (var i = 0; i < 10; i++)
        {
            RegisterActive(registry, TenantB, MakeDefinition($"foreign_{i:D2}", "sales", TenantB.Value, "dbo.orders"), "dbo.orders");
        }

        var countingExecution = new CountingProcedureExecutionService(_ => true);
        var procedureCatalog = new ProcedureCatalog(registry, countingExecution);
        var pdp = new ThreadSafeAllowAllPdp();

        var service = new DiscoveryService(
            repo,
            pdp,
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions()),
            procedureCatalog: procedureCatalog,
            logger: NullLogger<DiscoveryService>.Instance);

        var caller = DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.User("S-USER", TenantA.Value), TenantA);
        var result = await service.GetAsync(new TableIdentifier("sales", "procedure", "proc_14"), caller);

        result.ShouldNotBeNull();
        result!.Name.ShouldBe("proc_14");
        countingExecution.EvaluatedProcedures.ToArray().ShouldBe(["proc_14"]);
    }

    [Fact]
    public async Task GetAsync_And_ListAsync_UseVisibleTablesSnapshot_WithoutPerTableRepositoryRoundTrips()
    {
        var repo = new CountingMetadataRepository();
        var salesOrders = DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: TenantA.Value);
        var hrEmployees = DiscoveryTestBuilder.MakeTable("hr", "employees", ownerTenantId: TenantA.Value);
        var hiddenOrders = DiscoveryTestBuilder.MakeTable("sales", "hidden_orders", ownerTenantId: TenantA.Value, hidden: true);
        var foreignOrders = DiscoveryTestBuilder.MakeTable("sales", "foreign_orders", ownerTenantId: TenantB.Value);
        repo.Tables.AddRange([salesOrders, hrEmployees, hiddenOrders, foreignOrders]);

        var registry = new InMemoryProcedureRegistry();
        RegisterActive(registry, TenantA, MakeDefinition("sales_one", "sales", TenantA.Value, "dbo.orders"), "dbo.orders");
        RegisterActive(registry, TenantA, MakeDefinition("sales_two", "sales", TenantA.Value, "dbo.orders"), "dbo.orders");
        RegisterActive(registry, TenantA, MakeDefinition("sales_uses_hidden", "sales", TenantA.Value, "dbo.hidden_orders"), "dbo.hidden_orders");
        RegisterActive(registry, TenantA, MakeDefinition("hr_one", "hr", TenantA.Value, "dbo.employees"), "dbo.employees");
        RegisterActive(registry, TenantB, MakeDefinition("tenant_b_proc", "sales", TenantB.Value, "dbo.orders"), "dbo.orders");

        var pdp = new ThreadSafeAllowAllPdp();
        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var execution = new GovernedProcedureExecutionService(
            registry,
            new NoopProcedureInvoker(),
            gatewayOptions,
            NullAuditLogRepository.Instance,
            tableRepository: repo,
            accessDecisionPoint: pdp,
            concurrencyGate: GrantAllReadConcurrencyGate.Instance);
        var procedureCatalog = new ProcedureCatalog(registry, execution);

        var service = new DiscoveryService(
            repo,
            pdp,
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            procedureCatalog: procedureCatalog,
            logger: NullLogger<DiscoveryService>.Instance);

        var caller = DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.User("S-USER", TenantA.Value), TenantA);

        // Single-procedure GetAsync must evaluate only that single procedure and perform 0 per-table GetTableMetadataAsync calls.
        var single = await service.GetAsync(new TableIdentifier("sales", "procedure", "sales_one"), caller);
        single.ShouldNotBeNull();
        single!.Name.ShouldBe("sales_one");
        repo.GetTableMetadataCalls.ShouldBe(0);
        pdp.Requests.Count(r => r.Transport == AccessTransport.Procedure).ShouldBe(1);

        // Domain-filtered ListAsync must evaluate only the eligible in-domain, in-tenant procedures with 0 GetTableMetadataAsync calls.
        var page = await service.ListAsync(new DiscoveryQuery(Domain: "sales", IncludeProcedures: true), caller);
        page.Items.Where(i => i.Kind == DiscoveryObjectKind.Procedure).Select(i => i.Name)
            .ShouldBe(["sales_one", "sales_two"], ignoreOrder: true);
        repo.GetTableMetadataCalls.ShouldBe(0);
        // 1 from GetAsync + 2 from ListAsync (sales_one, sales_two); hr_one, tenant_b_proc, and sales_uses_hidden are skipped before PDP.
        pdp.Requests.Count(r => r.Transport == AccessTransport.Procedure).ShouldBe(3);

        // Tag or non-procedure schema filter skips procedure visibility evaluation completely.
        var byTag = await service.ListAsync(new DiscoveryQuery(Tag: "core", IncludeProcedures: true), caller);
        byTag.Items.ShouldNotContain(i => i.Kind == DiscoveryObjectKind.Procedure);
        var bySchema = await service.ListAsync(new DiscoveryQuery(Schema: "dbo", IncludeProcedures: true), caller);
        bySchema.Items.ShouldNotContain(i => i.Kind == DiscoveryObjectKind.Procedure);
        pdp.Requests.Count(r => r.Transport == AccessTransport.Procedure).ShouldBe(3);
    }
}
