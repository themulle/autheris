using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using HotChocolate;
using HotChocolate.Configuration;
using HotChocolate.Execution;
using HotChocolate.Language;
using HotChocolate.Types.Descriptors.Configurations;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// The dbt quarantine gate resolves catalog root fields and registered relations to the real table ids the circuit breaker
/// stores health under, and never treats column or other nested field names as dbt models.
/// </summary>
public class DbtHealthExecutionMiddlewareCatalogTests
{
    private static readonly TableIdentifier OrdersId = new("sales", "mart", "orders");
    private static readonly TableIdentifier CustomersId = new("sales", "mart", "customers");

    private const string Sdl = """
        type Query { salesOrders: [Order] salesOrdersConnection: OrderConnection customers: [Customer] }
        type Order { id: Int status: String customer: Customer }
        type Customer { id: Int status: String }
        type OrderConnection { edges: [OrderEdge] }
        type OrderEdge { node: Order }
        type Mutation { customers(table: String): Int }
        """;

    private static CatalogTableType CreateTable(TableIdentifier id, string typeName, string queryField, IReadOnlyList<CatalogRelationField> relations) =>
        new(
            id,
            typeName,
            queryField,
            typeName + "Filter",
            typeName + "OrderBy",
            new TableMetadata
            {
                Identifier = id,
                Table = new Table { Id = Guid.NewGuid(), SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
                Columns = []
            },
            [],
            relations);

    private static readonly CatalogTableType OrdersTable = CreateTable(
        OrdersId,
        "Order",
        "salesOrders",
        [new CatalogRelationField("customer", "orders_customer", CustomersId, "Customer", false, ["customer_id"], ["id"], RelationCardinality.ManyToOne)]);

    private static readonly CatalogTableType CustomersTable = CreateTable(CustomersId, "Customer", "customers", []);

    /// <summary>Attaches the catalog root field feature the production schema builder attaches to every table root field.</summary>
    public sealed class CatalogFeatureInterceptor : TypeInterceptor
    {
        public override void OnBeforeCompleteType(ITypeCompletionContext completionContext, TypeSystemConfiguration configuration)
        {
            if (configuration is ObjectTypeConfiguration { Name: "Query" } query)
            {
                query.Fields.Single(f => f.Name == "salesOrders").Features.Set(new CatalogRootFieldFeature(OrdersTable, null!));
                query.Fields.Single(f => f.Name == "salesOrdersConnection").Features.Set(new CatalogRootFieldFeature(OrdersTable, null!));
                query.Fields.Single(f => f.Name == "customers").Features.Set(new CatalogRootFieldFeature(CustomersTable, null!));
            }
        }
    }

    private static ClaimsPrincipal Caller() =>
        new(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.Name, "Alice")], "TestAuth"));

    private static ITableAccessResolver AllowingResolver(ClaimsPrincipal principal, List<TableIdentifier>? resolved = null) =>
        new StubTableAccessResolver((_, id) =>
        {
            resolved?.Add(id);
            var meta = new TableMetadata { Identifier = id, Table = new Table { TableName = id.TableName, SchemaName = id.Schema, SourceName = id.Domain } };
            return new ResolvedTableAccess(
                meta,
                TableAccessDecision.Allowed(id, new Dictionary<string, ColumnAccessLevel>(), null, true),
                TestTenants.Default,
                new Sid("user-1"),
                principal);
        });

    private static IDbtHealthCircuitBreaker QuarantinedOnly(params TableIdentifier[] quarantined) => new QuarantiningCircuitBreaker(quarantined);

    private static async Task<string> ExecuteAsync(
        string document,
        IDbtHealthCircuitBreaker circuitBreaker,
        ITableAccessResolver accessResolver,
        ClaimsPrincipal principal,
        IDbtTestTargetMap? targetMap = null)
    {
        var services = new ServiceCollection()
            .AddSingleton(circuitBreaker)
            .AddSingleton<ITableMetadataRepository>(new InMemoryTableMetadataRepository())
            .AddSingleton(accessResolver);
        if (targetMap != null)
        {
            services.AddSingleton(targetMap);
        }

        var builder = services.AddGraphQLServer().AddDocumentFromString(Sdl).TryAddTypeInterceptor<CatalogFeatureInterceptor>();
        foreach (var type in Utf8GraphQLParser.Parse(Sdl).Definitions.OfType<ObjectTypeDefinitionNode>())
        {
            foreach (var field in type.Fields)
            {
                builder = builder.AddResolver(type.Name.Value, field.Name.Value, _ => (object?)null);
            }
        }

        var executor = await builder
            .UseRequest<DbtHealthExecutionMiddleware>()
            .UseDefaultPipeline()
            .BuildRequestExecutorAsync();

        var request = OperationRequestBuilder.New()
            .SetDocument(document)
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        return result.ToJson();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_MappedCatalogModelInError_ReturnsTableInQuarantine()
    {
        // The manifest maps model "orders" to sales.mart.orders; an error run result quarantines that real table id.
        var targetMap = new DbtTestTargetMap();
        targetMap.Replace(
            TestTenants.Default,
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase)
            {
                ["model.shop.orders"] = OrdersId,
                ["orders"] = OrdersId
            },
            new Dictionary<string, IReadOnlyList<string>>());
        var circuitBreaker = new DbtHealthCircuitBreaker(targetMap);
        const string runResults = """
            { "results": [ { "status": "error", "unique_id": "model.shop.orders", "message": "boom" } ] }
            """;
        await using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(runResults)))
        {
            await circuitBreaker.RecordRunResultsAsync(stream, TestTenants.Default);
        }

        (await circuitBreaker.GetTableHealthAsync(OrdersId)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);

        var principal = Caller();
        var resolved = new List<TableIdentifier>();
        var accessResolver = AllowingResolver(principal, resolved);
        var json = await ExecuteAsync("{ salesOrders { id } }", circuitBreaker, accessResolver, principal, targetMap);

        json.ShouldContain("TABLE_IN_QUARANTINE");
        resolved.ShouldContain(OrdersId);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_MappedCatalogModelViaConnectionRoot_ReturnsTableInQuarantine()
    {
        var principal = Caller();
        var json = await ExecuteAsync(
            "{ salesOrdersConnection { edges { node { id } } } }",
            QuarantinedOnly(OrdersId),
            AllowingResolver(principal),
            principal);

        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_QuarantinedRelationTarget_ReturnsTableInQuarantine()
    {
        var principal = Caller();
        var json = await ExecuteAsync(
            "{ salesOrders { id ...C } } fragment C on Order { customer { id } }",
            QuarantinedOnly(CustomersId),
            AllowingResolver(principal),
            principal);

        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_UnmappedCatalogModelGuessedKey_ReturnsTableInQuarantine()
    {
        // No manifest mapping: the circuit breaker stores the model's health under (tenant, "default", model).
        var principal = Caller();
        var json = await ExecuteAsync(
            "{ salesOrders { id } }",
            QuarantinedOnly(new TableIdentifier(TestTenants.DefaultId, "default", "orders")),
            AllowingResolver(principal),
            principal);

        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_ColumnNamedLikeQuarantinedModel_OnHealthyTable_Succeeds()
    {
        // A model "status" is quarantined under its fallback key; selecting the column "status" of a healthy table reads no such model.
        var principal = Caller();
        var circuitBreaker = QuarantinedOnly(
            new TableIdentifier(TestTenants.DefaultId, "default", "status"),
            new TableIdentifier("default", "default", "status"));

        var json = await ExecuteAsync("{ customers { id status } salesOrders { status } }", circuitBreaker, AllowingResolver(principal), principal);

        json.ShouldNotContain("TABLE_IN_QUARANTINE");
        json.ShouldNotContain("dbt_health");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_MutationFieldNamedLikeCatalogRoot_StillCollectsTableArgument()
    {
        // A mutation field that shares its name with a catalog query root is not a table read; its table argument names a model.
        var principal = Caller();
        var json = await ExecuteAsync(
            "mutation { customers(table: \"orders\") }",
            QuarantinedOnly(new TableIdentifier(TestTenants.DefaultId, "default", "orders")),
            AllowingResolver(principal),
            principal);

        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtHealthMiddleware_AliasedInlineFragmentRelationUnderSkip_ReturnsTableInQuarantine()
    {
        // Aliases, inline fragments and @skip do not hide a relation target: directives are not evaluated (fail closed).
        var principal = Caller();
        var json = await ExecuteAsync(
            "query($s: Boolean = true) { o: salesOrdersConnection { edges { node { ... on Order { c: customer @skip(if: $s) { id } } } } } }",
            QuarantinedOnly(CustomersId),
            AllowingResolver(principal),
            principal);

        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    public async Task DbtHealthMiddleware_MappedModel_GuessedKeyOfFieldNameIsNotConsulted()
    {
        // The model is mapped, so a stale health entry under the guessed key of the field or table name does not apply.
        var targetMap = new DbtTestTargetMap();
        targetMap.Replace(
            TestTenants.Default,
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["orders"] = OrdersId },
            new Dictionary<string, IReadOnlyList<string>>());
        var principal = Caller();
        var circuitBreaker = QuarantinedOnly(
            new TableIdentifier(TestTenants.DefaultId, "default", "orders"),
            new TableIdentifier(TestTenants.DefaultId, "default", "salesOrders"));

        var json = await ExecuteAsync("{ salesOrders { id } }", circuitBreaker, AllowingResolver(principal), principal, targetMap);

        json.ShouldNotContain("TABLE_IN_QUARANTINE");
    }

    /// <summary>Reports the given ids as quarantined and every other id as healthy.</summary>
    private sealed class QuarantiningCircuitBreaker(TableIdentifier[] quarantined) : IDbtHealthCircuitBreaker
    {
        public ValueTask<DbtHealthState> GetTableHealthAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new DbtHealthState(
                table,
                quarantined.Contains(table) ? DbtModelHealthStatus.Quarantined : DbtModelHealthStatus.Healthy,
                [],
                DateTimeOffset.UtcNow));

        public Task<DbtHealthState> SetTableHealthAsync(TableIdentifier table, DbtModelHealthStatus status, IReadOnlyList<DbtTestFailure> failures, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyDictionary<TableIdentifier, DbtHealthState>> GetAllHealthStatesAsync(CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<DbtRunResultsReport> RecordRunResultsAsync(Stream runResultsStream, TenantId tenant, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task ResetTableHealthAsync(TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();

        public Task ResetAllAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }
}
