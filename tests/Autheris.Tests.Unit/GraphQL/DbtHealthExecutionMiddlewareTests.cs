using Autheris.Application.Governance.Ownership;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Interceptors;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

public class DbtHealthExecutionMiddlewareTests
{
    public sealed class DummyQuery
    {
        public string Orders(string? name = null) => name ?? "ok";
    }

    private static async Task<IRequestExecutor> CreateExecutorAsync(
        IDbtHealthCircuitBreaker circuitBreaker,
        ITableMetadataRepository tableRepo,
        ITableAccessResolver? accessResolver = null,
        IContainerOwnership? ownershipRepo = null)
    {
        var services = new ServiceCollection()
            .AddSingleton(circuitBreaker)
            .AddSingleton(tableRepo);

        if (accessResolver != null)
        {
            services.AddSingleton(accessResolver);
        }

        if (ownershipRepo != null)
        {
            services.AddSingleton(ownershipRepo);
        }

        return await services
            .AddGraphQLServer()
            .AddQueryType<DummyQuery>()
            .UseRequest<DbtHealthExecutionMiddleware>()
            .UseDefaultPipeline()
            .BuildRequestExecutorAsync();
    }

    [Fact]
    public async Task UnauthenticatedCaller_DoesNotDiscloseQuarantineStatus()
    {
        // Arrange
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = new InMemoryTableMetadataRepository();
        var accessResolver = new StubTableAccessResolver();

        var tableId = new TableIdentifier("default", "default", "orders");
        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(tableId, DbtModelHealthStatus.Quarantined, Array.Empty<DbtTestFailure>(), DateTimeOffset.UtcNow));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver);

        // Act: Execute without ClaimsPrincipal (unauthenticated)
        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();

        // Assert: unauthenticated callers must NOT see TABLE_IN_QUARANTINE
        json.ShouldNotContain("TABLE_IN_QUARANTINE");
        json.ShouldNotContain("Quarantined");
    }

    [Fact]
    public async Task Authenticated_UnauthorizedCaller_DoesNotDiscloseQuarantineStatus()
    {
        // Arrange
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();

        var tableId = new TableIdentifier("finance", "dbo", "orders");
        tableRepo.StubAllTables(new[] { new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } } });
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);

        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(tableId, DbtModelHealthStatus.Quarantined, Array.Empty<DbtTestFailure>(), DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "Alice") }, "TestAuth"));

        accessResolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(), Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(new ResolvedTableAccess(
                new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } },
                TableAccessDecision.Denied(tableId, "Not authorized"),
                new Sid("user-1"),
                principal));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver);

        // Act: Execute with authenticated user
        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();

        // Assert: unauthorized callers must NOT see TABLE_IN_QUARANTINE
        json.ShouldNotContain("TABLE_IN_QUARANTINE");
        json.ShouldNotContain("Quarantined");
    }

    /// <summary>The decision point refuses a quarantined table; the reason tells that the caller may read it otherwise.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Authenticated_AuthorizedCaller_DisclosesQuarantineStatus(bool refusedByTheDecisionPoint)
    {
        // Arrange
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();

        var tableId = new TableIdentifier("finance", "dbo", "orders");
        tableRepo.StubAllTables(new[] { new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } } });
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);

        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(tableId, DbtModelHealthStatus.Quarantined, Array.Empty<DbtTestFailure>(), DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "Alice") }, "TestAuth"));

        accessResolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(), Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(new ResolvedTableAccess(
                new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } },
                refusedByTheDecisionPoint
                    ? TableAccessDecision.Denied(tableId, "quarantined") with { Reasons = [new DecisionReason(DecisionStep.Precondition, Autheris.Application.Policy.Pdp.TableQuarantine.Code, "DataHealth", null)] }
                    : TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(), null, true),
                new Sid("user-1"),
                principal));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver);

        // Act: Execute with authorized user
        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();

        // Assert: authorized callers SHOULD be blocked by TABLE_IN_QUARANTINE
        json.ShouldContain("TABLE_IN_QUARANTINE");
        json.ShouldContain("Quarantined");
        result.ExpectOperationResult().Errors![0].Message.ShouldBe(
            Autheris.GraphQL.Security.GraphQlGateErrorCodes.FixedMessage(Autheris.GraphQL.Security.GraphQlGateErrorCodes.TableInQuarantine));
    }

    [Fact]
    public async Task UnprivilegedCaller_WhenAccessResolverNull_DoesNotDiscloseQuarantineStatus()
    {
        // GQL-12: If access cannot be verified (e.g. accessResolver is null), do not disclose quarantine status to unprivileged caller
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();

        var tableId = new TableIdentifier("finance", "dbo", "orders");
        tableRepo.StubAllTables(new[] { new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } } });
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);

        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(tableId, DbtModelHealthStatus.Quarantined, Array.Empty<DbtTestFailure>(), DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "Alice") }, "TestAuth"));

        // Do not register accessResolver
        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver: null);

        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();

        json.ShouldNotContain("TABLE_IN_QUARANTINE");
        json.ShouldNotContain("Quarantined");
    }

    private static async Task<string> ExecuteAuthorizedAsync(string document, DbtModelHealthStatus status)
    {
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();

        var tableId = new TableIdentifier("finance", "dbo", "orders");
        var meta = new TableMetadata { Identifier = tableId, Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "finance" } };
        tableRepo.StubAllTables(new[] { meta });
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);
        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(tableId, status, Array.Empty<DbtTestFailure>(), DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "Alice") }, "TestAuth"));
        accessResolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(), Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(new ResolvedTableAccess(
                meta,
                TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(), null, true),
                new Sid("user-1"),
                principal));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver);
        var request = OperationRequestBuilder.New()
            .SetDocument(document)
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        return result.ToJson();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("{ orders(name: \"\") }")]
    [InlineData("{ orders(name: \"a.b\") }")]
    public async Task DbtHealthMiddleware_InvalidModelName_Skipped_RealModelStillQuarantined(string document)
    {
        // #341 (C341-4): a name argument that cannot construct an identifier is skipped, the real model field is still checked.
        var json = await ExecuteAuthorizedAsync(document, DbtModelHealthStatus.Quarantined);

        json.ShouldNotContain("TableIdentifier component");
        json.ShouldNotContain("empty string");
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_InlineFragmentOnQuery_ReturnsTableInQuarantine()
    {
        var json = await ExecuteAuthorizedAsync("{ ... on Query { orders } }", DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_NamedFragment_ReturnsTableInQuarantine()
    {
        var json = await ExecuteAuthorizedAsync("{ ...F } fragment F on Query { orders }", DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_NestedNamedFragments_ReturnsTableInQuarantine()
    {
        var json = await ExecuteAuthorizedAsync(
            "{ ...A } fragment A on Query { ...B } fragment B on Query { ... on Query { orders } }",
            DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_FragmentCycle_Terminates()
    {
        var json = await ExecuteAuthorizedAsync(
            "{ ...A } fragment A on Query { ...B orders } fragment B on Query { ...A }",
            DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_HealthyModelViaFragment_PassesThrough()
    {
        var json = await ExecuteAuthorizedAsync("{ ...F } fragment F on Query { orders }", DbtModelHealthStatus.Healthy);
        json.ShouldNotContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_FragmentOnUnknownType_StillGated()
    {
        var json = await ExecuteAuthorizedAsync("{ ...F } fragment F on NoSuchType { orders }", DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_FragmentSpreadMissingDefinition_DoesNotThrow()
    {
        var json = await ExecuteAuthorizedAsync("{ ...Missing }", DbtModelHealthStatus.Quarantined);
        json.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_FragmentSharedTwice_NotSkippedWrongly()
    {
        var json = await ExecuteAuthorizedAsync(
            "{ ...A ...B } fragment A on Query { ...C } fragment B on Query { ...C } fragment C on Query { orders }",
            DbtModelHealthStatus.Quarantined);
        json.ShouldContain("TABLE_IN_QUARANTINE");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_GlobalDataOwnerRoleWithoutTableOwnership_CannotBypassOrReadActiveFailures()
    {
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();
        var ownershipRepo = Substitute.For<IContainerOwnership>();

        var tableId = new TableIdentifier("shop", "default", "orders");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "shop", SchemaName = "default", TableName = "orders", IsActive = true },
            Columns = []
        };
        tableRepo.StubAllTables(new[] { meta });
        tableRepo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().TableName == "orders" ? meta : null);
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);
        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(
                tableId,
                DbtModelHealthStatus.Quarantined,
                [new DbtTestFailure("not_null_orders_id", "orders", "id", "error", "secret failure detail", 5)],
                DateTimeOffset.UtcNow));

        // Caller holds global "DataOwner" role, is NOT an owner of orders in IContainerOwnership, and has no access.
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            new[] { new Claim(ClaimTypes.NameIdentifier, "user-1"), new Claim(ClaimTypes.Role, "DataOwner") },
            "TestAuth"));
        ownershipRepo.IsAuthorizedApproverForTableAsync(tableId, Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns(false);
        accessResolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(), Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(new ResolvedTableAccess(
                meta,
                TableAccessDecision.Denied(tableId, "No consent"),
                new Sid("user-1"),
                principal));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver, ownershipRepo);
        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();
        json.ShouldNotContain("TABLE_IN_QUARANTINE");
        json.ShouldNotContain("activeFailures");
        json.ShouldNotContain("secret failure detail");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_AuthorizedTableOwnerViaOwnershipRepo_ReceivesActiveFailures()
    {
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();
        var ownershipRepo = Substitute.For<IContainerOwnership>();

        var tableId = new TableIdentifier("shop", "default", "orders");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "shop", SchemaName = "default", TableName = "orders", IsActive = true },
            Columns = []
        };
        tableRepo.StubAllTables(new[] { meta });
        tableRepo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().TableName == "orders" ? meta : null);
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);
        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(new DbtHealthState(
                tableId,
                DbtModelHealthStatus.Quarantined,
                [new DbtTestFailure("not_null_orders_id", "orders", "id", "error", "secret failure detail", 5)],
                DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            new[] { new Claim(ClaimTypes.NameIdentifier, "owner-1") },
            "TestAuth"));
        ownershipRepo.IsAuthorizedApproverForTableAsync(tableId, Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns(true);

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver, ownershipRepo);
        var request = OperationRequestBuilder.New()
            .SetDocument("{ orders }")
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        var json = result.ToJson();
        json.ShouldContain("TABLE_IN_QUARANTINE");
        json.ShouldContain("activeFailures");
        json.ShouldContain("not_null_orders_id");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Gql14_VariableModelName_ReturnsTableInQuarantine()
    {
        var circuitBreaker = Substitute.For<IDbtHealthCircuitBreaker>();
        var tableRepo = Substitute.For<ITableMetadataRepository>();
        var accessResolver = Substitute.For<ITableAccessResolver>();

        var tableId = new TableIdentifier("shop", "default", "secret_orders");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "shop", SchemaName = "default", TableName = "secret_orders", IsActive = true },
            Columns = []
        };
        tableRepo.StubAllTables(new[] { meta });
        tableRepo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().TableName == "secret_orders" ? meta : null);
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(tableRepo);
        circuitBreaker.GetTableHealthAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().TableName == "secret_orders"
                ? new DbtHealthState(tableId, DbtModelHealthStatus.Quarantined, [], DateTimeOffset.UtcNow)
                : new DbtHealthState(ci.Arg<TableIdentifier>(), DbtModelHealthStatus.Healthy, [], DateTimeOffset.UtcNow));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "Alice") }, "TestAuth"));
        accessResolver.ResolveTableAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<string>?>(), Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(new ResolvedTableAccess(
                meta,
                TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(), null, true),
                new Sid("user-1"),
                principal));

        var executor = await CreateExecutorAsync(circuitBreaker, tableRepo, accessResolver);
        var request = OperationRequestBuilder.New()
            .SetDocument("query ($tbl: String) { orders(name: $tbl) }")
            .SetVariableValues(new Dictionary<string, object?> { ["tbl"] = "secret_orders" })
            .SetGlobalState("ClaimsPrincipal", principal)
            .Build();

        await using var result = await executor.ExecuteAsync(request);
        result.ToJson().ShouldContain("TABLE_IN_QUARANTINE");
    }
}
