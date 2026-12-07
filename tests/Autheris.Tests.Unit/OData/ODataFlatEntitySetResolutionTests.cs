namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.TestSupport;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Flat entity set names resolve through the caller's cached authorized table set (no catalog read per request).</summary>
public sealed class ODataFlatEntitySetResolutionTests
{
    private static readonly TableIdentifier SalesEu = new("sales", "eu_public", "orders");
    private static readonly TableIdentifier SalesEuPublic = new("sales", "eu", "public_orders");
    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");
    private static readonly TableIdentifier Foreign = new("finance", "dbo", "customers");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
        PrimaryKeyColumns = ["id"]
    };

    private static ClaimsPrincipal Caller() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-777"), new Claim("tenant_id", "sales")], "TestAuth"));

    private static (ODataHandler Handler, Counter Reads) CreateHandler(IReadOnlyList<TableMetadata> tables, params TableIdentifier[] denied)
    {
        var reads = new Counter();
        var repo = CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        repo.StubAllTables(_ =>
        {
            Interlocked.Increment(ref reads.Value);
            return Task.FromResult(tables);
        });
        var deniedSet = new HashSet<TableIdentifier>(denied);
        var enforcer = new Autheris.Tests.Common.Fakes.DelegatingODataQueryPolicyEnforcer((_, meta, _, _) =>
            ValueTask.FromResult(deniedSet.Contains(meta.Identifier)
                ? TableAccessDecision.Denied(meta.Identifier, "denied")
                : TableAccessDecision.Allowed(meta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)));
        var handler = Autheris.Tests.Common.Fakes.ODataHandlerTestFactory.Create(
            repo, Substitute.For<IGatewayExecutionService>(), policyEnforcer: enforcer);
        return (handler, reads);
    }

    [Fact]
    public async Task Resolve_CollidingTables_BothResolveByTheirMetadataNames()
    {
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());
        var nameA = ODataEntityNames.SuffixedName(SalesEu);
        var nameB = ODataEntityNames.SuffixedName(SalesEuPublic);
        csdl.ShouldContain($"EntitySet Name=\"{nameA}\"");
        csdl.ShouldContain($"EntitySet Name=\"{nameB}\"");

        (await handler.ResolveEntitySetAsync(Caller(), nameA)).ShouldBe(SalesEu);
        (await handler.ResolveEntitySetAsync(Caller(), nameB)).ShouldBe(SalesEuPublic);
        (await handler.ResolveEntitySetAsync(Caller(), "SALES_DBO_CUSTOMERS")).ShouldBe(Customers);
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBeNull();
    }

    [Fact]
    public async Task Resolve_TwoConsecutiveRequests_ReadTheCatalogOnce()
    {
        var (handler, reads) = CreateHandler([Table(Customers), Table(SalesEu)]);

        (await handler.ResolveEntitySetAsync(Caller(), "sales_dbo_customers")).ShouldBe(Customers);
        var afterFirst = reads.Value;
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBe(SalesEu);

        afterFirst.ShouldBeGreaterThan(0);
        reads.Value.ShouldBe(afterFirst);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Resolve_UnauthorizedCollidingTable_DoesNotResolve()
    {
        // The caller is denied on one of two colliding tables: the visible one keeps its unsuffixed name (no existence oracle) and the
        // denied one resolves under no name.
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic)], SalesEuPublic);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());

        csdl.ShouldContain("EntitySet Name=\"sales_eu_public_orders\"");
        csdl.ShouldNotContain(ODataEntityNames.SuffixedName(SalesEu));
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBe(SalesEu);
        (await handler.ResolveEntitySetAsync(Caller(), ODataEntityNames.SuffixedName(SalesEuPublic))).ShouldBeNull();
    }

    // SR15-31: an entity set of another tenant never resolves.
    [Fact]
    [Trait("Category", "Security")]
    public async Task Resolve_ForeignTenantTable_DoesNotResolve()
    {
        var (handler, _) = CreateHandler([Table(Customers), Table(Foreign)]);

        (await handler.ResolveEntitySetAsync(Caller(), "finance_dbo_customers")).ShouldBeNull();
        (await handler.ResolveEntitySetAsync(new ClaimsPrincipal(new ClaimsIdentity()), "sales_dbo_customers")).ShouldBeNull();
    }

    private sealed class Counter
    {
        public int Value;
    }
}
