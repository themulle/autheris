using System.Security.Claims;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Sql;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using Autheris.Application.Sql.Interfaces;
using static Autheris.Tests.Unit.Products.ProductDefinerTests;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

namespace Autheris.Tests.Unit.Products;

/// <summary>The rewriter reuses the definer decision of a declared base object only for planned SELECT reads inside the definer read scope.</summary>
[Trait("Category", "Security")]
public sealed class ProductDefinerRewriterTests
{
    private static readonly TableMetadata OrdersTable = Table("orders", "id", "total");
    private static readonly TableMetadata SecretsTable = Table("secrets", "id", "value");
    private static readonly TableMetadata TenantTable = Table("tenant_orders", "id", "tenant_id");

    private static TableMetadata Table(string name, params string[] columns) => SqlTable("default", "public", name, columns);

    private static ProductDefiner Definer(params TableMetadata[] declared) =>
        new(Product("SELECT 1", baseObjects: declared.Select(t => t.Identifier).ToList()), ProductLimits.Default);

    private static TableAccessDecision DefinerDecision(TableMetadata table) =>
        TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true) with { EvaluatedAsProductDefiner = true };

    private static (GovernedSqlRewriter Rewriter, DenyingPdp Pdp) Build(params TableMetadata[] tables)
    {
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } };
        var repository = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(tables);
        var pdp = new DenyingPdp();
        var rewriter = new GovernedSqlRewriter(
            Options.Create(options),
            tableRepository: repository,
            policyFactory: GovernedTestSupport.PolicyFactory(repository, Options.Create(options)),
            accessDecisionPoint: pdp);
        return (rewriter, pdp);
    }

    private static Task<GovernedRewrite> Rewrite(
        GovernedSqlRewriter rewriter,
        string sql,
        ClaimsPrincipal user,
        bool plannedTableRead = true,
        IReadOnlyDictionary<TableIdentifier, TableAccessDecision>? planned = null) =>
        rewriter.RewriteCoreAsync(sql, user, Tenant, dataSourceName: null, dmlContext: null, default,
            plannedTableRead: plannedTableRead, transport: SqlTransports.WebSql, plannedTableDecisions: planned);

    [Fact]
    public async Task InDefinerScope_DeclaredBaseObject_ReusesDefinerDecision_NoPdpCall()
    {
        var (rewriter, pdp) = Build(OrdersTable);
        var definer = Definer(OrdersTable);
        using var scope = ProductDefinerReadScope.Enter(definer, new Dictionary<TableIdentifier, TableAccessDecision> { [OrdersTable.Identifier] = DefinerDecision(OrdersTable) });

        var rewrite = await Rewrite(rewriter, "SELECT id, total FROM orders", definer.Principal);

        rewrite.Compiled.Sql.ShouldNotBeNullOrWhiteSpace();
        pdp.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task InDefinerScope_UndeclaredTableInSameStatement_IsDeniedByPdp()
    {
        var (rewriter, pdp) = Build(OrdersTable, SecretsTable);
        var definer = Definer(OrdersTable);
        using var scope = ProductDefinerReadScope.Enter(definer, new Dictionary<TableIdentifier, TableAccessDecision> { [OrdersTable.Identifier] = DefinerDecision(OrdersTable) });

        await Should.ThrowAsync<Exception>(() =>
            Rewrite(rewriter, "SELECT o.id FROM orders o JOIN secrets s ON o.id = s.id", definer.Principal));

        pdp.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task WithoutScope_ForgedDefinerDecisionInPlannedTableDecisions_IsReDecidedAndDenied()
    {
        var (rewriter, pdp) = Build(OrdersTable);
        var definer = Definer(OrdersTable);
        var forged = new Dictionary<TableIdentifier, TableAccessDecision> { [OrdersTable.Identifier] = DefinerDecision(OrdersTable) };

        await Should.ThrowAsync<Exception>(() => Rewrite(rewriter, "SELECT id FROM orders", definer.Principal, planned: forged));

        pdp.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task InDefinerScope_CallerPrincipal_IsDecidedByPdp()
    {
        var (rewriter, pdp) = Build(OrdersTable);
        var definer = Definer(OrdersTable);
        using var scope = ProductDefinerReadScope.Enter(definer, new Dictionary<TableIdentifier, TableAccessDecision> { [OrdersTable.Identifier] = DefinerDecision(OrdersTable) });
        var caller = new ClaimsPrincipal(new ClaimsIdentity([new Claim("tid", Tenant.Value!), new Claim("sub", "caller")], "TestAuth"));

        await Should.ThrowAsync<Exception>(() => Rewrite(rewriter, "SELECT id FROM orders", caller));

        pdp.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task InDefinerScope_NotPlannedTableRead_IsDecidedByPdp()
    {
        var (rewriter, pdp) = Build(OrdersTable);
        var definer = Definer(OrdersTable);
        using var scope = ProductDefinerReadScope.Enter(definer, new Dictionary<TableIdentifier, TableAccessDecision> { [OrdersTable.Identifier] = DefinerDecision(OrdersTable) });

        await Should.ThrowAsync<Exception>(() => Rewrite(rewriter, "SELECT id FROM orders", definer.Principal, plannedTableRead: false));

        pdp.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task InDefinerScope_TenantColumnPredicateStillApplied()
    {
        var (rewriter, pdp) = Build(TenantTable);
        var definer = Definer(TenantTable);
        using var scope = ProductDefinerReadScope.Enter(definer, new Dictionary<TableIdentifier, TableAccessDecision> { [TenantTable.Identifier] = DefinerDecision(TenantTable) });

        var rewrite = await Rewrite(rewriter, "SELECT id FROM tenant_orders", definer.Principal);

        pdp.Calls.ShouldBe(0);
        rewrite.Compiled.Sql.ShouldContain("tenant_id");
        rewrite.Compiled.Parameters.ShouldNotBeEmpty();
    }

    private sealed class DenyingPdp : IAccessDecisionPoint
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            return new(TableAccessDecision.Denied(request.Object.Identifier, "identity.groups_unresolved"));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
        {
            Interlocked.Add(ref _calls, objects.Count);
            return new(objects.Select(o => TableAccessDecision.Denied(o.Identifier, "identity.groups_unresolved")).ToList());
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotImplementedException();
    }
}
