using System.Security.Claims;
using Autheris.Application.Products;
using Autheris.Domain.Interfaces;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Products.ProductDefinerTests;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

namespace Autheris.Tests.Unit.Products;

/// <summary>The definer read scope hands a definer decision only to the definer principal instance, for declared base objects, inside the load.</summary>
[Trait("Category", "Security")]
public sealed class ProductDefinerReadScopeTests
{
    private static ProductDefiner NewDefiner() => new(Product(Join), ProductLimits.Default);

    private static TableAccessDecision DefinerDecision(TableMetadata table, bool definerProvenance = true)
    {
        var decision = TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true);
        return definerProvenance ? decision with { EvaluatedAsProductDefiner = true } : decision;
    }

    private static Dictionary<TableIdentifier, TableAccessDecision> Decisions(params TableAccessDecision[] decisions) =>
        decisions.ToDictionary(d => d.Table);

    [Fact]
    public void TryGetDecision_WithoutScope_ReturnsFalse()
    {
        var definer = NewDefiner();

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out var decision).ShouldBeFalse();
        decision.ShouldBeNull();
    }

    [Fact]
    public void TryGetDecision_InsideScope_ReturnsTheDefinerDecisionForDeclaredTable()
    {
        var definer = NewDefiner();
        var expected = DefinerDecision(Customers);
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(expected, DefinerDecision(Orders)));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out var decision).ShouldBeTrue();
        decision.ShouldBeSameAs(expected);
    }

    [Fact]
    public void TryGetDecision_OtherPrincipalInstanceWithSameClaims_ReturnsFalse()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        var clone = new ClaimsPrincipal(new ClaimsIdentity(definer.Principal.Claims, "ProductDefiner"));

        ProductDefinerReadScope.TryGetDecision(clone, definer.Tenant, Customers, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryGetDecision_OtherTenant_ReturnsFalse()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, new TenantId("another-tenant"), Customers, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryGetDecision_UndeclaredTable_ReturnsFalse()
    {
        var definer = new ProductDefiner(Product(Join, baseObjects: [Customers.Identifier]), ProductLimits.Default);
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers), DefinerDecision(Orders)));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Orders, out _).ShouldBeFalse();
        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeTrue();
    }

    [Fact]
    public void TryGetDecision_ForeignOwnerTenant_ReturnsFalse()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        var foreign = Customers with { OwnerTenantId = "tenant-b" };

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, foreign, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryGetDecision_ProductSourceTable_ReturnsFalse()
    {
        var productTable = SqlTable("products", "t_0123456789abcdef", "sales__other", "id");
        var definer = new ProductDefiner(Product(Join, baseObjects: [productTable.Identifier]), ProductLimits.Default);
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(productTable)));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, productTable, out _).ShouldBeFalse();
    }

    [Fact]
    public void Enter_DropsDecisionWithoutDefinerProvenance()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers, definerProvenance: false)));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeFalse();
    }

    [Fact]
    public void Enter_WhileActive_Throws()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));

        Should.Throw<InvalidOperationException>(() => ProductDefinerReadScope.Enter(NewDefiner(), Decisions(DefinerDecision(Customers))));
        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeTrue("the active scope is not replaced");
    }

    [Fact]
    public void Dispose_DeactivatesScope()
    {
        var definer = NewDefiner();
        var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        ProductDefinerReadScope.IsActive.ShouldBeTrue();

        scope.Dispose();

        ProductDefinerReadScope.IsActive.ShouldBeFalse();
        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Dispose_DeactivatesScope_ForAFlowedContextThatCapturedIt()
    {
        var definer = NewDefiner();
        var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var late = Task.Run(async () =>
        {
            started.SetResult();
            await release.Task;
            return ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _);
        });

        await started.Task;
        scope.Dispose();
        release.SetResult();

        (await late).ShouldBeFalse();
    }

    [Fact]
    public async Task Scope_DoesNotFlowBackToCallerAfterAwait()
    {
        var definer = NewDefiner();

        await EnterInsideAsync(definer);

        ProductDefinerReadScope.IsActive.ShouldBeFalse();
    }

    [Fact]
    public async Task Enter_WhileActiveInFlowedTask_Throws()
    {
        var definer = NewDefiner();
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));

        await Task.Run(() =>
            Should.Throw<InvalidOperationException>(() => ProductDefinerReadScope.Enter(NewDefiner(), Decisions(DefinerDecision(Customers)))));

        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeTrue("the active scope is not replaced");
    }

    [Fact]
    public void Dispose_RestoresPreviousValue()
    {
        var definer = NewDefiner();
        var first = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        first.Dispose();
        first.Dispose();
        ProductDefinerReadScope.IsActive.ShouldBeFalse();

        using var second = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Orders)));

        ProductDefinerReadScope.IsActive.ShouldBeTrue();
        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Orders, out _).ShouldBeTrue();
        ProductDefinerReadScope.TryGetDecision(definer.Principal, definer.Tenant, Customers, out _).ShouldBeFalse("the disposed scope left nothing behind");
    }

    private static async Task EnterInsideAsync(ProductDefiner definer)
    {
        using var scope = ProductDefinerReadScope.Enter(definer, Decisions(DefinerDecision(Customers)));
        await Task.Yield();
        ProductDefinerReadScope.IsActive.ShouldBeTrue();
    }
}
