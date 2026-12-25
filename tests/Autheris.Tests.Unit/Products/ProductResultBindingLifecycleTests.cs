using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>A lifecycle change is not a definition change: it never invalidates a cached stage-1 result.</summary>
public sealed class ProductResultBindingLifecycleTests
{
    private static readonly TableIdentifier Orders = new("crm", "public", "orders");

    private static DataProduct Product(DataProductLifecycle lifecycle) => new(
        Guid.NewGuid(), "sales", "orders_view", DataProductKind.View, "SELECT id FROM crm.public.orders", "hash-1", [Orders],
        [new DataProductColumn("id", "bigint", ProductColumnClass.NonPii, [new ColumnLineage(Orders, "id")], null, null)],
        new Sid("S-1-5-21-1"), ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null,
        Lifecycle: lifecycle);

    [Fact]
    public void The_binding_ignores_the_lifecycle_the_sunset_and_the_replacement()
    {
        var published = Product(DataProductLifecycle.Published);
        var deprecated = published with { Lifecycle = DataProductLifecycle.Deprecated, SunsetAt = DateTimeOffset.UnixEpoch, ReplacementSchema = "sales", ReplacementName = "next" };

        ProductResultBinding.Of(deprecated).ShouldBe(ProductResultBinding.Of(published));
        ProductResultBinding.Matches(deprecated, ProductResultBinding.Of(published)).ShouldBeTrue();
    }
}
