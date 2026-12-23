using System.Security.Claims;
using Autheris.Application.Products;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.TestSupport;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>Whoever assigns the owner group of a product is not a member of that group; an incomplete group resolution refuses.</summary>
[Trait("Category", "Security")]
public sealed class ProductOwnerGroupNamingTests
{
    private readonly ProductHarness _h = new();

    private static readonly TableIdentifier[] CustomerOrderObjects = [ProductHarness.Orders, ProductHarness.Customers];

    private static SecurityPrincipalContext Context(Sid user, GroupResolutionStatus status, params Sid[] groups)
    {
        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, user.Value)], "Bearer")));
        return SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupSids = status == GroupResolutionStatus.Complete ? groups.ToHashSet() : new HashSet<Sid>(),
            GroupResolutionStatus = status
        };
    }

    private ProductCaller Admin(GroupResolutionStatus status = GroupResolutionStatus.Complete, params Sid[] groups) =>
        new(ProductHarness.Admin, true, false, true, Context(ProductHarness.Admin, status, groups));

    [Fact]
    public async Task Admin_who_belongs_to_the_named_group_cannot_create_a_product_for_it()
    {
        var admin = Admin(groups: ProductHarness.Bob);

        var ex = await Should.ThrowAsync<ProductException>(() =>
            _h.Service.PutAsync(_h.Put(admin, ProductHarness.CustomerOrders, ProductHarness.Bob)));

        ex.Code.ShouldBe(ProductErrorCodes.OwnerMustDiffer);
        (await _h.Store.GetProductAsync("sales", "orders_view")).ShouldBeNull();
    }

    [Fact]
    public async Task Admin_can_name_a_group_the_admin_does_not_belong_to()
    {
        var admin = Admin(groups: ProductHarness.Alice);

        var created = await _h.Service.PutAsync(_h.Put(admin, ProductHarness.CustomerOrders, ProductHarness.Bob));

        created.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
    }

    [Fact]
    public async Task Incomplete_group_resolution_refuses_the_naming()
    {
        var admin = Admin(GroupResolutionStatus.Degraded);

        var decision = await _h.Authority.AuthorizeCreationAsync(admin, DataProductKind.View, CustomerOrderObjects, ProductHarness.Bob);

        decision.Allowed.ShouldBeFalse();
        decision.ErrorCode.ShouldBe(ProductErrorCodes.OwnerMustDiffer);
    }

    [Fact]
    public async Task Admin_who_belongs_to_the_new_owner_group_cannot_transfer_a_product_to_it()
    {
        await _h.Service.PutAsync(_h.Put(Admin(), ProductHarness.CustomerOrders, ProductHarness.Alice));
        var member = Admin(groups: ProductHarness.Bob);

        var ex = await Should.ThrowAsync<ProductException>(() =>
            _h.Service.SetOwnerGroupAsync(member, "sales", "orders_view", ProductHarness.Bob));

        ex.Code.ShouldBe(ProductErrorCodes.OwnerMustDiffer);
        (await _h.Store.GetProductAsync("sales", "orders_view"))!.OwnerGroupSid.ShouldBe(ProductHarness.Alice);

        var degraded = await Should.ThrowAsync<ProductException>(() =>
            _h.Service.SetOwnerGroupAsync(Admin(GroupResolutionStatus.Degraded), "sales", "orders_view", ProductHarness.Bob));
        degraded.Code.ShouldBe(ProductErrorCodes.OwnerMustDiffer);

        var moved = await _h.Service.SetOwnerGroupAsync(Admin(), "sales", "orders_view", ProductHarness.Bob);
        moved.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
    }

    [Fact]
    public async Task Admin_who_joined_the_stored_owner_group_can_still_change_the_definition()
    {
        await _h.Service.PutAsync(_h.Put(Admin(groups: ProductHarness.Alice), ProductHarness.CustomerOrders, ProductHarness.Bob));

        var updated = await _h.Service.PutAsync(_h.Put(Admin(groups: ProductHarness.Bob), ProductHarness.CustomerOrders + " WHERE o.id > 0"));

        updated.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
    }

    [Fact]
    public async Task Base_owner_may_keep_the_product_in_a_group_the_base_owner_belongs_to()
    {
        _h.Owned[ProductHarness.Alice.Value] = [ProductHarness.Orders, ProductHarness.Customers];
        var owner = new ProductCaller(ProductHarness.Alice, false, false, false, Context(ProductHarness.Alice, GroupResolutionStatus.Complete, ProductHarness.Bob));

        var created = await _h.Service.PutAsync(_h.Put(owner, ProductHarness.CustomerOrders, ProductHarness.Bob));

        created.OwnerGroupSid.ShouldBe(ProductHarness.Bob);
        created.Authority.ShouldBe(ProductCreatorAuthority.BaseOwner);
    }

    [Fact]
    public async Task Sync_identity_that_belongs_to_the_named_group_cannot_create_a_product_for_it()
    {
        var sync = new ProductCaller(
            ProductHarness.SyncIdentity, false, true, false, Context(ProductHarness.SyncIdentity, GroupResolutionStatus.Complete, ProductHarness.Bob));

        (await _h.Authority.AuthorizeCreationAsync(sync, DataProductKind.View, CustomerOrderObjects, ProductHarness.Bob))
            .ErrorCode.ShouldBe(ProductErrorCodes.OwnerMustDiffer);
        (await _h.Authority.AuthorizeCreationAsync(sync, DataProductKind.View, CustomerOrderObjects, ProductHarness.Alice))
            .Allowed.ShouldBeTrue();
    }

    [Fact]
    public async Task Governance_member_who_is_not_acting_as_product_admin_may_name_its_own_group()
    {
        var principal = PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, ProductHarness.Admin.Value), new Claim(ClaimTypes.Role, "GovernanceAdmin")], "Bearer")));
        var ctx = SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupSids = new HashSet<Sid> { ProductHarness.Bob },
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        var authority = new ProductAuthorityService(
            new Autheris.Tests.Common.Fakes.InMemoryContainerOwnership(),
            _h.Store,
            capabilities: new Autheris.Application.Security.GovernanceCapabilities());
        var governance = new ProductCaller(ProductHarness.Admin, false, false, false, ctx);

        var decision = await authority.AuthorizeCreationAsync(governance, DataProductKind.View, CustomerOrderObjects, ProductHarness.Bob);

        decision.Allowed.ShouldBeTrue();
        authority.AuthorizeOwnerGroupChange(governance, await _h.Service.PutAsync(_h.Put(Admin(), ProductHarness.CustomerOrders, ProductHarness.Alice)), ProductHarness.Bob)
            .Allowed.ShouldBeTrue();
    }
}
