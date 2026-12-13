using System.Security.Claims;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Governance;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

[Trait("Category", "Security")]
public sealed class ProductRoleTests
{
    private static readonly GatewayRole[] ProductRoles = [GatewayRole.DataProductAdmin, GatewayRole.DataProductSync];

    private static ClaimsPrincipal PrincipalWith(params string[] roles) =>
        new(new ClaimsIdentity(roles.Select(r => new Claim(ClaimTypes.Role, r)), "Test"));

    private static SecurityPrincipalContext Context(params string[] roles) => new()
    {
        UserSid = new Sid("S-1-5-21-1"),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(roles),
        AuthenticationScheme = "Test"
    };

    [Fact]
    public void DataProductAdmin_not_implied_by_GatewayAdmin_GovernanceAdmin()
    {
        foreach (var product in ProductRoles)
        {
            foreach (var granted in Enum.GetValues<GatewayRole>().Where(r => r != product))
            {
                granted.Implies(product).ShouldBeFalse($"{granted} must not imply {product}");
            }

            product.Implies(product).ShouldBeTrue();
        }

        GatewayRole.GatewayAdmin.Implies(GatewayRole.GatewayAdmin).ShouldBeTrue("the exception must not weaken the other implications");
        GatewayRole.DataProductAdmin.Implies(GatewayRole.Consumer).ShouldBeFalse();
    }

    [Fact]
    public void DataProductAdmin_is_explicit_only_and_prefixed_values_grant_nothing()
    {
        var evaluator = new GatewayRoleEvaluator();

        evaluator.GetEffectiveRoles(PrincipalWith("DataProductAdmin")).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(PrincipalWith("*:DataProductAdmin")).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(PrincipalWith("x:DataProductAdmin")).ShouldBeEmpty();
        evaluator.HasRole(PrincipalWith("GatewayAdmin", "GovernanceAdmin"), GatewayRole.DataProductAdmin).ShouldBeFalse();
        evaluator.HasRole(PrincipalWith("x:DataProductSync"), GatewayRole.DataProductSync).ShouldBeFalse();
        Context("x:DataProductAdmin").HasRole(GatewayRole.DataProductAdmin).ShouldBeFalse();
    }

    [Fact]
    public void DataProductAdmin_not_conferred_to_the_request_context_by_admin_roles()
    {
        Context("GatewayAdmin").HasRole(GatewayRole.DataProductAdmin).ShouldBeFalse();
        Context("GatewayAdmin", "GovernanceAdmin", "DataProductAdmin").HasRole(GatewayRole.DataProductSync).ShouldBeFalse();
        Context("TenantAdmin").HasRole(GatewayRole.DataProductAdmin).ShouldBeFalse();
        Context("DataProductAdmin").HasRole(GatewayRole.DataProductAdmin).ShouldBeTrue();
        Context("DataProductAdmin").HasRole(GatewayRole.DataProductSync).ShouldBeFalse();
    }

    [Fact]
    public void DataProduct_admin_right_is_never_conferred_by_a_mapping()
    {
        FunctionalRight.DataProductAdmin.IsPrivileged.ShouldBeTrue();
        FunctionalRight.PrivilegedValues.ShouldContain("DataProduct.Admin");

        // Single approval (Amendment 2): a saved mapping is approved, but a privileged right is a capacity no mapping confers.
        Autheris.Application.Governance.Rights.Validators.FunctionalRightMappingValidator.ConfersCapacity(FunctionalRight.DataProductAdmin).ShouldBeTrue();
        var mapping = new FunctionalRightMapping(
            "realm", "product-admins", FunctionalRight.DataProductAdmin, "alice",
            DateTimeOffset.UnixEpoch, "standard", "alice", DateTimeOffset.UnixEpoch);
        Should.Throw<System.Security.SecurityException>(() =>
            Autheris.Application.Governance.Rights.Validators.FunctionalRightMappingValidator.ValidateCreation(mapping, realm: null));
    }

    [Fact]
    public void Sync_role_limited_to_sync_endpoints()
    {
        var sid = new Sid("S-1-5-21-9002");

        ProductAuthorityService.ForRestRoute(sid, isDataProductAdmin: false, isDataProductSync: true).ShouldBeNull();
        ProductAuthorityService.ForRestRoute(sid, isDataProductAdmin: true, isDataProductSync: true).ShouldBeNull();
        ProductAuthorityService.ForRestRoute(sid, isDataProductAdmin: true, isDataProductSync: false)!.ViaSyncPath.ShouldBeFalse();
    }
}
