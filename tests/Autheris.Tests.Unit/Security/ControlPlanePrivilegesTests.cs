namespace Autheris.Tests.Unit.Security;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ControlPlanePrivilegesTests
{
    private static ClaimsPrincipal Principal(string authenticationType, params string[] roles) =>
        new(new ClaimsIdentity(
            roles.Select(r => new Claim(ClaimTypes.Role, r)).Append(new Claim(ClaimTypes.NameIdentifier, "user-1")),
            authenticationType));

    private static SecurityPrincipalContext Context(params string[] roles) => ContextFor("Bearer", roles);

    private static SecurityPrincipalContext ContextFor(string scheme, params string[] roles) => new()
    {
        UserSid = new Sid("user-1"),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(roles),
        AuthenticationScheme = scheme
    };

    [Theory]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("GatewayAdmin", true)]
    [InlineData("ClusterAdmin", true)]
    [InlineData("governanceadmin", false)]
    [InlineData("x:GovernanceAdmin", false)]
    [InlineData("SecurityAuditor", false)]
    [InlineData("FilterAdmin", false)]
    public void Global_governance_administrator_is_governance_or_gateway_admin_only(string role, bool expected) =>
        ControlPlanePrivileges.IsGlobalGovernanceAdministrator(Principal("Bearer", role)).ShouldBe(expected);

    [Fact]
    public void Global_governance_administrator_is_never_a_forward_auth_gateway_admin_or_anonymous()
    {
        ControlPlanePrivileges.IsGlobalGovernanceAdministrator(Principal(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.IsGlobalGovernanceAdministrator(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "GovernanceAdmin")])))
            .ShouldBeFalse();
        ControlPlanePrivileges.IsGlobalGovernanceAdministrator(null).ShouldBeFalse();
    }

    [Theory]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("SecurityAuditor", true)]
    [InlineData("GatewayAdmin", true)] // GatewayAdmin implies SecurityAuditor
    [InlineData("FilterAdmin", false)]
    [InlineData("x:SecurityAuditor", false)]
    [InlineData("Consumer", false)]
    public void Governance_explanations_need_governance_admin_or_auditor(string role, bool expected) =>
        ControlPlanePrivileges.MayReadGovernanceExplanations(Context(role)).ShouldBe(expected);

    [Theory]
    [InlineData("FilterAdmin", true)]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("SecurityAuditor", true)]
    [InlineData("FilterSync", false)]
    [InlineData("Consumer", false)]
    public void Effective_filter_inspection_roles(string role, bool expected) =>
        ControlPlanePrivileges.MayInspectEffectiveFilters(Context(role)).ShouldBe(expected);

    [Theory]
    [InlineData("FilterAdmin", true)]
    [InlineData("FilterSync", true)]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("SecurityAuditor", true)]
    [InlineData("Consumer", false)]
    [InlineData("x:FilterAdmin", false)]
    public void Virtual_filter_read_roles(string role, bool expected) =>
        ControlPlanePrivileges.MayReadVirtualFilters(Context(role)).ShouldBe(expected);

    [Fact]
    public void Virtual_filter_sync_needs_the_sync_identity_and_force_also_the_filter_admin()
    {
        ControlPlanePrivileges.MayDryRunVirtualFilterSync(Context("FilterSync")).ShouldBeTrue();
        ControlPlanePrivileges.MayDryRunVirtualFilterSync(Context("FilterAdmin")).ShouldBeTrue();
        ControlPlanePrivileges.MayDryRunVirtualFilterSync(Context("GovernanceAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.MayDryRunVirtualFilterSync(Context("GatewayAdmin")).ShouldBeFalse();

        ControlPlanePrivileges.MayApplyVirtualFilterSync(Context("FilterSync"), force: false).ShouldBeTrue();
        ControlPlanePrivileges.MayApplyVirtualFilterSync(Context("FilterSync"), force: true).ShouldBeFalse();
        ControlPlanePrivileges.MayApplyVirtualFilterSync(Context("FilterSync", "FilterAdmin"), force: true).ShouldBeTrue();
        ControlPlanePrivileges.MayApplyVirtualFilterSync(Context("FilterAdmin"), force: false).ShouldBeFalse();
        ControlPlanePrivileges.MayApplyVirtualFilterSync(Context("GatewayAdmin", "GovernanceAdmin"), force: false).ShouldBeFalse();
    }

    [Fact]
    public void Governance_administrator_view_is_gateway_or_governance_admin_and_never_forward_auth_gateway_admin()
    {
        ControlPlanePrivileges.IsGovernanceAdministrator(Context("GovernanceAdmin")).ShouldBeTrue();
        ControlPlanePrivileges.IsGovernanceAdministrator(Context("GatewayAdmin")).ShouldBeTrue();
        ControlPlanePrivileges.IsGovernanceAdministrator(ContextFor(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.IsGovernanceAdministrator(Context("SecurityAuditor")).ShouldBeFalse();
        ControlPlanePrivileges.IsGovernanceAdministrator(Context("x:GovernanceAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.IsSecurityAuditor(Context("SecurityAuditor")).ShouldBeTrue();
        ControlPlanePrivileges.IsSecurityAuditor(Context("FilterAdmin")).ShouldBeFalse();
    }

    [Fact]
    public void Data_product_roles_are_explicit_only()
    {
        ControlPlanePrivileges.DataProductRolesOf(Context("GatewayAdmin", "GovernanceAdmin"))
            .ShouldBe(new DataProductRoles(IsProductAdmin: false, IsProductSync: false, IsSecurityAuditor: true));
        ControlPlanePrivileges.DataProductRolesOf(Context("DataProductAdmin")).ShouldBe(new DataProductRoles(true, false, false));
        ControlPlanePrivileges.DataProductRolesOf(Context("DataProductSync")).ShouldBe(new DataProductRoles(false, true, false));
        ControlPlanePrivileges.DataProductRolesOf(Context("Consumer")).ShouldBe(default);
    }

    [Theory]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("SchemaPublisher", true)]
    [InlineData("GatewayAdmin", true)] // GatewayAdmin implies SchemaPublisher
    [InlineData("Consumer", false)]
    [InlineData("x:SchemaPublisher", false)]
    public void Schema_publishing_roles(string role, bool expected) =>
        ControlPlanePrivileges.MayPublishSchemas(Principal("Bearer", role)).ShouldBe(expected);

    [Theory]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("DbtAdmin", true)]
    [InlineData("GatewayAdmin", false)]
    [InlineData("SecurityAuditor", false)]
    [InlineData("x:DbtAdmin", false)]
    public void Metric_definitions_need_governance_or_dbt_admin(string role, bool expected) =>
        ControlPlanePrivileges.MaySeeMetricDefinitions(Principal("Bearer", role)).ShouldBe(expected);

    [Theory]
    [InlineData("GatewayAdmin", true)]
    [InlineData("ClusterAdmin", true)]
    [InlineData("GovernanceAdmin", false)]
    [InlineData("x:GatewayAdmin", false)]
    [InlineData("SecurityAuditor", false)]
    public void Gateway_administrator_is_the_gateway_admin_role_only(string role, bool expected) =>
        ControlPlanePrivileges.IsGatewayAdministrator(Principal("Bearer", role)).ShouldBe(expected);

    [Fact]
    public void Gateway_administrator_is_never_a_forward_auth_identity_or_anonymous()
    {
        ControlPlanePrivileges.IsGatewayAdministrator(Principal(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.IsGatewayAdministrator(null).ShouldBeFalse();
    }

    [Theory]
    [InlineData(new[] { "Analyst" }, new[] { "Analyst" }, true)]
    [InlineData(new[] { "analyst" }, new[] { "Analyst" }, true)]
    [InlineData(new[] { "Reader" }, new[] { "Analyst", "Reader" }, true)]
    [InlineData(new[] { "Reader" }, new[] { "Analyst" }, false)]
    [InlineData(new[] { "GatewayAdmin" }, new[] { "Analyst" }, false)]
    [InlineData(new[] { "Analyst" }, new[] { " ", "" }, false)]
    [InlineData(new string[0], new[] { "Analyst" }, false)]
    public void Configured_role_gate_needs_one_listed_role(string[] held, string[] required, bool expected) =>
        ControlPlanePrivileges.HoldsAnyConfiguredRole(Principal("Bearer", held), required).ShouldBe(expected);

    [Theory]
    [InlineData("GovernanceAdmin", true, true)]
    [InlineData("CallerAttributeApprover", true, true)]
    [InlineData("SecurityAuditor", true, false)]
    [InlineData("FilterAdmin", true, false)]
    [InlineData("CallerAttributeInspector", false, false)]
    [InlineData("Consumer", false, false)]
    [InlineData("x:GovernanceAdmin", false, false)]
    public void Caller_attribute_read_and_change_roles(string role, bool mayRead, bool mayChange)
    {
        ControlPlanePrivileges.MayReadCallerAttributes(Context(role)).ShouldBe(mayRead);
        ControlPlanePrivileges.MayChangeCallerAttributes(Context(role)).ShouldBe(mayChange);
    }

    [Theory]
    [InlineData("GovernanceAdmin", true, false, false)]
    [InlineData("FilterAdmin", true, false, false)]
    [InlineData("CallerAttributeInspector", false, true, false)]
    [InlineData("CallerAttributeApprover", false, false, true)]
    [InlineData("SecurityAuditor", false, false, false)]
    [InlineData("x:CallerAttributeInspector", false, false, false)]
    public void Caller_attribute_simulation_reveal_and_approver_roles(string role, bool maySimulate, bool mayReveal, bool isApprover)
    {
        ControlPlanePrivileges.MaySimulateCallerAttributes(Context(role)).ShouldBe(maySimulate);
        ControlPlanePrivileges.MayRevealSimulatedCallerAttributes(Context(role)).ShouldBe(mayReveal);
        ControlPlanePrivileges.IsCallerAttributeApprover(Context(role)).ShouldBe(isApprover);
    }

    [Theory]
    [InlineData("GovernanceAdmin", true, false, true)]
    [InlineData("GatewayAdmin", true, false, false)] // the data-owner flag needs the typed GovernanceAdmin role itself
    [InlineData("DbtAdmin", true, true, false)]
    [InlineData("SecurityAuditor", false, false, false)]
    [InlineData("Consumer", false, false, false)]
    [InlineData("x:DbtAdmin", false, false, false)]
    [InlineData("dbtadmin", false, false, false)]
    public void Dbt_import_and_administrator_roles(string role, bool mayImport, bool isDbtAdmin, bool holdsGovernanceAdmin)
    {
        var principal = Principal("Bearer", role);
        ControlPlanePrivileges.MayRunDbtImports(principal).ShouldBe(mayImport);
        ControlPlanePrivileges.IsDbtAdministrator(principal).ShouldBe(isDbtAdmin);
        ControlPlanePrivileges.HoldsGovernanceAdminRole(principal).ShouldBe(holdsGovernanceAdmin);
    }

    [Fact]
    public void Dbt_imports_never_accept_a_forward_auth_gateway_admin_or_anonymous()
    {
        ControlPlanePrivileges.MayRunDbtImports(Principal(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.MayRunDbtImports(null).ShouldBeFalse();
        ControlPlanePrivileges.IsDbtAdministrator(null).ShouldBeFalse();
    }

    [Theory]
    [InlineData("GovernanceAdmin", true, true)]
    [InlineData("GatewayAdmin", true, true)]
    [InlineData("CdcIngestionService", false, true)]
    [InlineData("SecurityAuditor", false, false)]
    [InlineData("Consumer", false, false)]
    [InlineData("x:CdcIngestionService", false, false)]
    public void Cdc_subscription_admin_and_ingestion_roles(string role, bool mayAdminister, bool mayIngest)
    {
        var principal = Principal("Bearer", role);
        ControlPlanePrivileges.MayAdministerCdcSubscriptions(principal).ShouldBe(mayAdminister);
        ControlPlanePrivileges.MayIngestCdc(principal).ShouldBe(mayIngest);
    }

    [Fact]
    public void Cdc_decisions_never_accept_a_forward_auth_gateway_admin_or_anonymous()
    {
        ControlPlanePrivileges.MayIngestCdc(Principal(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.MayAdministerCdcSubscriptions(Principal(GatewayAdminPolicy.ForwardAuthScheme, "GatewayAdmin")).ShouldBeFalse();
        ControlPlanePrivileges.MayIngestCdc(null).ShouldBeFalse();
        ControlPlanePrivileges.MayAdministerCdcSubscriptions(null).ShouldBeFalse();
    }
}
