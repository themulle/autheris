namespace Autheris.Tests.Unit.Governance;

using System.Security.Claims;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// SEC-SIMPL-87 (OD-9): global operations are reserved to the GatewayAdmin; a GovernanceAdmin never reaches a global scope.
/// </summary>
[Trait("Category", "Security")]
public sealed class Batch5OD9ScopeTests
{
    private static ClaimsPrincipal Principal(string role)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "admin"), new(ClaimTypes.Role, role) };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    [Fact]
    public void GovernanceAdmin_is_not_global()
    {
        var principal = Principal("GovernanceAdmin");

        Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(principal).ShouldBeFalse();
        Autheris.Api.Security.GatewayPolicies.IsGovernanceAdminOnly(principal).ShouldBeTrue();
    }

    [Theory]
    [InlineData("GatewayAdmin")]
    [InlineData("ClusterAdmin")]
    public void GatewayAdmin_is_global(string role)
    {
        var principal = Principal(role);

        Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(principal).ShouldBeTrue();
        Autheris.Api.Security.GatewayPolicies.IsGovernanceAdminOnly(principal).ShouldBeFalse();
    }

    [Fact]
    public void Null_principal_is_not_global()
    {
        Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(null).ShouldBeFalse();
        Autheris.Api.Security.GatewayPolicies.IsGovernanceAdminOnly(null).ShouldBeFalse();
    }

    public static TheoryData<string> GlobalOnlySites() =>
    [
        "IsOpenApiAdmin",
        "IsListAdmin",
        "CatalogCrossDataSourceOptIn",
        "CdcStreamAdmin",
        "SimulationSunsettingRules",
        "DataContractPrivilegedView",
        "DbtGlobalOperation",
        "HitLGlobalView",
        "ClassificationOwnerCapable"
    ];

    // SEC-SIMPL-87-b: a GovernanceAdmin never reaches a global-only operation.
    [Theory]
    [MemberData(nameof(GlobalOnlySites))]
    public async Task GovernanceAdmin_is_denied_on_global_only_sites(string site)
    {
        var context = new DefaultHttpContext { User = Principal("GovernanceAdmin") };
        var denied = site switch
        {
            "IsOpenApiAdmin" => !ODataEndpoints.IsOpenApiAdmin(context.User),
            "IsListAdmin" => !SqlEndpointRoutes.IsListAdmin(context.User),
            "CatalogCrossDataSourceOptIn" => IsForbidden(await CatalogApiEndpoints.SetRelationCrossDataSourceAsync(
                Guid.NewGuid(), new SetRelationCrossDataSourceDto(true), context,
                Substitute.For<Autheris.Application.Common.Interfaces.ITableRelationRepository>(), default)),
            "CdcStreamAdmin" => IsForbidden(await CdcStreamAdminEndpoints.ListAsync(context, null!, default)),
            "SimulationSunsettingRules" => IsForbidden(await GovernanceEndpoints.RegisterSunsettingRuleAsync(
                null, Substitute.For<ISchemaSunsettingService>(), context)),
            // The remaining sites branch directly on the shared predicate (lambda handlers or non-privileged scope).
            _ => !Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User)
        };

        denied.ShouldBeTrue(site);
    }

    private static bool IsForbidden(IResult result) =>
        result is IStatusCodeHttpResult { StatusCode: StatusCodes.Status403Forbidden };
}
