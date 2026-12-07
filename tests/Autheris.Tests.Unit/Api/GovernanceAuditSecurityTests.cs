using System.Security.Claims;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Api.ProblemBodyTestSupport;

namespace Autheris.Tests.Unit.Api;

[Trait("Category", "Security")]
public sealed class GovernanceAuditSecurityTests
{
    private static DefaultHttpContext Ctx(string role)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ME")], "test"));
        ctx.Items[Autheris.Domain.Security.SecurityPrincipalContext.TenantIdItemKey] = new TenantId("t1");
        return ctx;
    }

    private static IAuditLogRepository Repo() => new Autheris.Tests.Common.Fakes.InMemoryAuditLogRepository();

    [Fact]
    public async Task ForeignTenant_NonClusterAdmin_Returns403CrossTenantProblem()
    {
        var result = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), Repo(), null, null, null, null, null, "t2");

        StatusOf(result).ShouldBe(StatusCodes.Status403Forbidden);
        var body = await BodyAsync(result);
        body.ShouldContain("CROSS_TENANT_ACCESS_FORBIDDEN");
    }

    [Fact]
    public async Task InvalidAndForeignTenant_ReturnIdenticalProblem()
    {
        var foreign = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), Repo(), null, null, null, null, null, "t2");
        var invalid = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), Repo(), null, null, null, null, null, "bad tenant!");

        StatusOf(invalid).ShouldBe(StatusOf(foreign));
        Detail(await BodyAsync(invalid)).ShouldBe(Detail(await BodyAsync(foreign)));
        Code(await BodyAsync(invalid)).ShouldBe(Code(await BodyAsync(foreign)));
    }

    [Fact]
    public async Task ForeignTenant_Problem_CarriesRequestInstance()
    {
        var ctx = Ctx("GovernanceAdmin");
        ctx.Request.Path = "/api/v1/governance/audit";

        var result = await GovernanceEndpoints.ListAuditPageAsync(ctx, Repo(), null, null, null, null, null, "t2");

        System.Text.Json.JsonDocument.Parse(await BodyAsync(result)).RootElement.GetProperty("instance").GetString().ShouldBe("/api/v1/governance/audit");
    }

    [Fact]
    public async Task ForeignTenant_ClusterAdmin_StillAllowed()
    {
        var result = await GovernanceEndpoints.ListAuditPageAsync(Ctx("ClusterAdmin"), Repo(), null, null, null, null, null, "platform");

        StatusOf(result).ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task Problem_DoesNotEchoTenant()
    {
        var result = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), Repo(), null, null, null, null, null, "secret-tenant-xyz");

        (await BodyAsync(result)).ShouldNotContain("secret-tenant-xyz");
    }

    private static string Detail(string body) => System.Text.Json.JsonDocument.Parse(body).RootElement.GetProperty("detail").GetString()!;

    private static string Code(string body) => System.Text.Json.JsonDocument.Parse(body).RootElement.GetProperty("code").GetString()!;
}
