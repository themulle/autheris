namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance.Requests;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// SEC-1627-4 and SEC-1627-5: enum-typed input of the consent contract is parsed strictly, a failed parse is a fixed 400 that never
/// echoes the submitted value and never falls back to a default member.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentGranteeParseSecurityTests
{
    private const string Tenant = "tenant-a";
    private const string CallerSid = "S-1-5-21-USER-ALICE";

    private static CreateConsentRequestBody Body(string? type, string kind = "DATA") =>
        new(ObjectId: "pg.public.orders", Kind: kind, Justification: "Needed for reporting.", DurationDays: 7,
            GranteeRef: new GranteeRefDto(type!, "someone"));

    private static async Task<ExecutedEndpointResponse> CreateAsync(ConsentApiTestHarness harness, CreateConsentRequestBody body) =>
        await harness.CreateRequestAsync(ConsentApiTestHarness.BuildUserPrincipal(Tenant, CallerSid), body);

    [Theory]
    [InlineData("2")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("1,2")]
    public async Task CreateRequest_GranteeTypeNumeric_Returns400(string type)
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await CreateAsync(harness, Body(type));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldNotContain("\"" + type + "\"");
    }

    [Fact]
    public async Task CreateRequest_GranteeTypeUndefined_Returns400_NoEcho()
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await CreateAsync(harness, Body("Zebra_Crossing"));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldNotContain("Zebra_Crossing");
        response.Body.ShouldContain("Unsupported grantee type.");
    }

    [Fact]
    public async Task CreateRequest_GranteeTypeRole_StillRejectedForProfileAssignment()
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await CreateAsync(harness, Body("ROLE", kind: "PROFILE_ASSIGNMENT"));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain(AccessProfileAssignmentRules.RoleSubjectUnsupported);
    }

    [Theory]
    [InlineData("Servicex")]
    [InlineData("ServicePrincipal")]
    public async Task CreateRequest_InvalidGranteeType_NeverDefaultsToUser(string type)
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await CreateAsync(harness, Body(type));

        // A present but unparsable type (also the PascalCase multi-word spelling) is rejected; it is never read as USER.
        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain("Unsupported grantee type.");
    }

    [Theory]
    [InlineData("2")]
    [InlineData("0")]
    [InlineData("1")]
    public async Task SelfGrant_KindNumeric_Returns400(string kind)
    {
        var (status, body) = await SelfGrantAsync(new SelfGrantRequestBody(ObjectId: "sales.dbo.orders", Kind: kind, ValidTo: DateTimeOffset.UtcNow.AddDays(3)));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("\"" + kind + "\"");
    }

    [Fact]
    public async Task SelfGrant_KindUndefined_Returns400_NoEcho()
    {
        var (status, body) = await SelfGrantAsync(new SelfGrantRequestBody(ObjectId: "sales.dbo.orders", Kind: "Catalog", ValidTo: DateTimeOffset.UtcNow.AddDays(3)));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("Catalog");
    }

    [Theory]
    [InlineData("DATA")]
    [InlineData("data")]
    [InlineData("UNMASK")]
    [InlineData("unmask")]
    public async Task SelfGrant_KindCaseInsensitive_DataAndUnmask(string kind)
    {
        // Without a validTo the request is refused at the validity check, which comes after the kind parse: not a 400 for the kind.
        var (status, body) = await SelfGrantAsync(new SelfGrantRequestBody(ObjectId: "sales.dbo.orders", Kind: kind));

        status.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        body.ShouldNotContain("Unsupported kind");
    }

    [Fact]
    public async Task SelfGrant_InvalidGranteeType_Returns400_NoEcho()
    {
        var (status, body) = await SelfGrantAsync(new SelfGrantRequestBody(
            ObjectId: "sales.dbo.orders", GranteeRef: new GranteeRefDto("Wizard", "x"), ValidTo: DateTimeOffset.UtcNow.AddDays(3)));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("Wizard");
    }

    [Fact]
    public void Decisions_Capacity_IsEmittedAsUpperSnake()
    {
        // The inbox capacity is output only (there is no capacity input); it leaves the API as the stable UPPER_SNAKE token.
        ApproverCapacity.ItAdmin.ToSqlString().ShouldBe("IT_ADMIN");
        ApproverCapacity.DataOwner.ToSqlString().ShouldBe("DATA_OWNER");
    }

    private static async Task<(int Status, string Body)> SelfGrantAsync(SelfGrantRequestBody body)
    {
        var h = new SelfGrantHarness();
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(), Response = { Body = new System.IO.MemoryStream() } };
        context.Items[SecurityPrincipalContext.ItemKey] = SelfGrantHarness.Actor("S-1-5-21-IT");
        var result = await ConsentApiEndpoints.CreateSelfGrantAsync(body, context, h.Service);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        using var reader = new System.IO.StreamReader(context.Response.Body);
        return (context.Response.StatusCode, await reader.ReadToEndAsync());
    }
}
