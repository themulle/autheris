namespace Autheris.Tests.Unit.Governance.Classification;

using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;
using static ColumnClassificationFixture;

public sealed class ColumnClassificationEndpointTests
{
    private static Task<IResult> Patch(ColumnClassificationFixture f, HttpContext http, string? address = null) =>
        ClassificationAdminEndpoints.PatchColumnClassificationAsync(
            address ?? ColumnDottedId, http.Request.Query["scope"], http, f.Service, f.Tables, CancellationToken.None);

    private static int Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? 0;

    private static JsonElement Body(IResult result) =>
        JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value);

    [Fact]
    public async Task Patch_DryRun_ReturnsOutcome()
    {
        var f = Create();
        var http = Http(GovernanceAdmin(), "?dryRun=true", """{"codes":{"add":["PII"]}}""");

        var result = await Patch(f, http);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        var body = Body(result);
        body.GetProperty("dryRun").GetBoolean().ShouldBeTrue();
        body.GetProperty("outcome").GetString().ShouldBe("APPLIED");
        body.GetProperty("columnId").GetString().ShouldBe(ColumnDottedId);
        body.GetProperty("codes")[0].GetProperty("source").GetString().ShouldBe("ADMIN");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Patch_DryRun_PerformsNoWrite()
    {
        var f = Create();

        await Patch(f, Http(GovernanceAdmin(), "?dryRun=true", """{"codes":{"add":["PII"]},"protection":{"class":"SECRET"}}"""));

        f.Store.Writes.ShouldHaveSingleItem().DryRun.ShouldBeTrue();
        f.Audits.Entries.ShouldBeEmpty();
        f.Commits.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Patch_LoweringSecret_Is422AndWritesNothing()
    {
        var f = Create(columnOverride: ProtectionClass.Secret);

        foreach (var body in new[] { """{"protection":{"clear":true}}""", """{"protection":{"class":"CONFIDENTIAL"}}""" })
        {
            var result = await Patch(f, Http(GovernanceAdmin(), body: body));
            Status(result).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        }

        f.Store.Writes.ShouldBeEmpty();
        f.Audits.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Patch_ClearProtection()
    {
        var f = Create(tableClass: ProtectionClass.Internal, columnOverride: ProtectionClass.Confidential);

        var result = await Patch(f, Http(GovernanceAdmin(), body: """{"protection":{"clear":true}}"""));

        Status(result).ShouldBe(StatusCodes.Status200OK);
        f.Store.Writes.ShouldHaveSingleItem().Protection.ShouldBe(new ProtectionEdit(null, null));
        Body(result).GetProperty("protection").ValueKind.ShouldBe(JsonValueKind.Null);
        f.Audits.Entries.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task Patch_SetAndAddTogether_422()
    {
        var f = Create();

        var result = await Patch(f, Http(GovernanceAdmin(), body: """{"codes":{"set":["PII"],"add":["FINANCIAL"]}}"""));

        Status(result).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Patch_UnauthenticatedCaller_401()
    {
        var f = Create();
        var http = new DefaultHttpContext();
        http.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.Anonymous();

        var result = await Patch(f, http);

        Status(result).ShouldBe(StatusCodes.Status401Unauthorized);
        f.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Patch_BodyWithSource_Is422_AfterAuthorization()
    {
        var f = Create();

        Status(await Patch(f, Http(GovernanceAdmin(), body: """{"source":"ADMIN","codes":{"add":["PII"]}}"""))).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        Status(await Patch(f, Http(Stranger(), body: """{"source":"ADMIN"}"""))).ShouldBe(StatusCodes.Status404NotFound);
        Status(await Patch(f, Http(GovernanceAdmin(), body: "not json"))).ShouldBe(StatusCodes.Status422UnprocessableEntity);
        Status(await Patch(f, Http(GovernanceAdmin(), "?scope=galaxy", """{"codes":{"add":["PII"]}}"""))).ShouldBe(StatusCodes.Status400BadRequest);
        f.Store.Writes.ShouldBeEmpty();
    }
}
