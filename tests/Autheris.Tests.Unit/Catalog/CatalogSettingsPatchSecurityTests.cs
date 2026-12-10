namespace Autheris.Tests.Unit.Catalog;

using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>REST PATCH catalog-settings with state, keys and required filters: route policy, strict body parsing and fixed error bodies.</summary>
[Trait("Category", "Security")]
public sealed class CatalogSettingsPatchSecurityTests
{
    private const string Dataset = "sales.dbo.orders";

    private readonly DatasetSettingsHarness _h = new();

    private static DefaultHttpContext Context(ClaimsPrincipal user, string? json, string? ifMatch = "*")
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        ctx.User = user;
        ctx.Request.Method = "PATCH";
        ctx.Request.Body = new MemoryStream(json is null ? [] : Encoding.UTF8.GetBytes(json));
        ctx.Features.Set(new Autheris.Domain.Audit.AuditContext());
        if (ifMatch is not null)
        {
            ctx.Request.Headers.IfMatch = ifMatch;
        }

        return ctx;
    }

    private static async Task<(int Status, string Body)> Read(IResult result, DefaultHttpContext? source = null)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        await result.ExecuteAsync(ctx);
        _ = source;
        return (ctx.Response.StatusCode, Encoding.UTF8.GetString(((MemoryStream)ctx.Response.Body).ToArray()));
    }

    private async Task<(int Status, string Body)> Patch(ClaimsPrincipal user, string? json, string? ifMatch = "*")
        => await Read(await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, Context(user, json, ifMatch), _h.Service(), default));

    [Fact]
    public void Patch_Anonymous_401()
    {
        var routes = new TestEndpointRouteBuilder(services => services.AddSingleton(_h.Service()), permissiveServices: true);
        routes.MapCatalogEndpoints();
        var endpoint = routes.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()
            .Single(e => e.RoutePattern.RawText == "/api/v1/catalog/datasets/{datasetId}/catalog-settings" && (e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains("PATCH") ?? false));

        // An authorization requirement without a policy rejects an anonymous caller with 401; the capability is decided by the service alone.
        endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().ShouldNotBeEmpty();
        endpoint.Metadata.GetMetadata<IAllowAnonymous>().ShouldBeNull();
    }

    [Fact]
    public async Task Patch_StateReasonControlChars_400_NoEcho()
    {
        var (status, body) = await Patch(DatasetSettingsHarness.Root(), """{"state":"quarantined","stateReason":"canary\u0007text"}""");

        status.ShouldBe(400);
        body.ShouldNotContain("canary");
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_NestedUnknownMember_400()
    {
        var (status, body) = await Patch(DatasetSettingsHarness.Root(), """{"requiredFilters":{"requiredFilterColumns":["id"],"canaryMember":1}}""");

        status.ShouldBe(400);
        body.ShouldNotContain("canaryMember");
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_Forbidden_BodyHasOnlyRequiredPolicy()
    {
        var (status, body) = await Patch(DatasetSettingsHarness.NotGovernance(), """{"keys":{"primaryKey":["id"]}}""");

        status.ShouldBe(403);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("requiredPolicy").GetString().ShouldBe("GovernanceAdmin");
        body.ShouldNotContain("orders");
        body.ShouldNotContain("sales");
        body.ShouldNotContain("primaryKey");
    }

    [Fact]
    public async Task Patch_TooDeepJson_400()
    {
        var deep = "{\"tags\":" + new string('[', 12) + "\"a\"" + new string(']', 12) + "}";

        var (status, _) = await Patch(DatasetSettingsHarness.Root(), deep);

        status.ShouldBe(400);
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_MalformedIfMatch_ForbiddenCaller_403()
    {
        var (status, _) = await Patch(DatasetSettingsHarness.NotGovernance(), """{"state":"quarantined"}""", "not an entity tag");

        status.ShouldBe(403);
    }

    [Fact]
    public async Task Patch_MalformedIfMatch_UnknownDataset_404_NotRevealed()
    {
        var ctx = Context(DatasetSettingsHarness.Root(), """{"state":"quarantined"}""", "not an entity tag");

        var (status, body) = await Read(await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler("nope.nope.nope", ctx, _h.Service(), default));

        status.ShouldBe(404);
        body.ShouldNotContain("entity");
    }

    [Fact]
    public async Task Patch_MalformedIfMatch_AuthorizedCaller_412()
    {
        var (status, _) = await Patch(DatasetSettingsHarness.Root(), """{"state":"quarantined"}""", "not an entity tag");

        status.ShouldBe(412);
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_MissingIfMatch_AuthorizedCaller_428_ForbiddenCaller_403()
    {
        // Through the route (its metadata marks the precondition as required): a missing one is refused after authorization.
        var endpoint = new Microsoft.AspNetCore.Http.Endpoint(
            _ => Task.CompletedTask, new Microsoft.AspNetCore.Http.EndpointMetadataCollection(IfMatchMetadata.Instance), "patch");
        var allowed = Context(DatasetSettingsHarness.Root(), """{"state":"quarantined"}""", ifMatch: null);
        allowed.SetEndpoint(endpoint);
        var denied = Context(DatasetSettingsHarness.NotGovernance(), """{"state":"quarantined"}""", ifMatch: null);
        denied.SetEndpoint(endpoint);

        var allowedResult = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, allowed, _h.Service(), default);
        await allowedResult.ExecuteAsync(allowed);
        var deniedResult = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(Dataset, denied, _h.Service(), default);
        await deniedResult.ExecuteAsync(denied);

        allowed.Response.StatusCode.ShouldBe(428);
        denied.Response.StatusCode.ShouldBe(403);
        _h.Store.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task Patch_ByOwner_RedactsStructuralFields()
    {
        _h.OwnedBy("S-owner");
        _h.Store.State = _h.Store.State with
        {
            State = "deprecated",
            Keys = new TableKeyDefinition(["secret_pk"], []),
            RequiredFilters = new DatasetRequiredFilters(["secret_filter"], [])
        };

        var (status, body) = await Patch(DatasetSettingsHarness.OwnerOnly(), """{"tags":["pii"]}""");

        status.ShouldBe(200);
        body.ShouldNotContain("secret_pk");
        body.ShouldNotContain("secret_filter");
        body.ShouldNotContain("deprecated");
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.TryGetProperty("state", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("keys", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Get_ByOwner_RedactsStructuralFields()
    {
        _h.OwnedBy("S-owner");
        _h.Store.State = _h.Store.State with
        {
            State = "deprecated",
            Keys = new TableKeyDefinition(["secret_pk"], []),
            RequiredFilters = new DatasetRequiredFilters(["secret_filter"], [])
        };

        var (status, body) = await Read(await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler(Dataset, _h.Service(), Context(DatasetSettingsHarness.OwnerOnly(), null), default));

        status.ShouldBe(200);
        body.ShouldNotContain("secret_pk");
        body.ShouldNotContain("secret_filter");
        body.ShouldNotContain("deprecated");
    }

    [Fact]
    public async Task Get_ByGovernance_ReturnsStructuralFields()
    {
        _h.Store.State = _h.Store.State with { RequiredFilters = new DatasetRequiredFilters(["region"], []) };

        var (status, body) = await Read(await CatalogApiEndpoints.GetDatasetCatalogSettingsHandler(Dataset, _h.Service(), Context(DatasetSettingsHarness.Root(), null), default));

        status.ShouldBe(200);
        body.ShouldContain("region");
    }
}
