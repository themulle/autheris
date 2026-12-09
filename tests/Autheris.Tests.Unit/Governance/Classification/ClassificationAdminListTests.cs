namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The classification list and the mask rule folded into the classification detail.</summary>
public sealed class ClassificationAdminListTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);

    private static ClassificationAdminCaller GovernanceAdmin(string tenant = "tenant-a") => new(new TenantId(tenant), "S-1-GOV", IsClusterAdmin: false, IsGovernanceAdmin: true);
    private static ClassificationAdminCaller Stranger() => new(TenantA, "S-1-STRANGER", IsClusterAdmin: false, IsGovernanceAdmin: false);

    private static DataClassification Row(string scope, string code) => new()
    {
        Scope = scope,
        Code = code,
        DisplayName = code,
        RestrictionRank = 10,
        IsActive = true,
        Version = 1
    };

    private static ClassificationAdminService Service(IClassificationRepository repository) =>
        new(repository, Substitute.For<ITableMetadataRepository>(), timeProvider: new FakeTimeProvider(Now));

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_UsesDetailAuthorization_DeniesWithoutGovernanceAdmin()
    {
        // SEC-1626-1
        var repository = Substitute.For<IClassificationRepository>();
        var service = Service(repository);

        var denied = await service.ListClassificationsAsync(Stranger(), ClassificationAdminScope.Tenant);
        var deniedGlobal = await service.ListClassificationsAsync(Stranger(), ClassificationAdminScope.Global);
        var detail = await service.GetClassificationAsync(Stranger(), "PII", ClassificationAdminScope.Tenant);

        denied.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        deniedGlobal.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        denied.Status.ShouldBe(detail.Status);
        denied.ErrorCode.ShouldBe(detail.ErrorCode);
        await repository.DidNotReceiveWithAnyArgs().GetClassificationsAsync(default, default, default);

        var tenantRoute = Routes().Single(e => e.RoutePattern.RawText == "/api/v1/governance/classifications");
        var detailRoute = TenantOverrideTestSupport.Find(Routes(), "GET", "/api/v1/governance/classifications/{code}");
        PolicyOf(tenantRoute).ShouldBe(PolicyOf(detailRoute));
        PolicyOf(tenantRoute).ShouldBe("GovernanceAdmin");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_OtherTenant_IsNotListed()
    {
        // SEC-1626-1
        var repository = Substitute.For<IClassificationRepository>();
        repository.GetClassificationsAsync("tenant-a", Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<DataClassification>>([Row("*", "PII"), Row("tenant-a", "CUSTOM_A")]));
        repository.GetClassificationsAsync("tenant-b", Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<DataClassification>>([Row("tenant-b", "CUSTOM_B")]));
        var service = Service(repository);

        var result = await service.ListClassificationsAsync(GovernanceAdmin("tenant-a"), ClassificationAdminScope.Tenant);

        result.Status.ShouldBe(ClassificationAdminStatus.Ok);
        result.Value!.Select(c => c.Code).ShouldBe(["PII", "CUSTOM_A"]);
        await repository.DidNotReceive().GetClassificationsAsync("tenant-b", Arg.Any<bool>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskRule_EmbeddedInDetail_NoKeyMaterialLeak()
    {
        // SEC-1626-5
        var store = new TestInMemoryClassificationStore(TenantA.Value);
        store.MaskRules["PII"] = new ClassificationMaskRule
        {
            Scope = "*",
            Code = "PII",
            MaskFunction = MaskFunction.Hash,
            ParamsJson = "{\"secret\":\"do-not-leak\"}",
            KeyRef = "kv-pii",
            CatalogText = CatalogTextVisibility.Visible,
            Version = 3
        };
        var services = new ServiceCollection().AddLogging().AddSingleton<IClassificationAdminService>(Service(store)).BuildServiceProvider();
        var routes = Routes(services);

        var detail = await InvokeAsync(routes, "/api/v1/governance/classifications/{code}", services, new() { ["code"] = "PII" });
        detail.Status.ShouldBe(200);
        using var detailJson = JsonDocument.Parse(detail.Body);
        var mask = detailJson.RootElement.GetProperty("maskRule");
        mask.EnumerateObject().Select(p => p.Name).Order().ShouldBe(["catalogText", "code", "keyRef", "maskFunction", "scope", "version"]);
        mask.GetProperty("keyRef").GetString().ShouldBe("kv-pii");
        detail.Body.ShouldNotContain("do-not-leak");

        var list = await InvokeAsync(routes, "/api/v1/governance/classifications", services, []);
        list.Status.ShouldBe(200);
        using var listJson = JsonDocument.Parse(list.Body);
        var items = listJson.RootElement.GetProperty("items").EnumerateArray().ToList();
        items.ShouldNotBeEmpty();
        items.Any(i => i.TryGetProperty("maskRule", out var _unused)).ShouldBeFalse();
        list.Body.ShouldNotContain("do-not-leak");
        list.Body.ShouldNotContain("kv-pii");
    }

    [Fact]
    public async Task Detail_WithoutMaskRule_ReturnsNullMaskRule_AndListIsEnveloped()
    {
        var store = new TestInMemoryClassificationStore(TenantA.Value);
        store.Definitions["CUSTOM"] = Row("tenant-a", "CUSTOM");
        var services = new ServiceCollection().AddLogging().AddSingleton<IClassificationAdminService>(Service(store)).BuildServiceProvider();
        var routes = Routes(services);

        var detail = await InvokeAsync(routes, "/api/v1/governance/classifications/{code}", services, new() { ["code"] = "CUSTOM" });

        detail.Status.ShouldBe(200);
        using var json = JsonDocument.Parse(detail.Body);
        json.RootElement.GetProperty("maskRule").ValueKind.ShouldBe(JsonValueKind.Null);
        json.RootElement.GetProperty("code").GetString().ShouldBe("CUSTOM");

        var missing = await InvokeAsync(routes, "/api/v1/governance/classifications/{code}", services, new() { ["code"] = "NOPE" });
        missing.Status.ShouldBe(404);

        var list = await InvokeAsync(routes, "/api/v1/governance/classifications", services, []);
        using var listJson = JsonDocument.Parse(list.Body);
        listJson.RootElement.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("code").GetString()).ShouldContain("CUSTOM");
    }

    [Fact]
    public void MaskRule_GetRoute_IsRemoved_PutRemains()
    {
        var routes = Routes();

        routes.Any(e => e.RoutePattern.RawText!.EndsWith("/mask-rule", StringComparison.Ordinal)
            && (e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.IHttpMethodMetadata>()?.HttpMethods.Contains("GET") ?? false)).ShouldBeFalse();
        TenantOverrideTestSupport.Find(routes, "PUT", "/api/v1/governance/classifications/{code}/mask-rule").ShouldNotBeNull();
    }

    private static List<Microsoft.AspNetCore.Routing.RouteEndpoint> Routes(IServiceProvider? sp = null) =>
        TenantOverrideTestSupport.MapRoutes(app => app.MapClassificationAdminEndpoints(), sp);

    private static string? PolicyOf(Microsoft.AspNetCore.Routing.RouteEndpoint endpoint) =>
        endpoint.Metadata.GetOrderedMetadata<Microsoft.AspNetCore.Authorization.IAuthorizeData>().Select(a => a.Policy).FirstOrDefault();

    private static async Task<(int Status, string Body)> InvokeAsync(
        List<Microsoft.AspNetCore.Routing.RouteEndpoint> routes, string pattern, IServiceProvider services, Dictionary<string, string> routeValues)
    {
        var endpoint = TenantOverrideTestSupport.Find(routes, "GET", pattern);
        var context = TenantOverrideTestSupport.Context(services, "GovernanceAdmin", TenantA.Value);
        TenantOverrideTestSupport.Resolve(context);
        foreach (var (key, value) in routeValues)
        {
            context.Request.RouteValues[key] = value;
        }

        context.SetEndpoint(endpoint);
        await endpoint.RequestDelegate!(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }
}
