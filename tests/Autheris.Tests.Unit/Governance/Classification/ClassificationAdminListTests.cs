namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The classification list and the mask rule folded into the classification detail.</summary>
public sealed class ClassificationAdminListTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);

    private static ClassificationAdminCaller GovernanceAdmin() => new("S-1-GOV", IsGovernanceAdmin: true);
    private static ClassificationAdminCaller Stranger() => new("S-1-STRANGER", IsGovernanceAdmin: false);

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

        var denied = await service.ListClassificationsAsync(Stranger(), ClassificationAdminScope.Local);
        var deniedGlobal = await service.ListClassificationsAsync(Stranger(), ClassificationAdminScope.Global);
        var detail = await service.GetClassificationAsync(Stranger(), "PII", ClassificationAdminScope.Local);

        denied.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        deniedGlobal.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        denied.Status.ShouldBe(detail.Status);
        denied.ErrorCode.ShouldBe(detail.ErrorCode);
        await repository.DidNotReceiveWithAnyArgs().GetClassificationsAsync(default, default, default);

        var routes = Routes();
        var listRoute = Find(routes, "GET", "/api/v1/governance/classifications");
        var detailRoute = Find(routes, "GET", "/api/v1/governance/classifications/{code}");
        PolicyOf(listRoute).ShouldBe(PolicyOf(detailRoute));
        PolicyOf(listRoute).ShouldBe("GovernanceAdmin");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskRule_EmbeddedInDetail_NoKeyMaterialLeak()
    {
        // SEC-1626-5
        var store = new TestInMemoryClassificationStore();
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
        var store = new TestInMemoryClassificationStore();
        store.Definitions["CUSTOM"] = Row(ClassificationScopes.Local, "CUSTOM");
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
        Find(routes, "PUT", "/api/v1/governance/classifications/{code}/mask-rule").ShouldNotBeNull();
    }

    private static List<Microsoft.AspNetCore.Routing.RouteEndpoint> Routes(IServiceProvider? sp = null)
    {
        var builder = new RecordingRouteBuilder(new AnyServiceProvider(sp ?? new ServiceCollection().AddLogging().BuildServiceProvider()));
        builder.MapClassificationAdminEndpoints();
        return builder.DataSources.SelectMany(d => d.Endpoints).OfType<Microsoft.AspNetCore.Routing.RouteEndpoint>().ToList();
    }

    private static Microsoft.AspNetCore.Routing.RouteEndpoint Find(
        IEnumerable<Microsoft.AspNetCore.Routing.RouteEndpoint> endpoints, string method, string pattern) =>
        endpoints.Single(e => string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal)
            && (e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.IHttpMethodMetadata>()?.HttpMethods.Contains(method) ?? false));

    private static string? PolicyOf(Microsoft.AspNetCore.Routing.RouteEndpoint endpoint) =>
        endpoint.Metadata.GetOrderedMetadata<Microsoft.AspNetCore.Authorization.IAuthorizeData>().Select(a => a.Policy).FirstOrDefault();

    private static async Task<(int Status, string Body)> InvokeAsync(
        List<Microsoft.AspNetCore.Routing.RouteEndpoint> routes, string pattern, IServiceProvider services, Dictionary<string, string> routeValues)
    {
        var endpoint = Find(routes, "GET", pattern);
        var context = new DefaultHttpContext { RequestServices = services };
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "S-1-5-21-TEST"), new Claim(ClaimTypes.Role, "GovernanceAdmin")], "Bearer"));
        context.Response.Body = new MemoryStream();
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(context);
        foreach (var (key, value) in routeValues)
        {
            context.Request.RouteValues[key] = value;
        }

        context.SetEndpoint(endpoint);
        await endpoint.RequestDelegate!(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private sealed class RecordingRouteBuilder(IServiceProvider sp) : Microsoft.AspNetCore.Routing.IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider => sp;
        public ICollection<Microsoft.AspNetCore.Routing.EndpointDataSource> DataSources { get; } = [];
        public Microsoft.AspNetCore.Builder.IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
    }

    /// <summary>Treats every non-primitive handler parameter as a service, so endpoints can be built without a body inference failure.</summary>
    private sealed class AnyServiceProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => true;
    }
}
