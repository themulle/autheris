namespace Autheris.Tests.Unit.Security;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mesh.Services;
using Autheris.Application.OData.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Security review G3: HTTP endpoint authorization fixes.</summary>
[Trait("Category", "Security")]
public class SecurityReviewG3EndpointAuthzTests
{
    private static DefaultHttpContext Ctx(string? tenant, string[] roles, IContainerOwnership? repo = null)
    {
        var claims = roles.Select(r => new Claim(ClaimTypes.Role, r)).ToList();
        if (!string.IsNullOrEmpty(tenant))
        {
            claims.Add(new Claim("tenant_id", tenant));
        }
        claims.Add(new Claim(ClaimTypes.PrimarySid, "S-1-5-21-OWNER"));
        var services = new ServiceCollection();
        if (repo != null) services.AddSingleton(repo);
        return new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test", ClaimTypes.Name, ClaimTypes.Role)),
            RequestServices = services.BuildServiceProvider()
        };
    }

    [Fact]
    public void A1_PlatformAdmin_IsTenantScopedNotCdcClusterAdmin()
    {
        var user = Ctx("tenant-a", ["TenantAdmin"]).User;
        StreamingCdcEndpoints.IsCdcClusterAdmin(user).ShouldBeFalse();
        StreamingCdcEndpoints.IsAuthorizedCdcIngestion(user).ShouldBeTrue();
        StreamingCdcEndpoints.IsAuthorizedCdcIngestion(Ctx("tenant-a", ["PlatformAdmin"]).User).ShouldBeFalse();
        StreamingCdcEndpoints.IsCdcClusterAdmin(Ctx("tenant-a", ["ClusterAdmin"]).User).ShouldBeTrue();
    }

    [Fact]
    public void Gateway_NameListRoleCheck_IsExactNotHierarchical()
    {
        var consumer = Ctx("t", ["Consumer"]).User;
        GatewayPolicies.HasAnyRole(consumer, GatewayPolicies.SchemaPublisherRoles).ShouldBeFalse();
        GatewayPolicies.HasAnyRole(consumer, GatewayPolicies.ItAdminRoles).ShouldBeFalse();

        GatewayPolicies.HasAnyRole(Ctx("t", ["SchemaPublisher"]).User, GatewayPolicies.ItAdminRoles).ShouldBeFalse();
        GatewayPolicies.HasAnyRole(Ctx("t", ["GovernanceAdmin"]).User, GatewayPolicies.ItAdminRoles).ShouldBeFalse();

        GatewayPolicies.HasAnyRole(Ctx("t", ["TenantAdmin"]).User, GatewayPolicies.SchemaPublisherRoles).ShouldBeTrue();
        GatewayPolicies.HasAnyRole(Ctx("t", ["TenantAdmin"]).User, GatewayPolicies.ItAdminRoles).ShouldBeTrue();
        GatewayPolicies.HasAnyRole(Ctx("t", ["ClusterAdmin"]).User, GatewayPolicies.ItAdminRoles).ShouldBeFalse();
        GatewayPolicies.HasAnyRole(Ctx("t", ["SchemaPublisher"]).User, GatewayPolicies.SchemaPublisherRoles).ShouldBeTrue();
    }

    [Fact]
    public void SqlEndpointListing_HidesInternalsForNonAdmins()
    {
        var def = new SqlEndpointDefinition("q", "sum", "SELECT secret FROM hr.salaries", "ds",
            [new SqlEndpointParameter("country", "@country", typeof(string))], null, ["hr.salaries"]);
        var json = System.Text.Json.JsonSerializer.Serialize(SqlEndpointRoutes.ToPublicListing([def]));
        json.ShouldContain("country");
        json.ShouldNotContain("salaries");
        json.ShouldNotContain("SELECT");
        json.ShouldNotContain("\"ds\"");

        SqlEndpointRoutes.IsListAdmin(Ctx("t", ["Reader"]).User).ShouldBeFalse();
        SqlEndpointRoutes.IsListAdmin(Ctx("t", ["GovernanceAdmin"]).User).ShouldBeFalse();
        SqlEndpointRoutes.IsListAdmin(Ctx(null, ["GovernanceAdmin"]).User).ShouldBeFalse();
    }

    private static async Task<System.Text.Json.JsonElement> SqlEndpointOpenApiAsync(DefaultHttpContext context, params SqlEndpointDefinition[] definitions)
    {
        var registry = new Autheris.Application.Sql.Endpoints.Services.InMemorySqlEndpointRegistry();
        foreach (var definition in definitions)
        {
            registry.Register(definition);
        }

        var result = SqlEndpointRoutes.HandleOpenApiSpec(registry, context, Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions()));
        var output = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        output.Response.Body = new System.IO.MemoryStream();
        await result.ExecuteAsync(output);
        output.Response.Body.Position = 0;
        using var doc = await System.Text.Json.JsonDocument.ParseAsync(output.Response.Body);
        return doc.RootElement.Clone();
    }

    private static SqlEndpointDefinition SalaryEndpoint(string method = "GET", string sql = "SELECT ssn, salary_band FROM hr.salaries WHERE country = @country") =>
        new("salaries", "s", sql, "ds",
            [new SqlEndpointParameter("country", "@country", typeof(string))],
            [new SqlEndpointProjection("ssn", null, typeof(string)), new SqlEndpointProjection("salary_band", null, typeof(string))],
            ["hr.salaries"],
            HttpMethod: method);

    [Theory]
    [InlineData("Reader")]
    [InlineData("TenantAdmin")]
    [InlineData("GovernanceAdmin")]
    public async Task SqlEndpointOpenApi_NonAdmin_SeesParametersButNoBaseTableColumns(string role)
    {
        var spec = await SqlEndpointOpenApiAsync(Ctx("t", [role]), SalaryEndpoint());
        var raw = spec.GetRawText();

        raw.ShouldContain("country");
        raw.ShouldNotContain("ssn");
        raw.ShouldNotContain("salary_band");
        raw.ShouldNotContain("hr.salaries");
        raw.ShouldNotContain("SELECT");
    }

    [Fact]
    public async Task SqlEndpointOpenApi_ClusterAdmin_SeesResultColumns()
    {
        var spec = await SqlEndpointOpenApiAsync(Ctx("t", ["ClusterAdmin"]), SalaryEndpoint());
        var items = spec.GetProperty("paths").GetProperty("/api/v1/queries/salaries").GetProperty("get")
            .GetProperty("responses").GetProperty("200").GetProperty("content").GetProperty("application/json")
            .GetProperty("schema").GetProperty("items");

        items.GetProperty("properties").TryGetProperty("ssn", out _).ShouldBeTrue();
    }

    [Theory]
    [InlineData("GET", "SELECT ssn FROM hr.salaries WHERE country = @country", true)]
    [InlineData("POST", "SELECT ssn FROM hr.salaries WHERE country = @country", false)]
    [InlineData("GET", "DELETE FROM hr.salaries WHERE country = @country", false)]
    public async Task SqlEndpointOpenApi_DocumentsTheMethodsTheRoutesServe(string method, string sql, bool servedByGet)
    {
        var spec = await SqlEndpointOpenApiAsync(Ctx("t", ["Reader"]), SalaryEndpoint(method, sql));
        var path = spec.GetProperty("paths").GetProperty("/api/v1/queries/salaries");

        path.TryGetProperty("get", out _).ShouldBe(servedByGet);
        var post = path.GetProperty("post");
        var bodySchema = post.GetProperty("requestBody").GetProperty("content").GetProperty("application/json").GetProperty("schema");
        bodySchema.GetProperty("properties").TryGetProperty("country", out _).ShouldBeTrue();
        post.GetProperty("operationId").GetString().ShouldNotBe(servedByGet ? path.GetProperty("get").GetProperty("operationId").GetString() : null);
    }

    [Fact]
    public void OpenApi_TenantScopedRolesAreNotAdmins()
    {
        foreach (var r in new[] { "TenantAdmin", "SchemaPublisher", "Consumer", "SecurityAuditor", "GovernanceAdmin" })
        {
            ODataEndpoints.IsOpenApiAdmin(Ctx("t", [r]).User).ShouldBeFalse(r);
        }

        ODataEndpoints.IsOpenApiAdmin(Ctx("t", ["ClusterAdmin"]).User).ShouldBeTrue();
        ODataEndpoints.IsOpenApiAdmin(Ctx(null, ["GovernanceAdmin"]).User).ShouldBeFalse();
    }

    [Fact]
    public void OpenApiCacheKey_DoesNotCollideForDifferentDomains()
    {
        OpenApiCacheManager.BuildKey("a.b", false, false).ShouldBeNull();
        OpenApiCacheManager.BuildKey("ab", false, false).ShouldNotBeNull();
        OpenApiCacheManager.BuildKey("sales", false, false).ShouldNotBe(OpenApiCacheManager.BuildKey("sales", true, false));
    }

    [Fact]
    public async Task OpenApiCache_DoesNotCacheNonIdentifierDomains()
    {
        var cache = new OpenApiCacheManager();
        var calls = 0;
        Task<string> Factory(CancellationToken _) { calls++; return Task.FromResult("x" + calls); }
        await cache.GetOrAddAsync("a.b", false, false, Factory);
        await cache.GetOrAddAsync("a.b", false, false, Factory);
        calls.ShouldBe(2);
    }

    [Fact]
    public void Envoy_ExportEmitsPathPrefixAndValidatesParameters()
    {
        var svc = (EnvoyExtAuthzService)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(EnvoyExtAuthzService));
        svc.GenerateIstioEnvoyFilterYaml().ShouldContain("path_prefix: /api/v1/envoy/check");

        Should.Throw<ArgumentException>(() => svc.GenerateIstioEnvoyFilterYaml(new EnvoyFilterExportOptions { MeshNamespace = "x\n  evil: true" }));
        Should.Throw<ArgumentException>(() => svc.GenerateIstioEnvoyFilterYaml(new EnvoyFilterExportOptions { ServiceHost = "h:1\nfoo: bar" }));
        Should.Throw<ArgumentException>(() => svc.GenerateIstioEnvoyFilterYaml(new EnvoyFilterExportOptions { ServicePort = 70000 }));
        Should.Throw<ArgumentException>(() => svc.GenerateIstioWasmPluginYaml(new EnvoyFilterExportOptions { MeshNamespace = "a b" }));
    }
}
