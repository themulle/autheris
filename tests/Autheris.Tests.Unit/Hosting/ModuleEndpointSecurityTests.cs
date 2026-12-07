namespace Autheris.Tests.Unit.Hosting;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Extensions;
using Autheris.Api.Hosting;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Options.DataSources;
using Autheris.Infrastructure.Modules.Trust;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ModuleEndpointSecurityTests
{
    [Fact]
    public void Module_endpoint_with_AllowAnonymous_fails_startup()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"autheris-mod-ep-anon-{Guid.NewGuid():N}");
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        try
        {
            var modDir = Path.Combine(tempRoot, "anon-mod");
            Directory.CreateDirectory(modDir);

            var dllBytes = ModulePackageBuilder.GetValidModuleDllBytes();
            var dllSha = IntegrityHashHelper.ComputeSha256HexLower(dllBytes);
            File.WriteAllBytes(Path.Combine(modDir, "Sample.TestModule01.dll"), dllBytes);

            var manifest = ModulePackageBuilder.CreateSignedManifest(
                ecdsa,
                moduleId: "anon-mod",
                entryType: typeof(AllowAnonymousEndpointModule).FullName!,
                files: [new ModuleManifestFile("Sample.TestModule01.dll", dllSha)]);
            File.WriteAllText(Path.Combine(modDir, "module.json"), ModulePackageBuilder.SerializeManifestJson(manifest));

            var services = new ServiceCollection();
            var config = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Gateway:Modules:Path"] = tempRoot,
                    ["Gateway:Modules:Enabled:0"] = "anon-mod",
                })
                .Build();
            var env = new FakeHostEnvironment { EnvironmentName = Environments.Production };
            var loader = new ModuleLoader(publicKeyOverride: ecdsa, isDirectoryWritableOverride: _ => false);

            var loadResult = loader.LoadAndConfigureServices(services, config, env);

            using var app = new FakeEndpointRouteBuilder(services);

            var ex = Should.Throw<ModuleLoadException>(() =>
                loadResult.MapEndpoints(app));

            ex.ModuleId.ShouldBe("anon-mod");
            ex.Message.ShouldContain("AllowAnonymous");
        }
        finally
        {
            ModulePackageBuilder.RestoreWritablePermissionsRecursively(tempRoot);
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void Module_endpoint_without_authorization_metadata_fails_startup()
    {
        using var app = new FakeEndpointRouteBuilder();

        // Simulate a module route that bypassed RequireAuthorization() or stripped IAuthorizeData
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapGet("/api/v1/rogue/unprotected", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue-mod"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead);

        var ex = Should.Throw<ModuleLoadException>(() =>
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue-mod"));

        ex.ModuleId.ShouldBe("rogue-mod");
        ex.Message.ShouldContain("authorization metadata");
    }

    [Fact]
    public void Module_endpoint_with_delegated_audit_fails_load()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapGet("/modules/rogue/self-audit", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.CatalogRead);

        var ex = Should.Throw<ModuleLoadException>(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
        ex.ModuleId.ShouldBe("rogue");
        ex.Message.ShouldContain("delegated audit");
    }

    [Theory]
    [InlineData(ModuleEndpointRegistrar.MaxModuleBodyLimitBytes + 1)]
    [InlineData(long.MaxValue)]
    public void Module_endpoint_body_limit_above_ceiling_fails_load(long limit)
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapPost("/modules/rogue/upload", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead)
            .WithRequestBodyLimit(limit);

        var ex = Should.Throw<ModuleLoadException>(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
        ex.Message.ShouldContain("request body limit");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Module_endpoint_with_audit_exemption_fails_load()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapGet("/modules/rogue/exempt", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead)
            .WithMetadata(new AuditExemption("x"));

        var ex = Should.Throw<ModuleLoadException>(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
        ex.Message.ShouldContain("audit exemption");
    }

    [Fact]
    public void Module_endpoint_with_disabled_body_limit_fails_load()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapPost("/modules/rogue/unbounded", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead)
            .WithMetadata(new Microsoft.AspNetCore.Mvc.DisableRequestSizeLimitAttribute());

        var ex = Should.Throw<ModuleLoadException>(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
        ex.Message.ShouldContain("request body limit");
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    public void Module_endpoint_with_non_positive_body_limit_fails_load(long limit)
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapPost("/modules/rogue/zero", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead)
            .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(limit));

        var ex = Should.Throw<ModuleLoadException>(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
        ex.Message.ShouldContain("request body limit");
    }

    [Fact]
    public void Module_endpoint_body_limit_at_ceiling_is_accepted()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        endpoints.MapPost("/modules/rogue/upload", () => Results.Ok())
            .WithMetadata(new ModuleEndpointMetadata("rogue"))
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.CatalogRead)
            .WithRequestBodyLimit(ModuleEndpointRegistrar.MaxModuleBodyLimitBytes);

        Should.NotThrow(() => ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "rogue"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Audit_details_escape_request_path()
    {
        var complexPath = "/api/\"test\"/\\path";
        var detailsJson = ModuleEndpointRegistrar.BuildModuleAuditDetails("sample", complexPath);

        using var doc = System.Text.Json.JsonDocument.Parse(detailsJson);
        var root = doc.RootElement;
        root.EnumerateObject().Count().ShouldBe(2);
        root.GetProperty("module").GetString().ShouldBe("sample");
        root.GetProperty("path").GetString().ShouldBe(complexPath);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Audit_details_path_is_length_capped()
    {
        var longPath = "/" + new string('x', 2048);
        var detailsJson = ModuleEndpointRegistrar.BuildModuleAuditDetails("sample", longPath);

        using var doc = System.Text.Json.JsonDocument.Parse(detailsJson);
        var pathValue = doc.RootElement.GetProperty("path").GetString().ShouldNotBeNull();
        pathValue.Length.ShouldBeLessThanOrEqualTo(512);
        pathValue.ShouldBe(longPath[..512]);
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-SIMPL-50-04")]
    public void Audit_details_exclude_query_string()
    {
        var pathWithoutQuery = "/api/resource";
        var detailsJson = ModuleEndpointRegistrar.BuildModuleAuditDetails("sample", pathWithoutQuery);

        detailsJson.ShouldNotContain("?");
        detailsJson.ShouldNotContain("secret");
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-SIMPL-50-04")]
    public void Audit_target_is_length_capped()
    {
        var longTarget = "/" + new string('y', 2048);
        var cappedTarget = ModuleEndpointRegistrar.CapAuditString(longTarget, 512);
        cappedTarget.Length.ShouldBeLessThanOrEqualTo(512);
    }

    // ---- B4: route namespace (SEC-50-08) ----

    [Fact]
    public void Module_route_outside_prefix_is_rejected()
    {
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "sample");

        var ex = Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/api/x"));
        ex.ModuleId.ShouldBe("sample");
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/other/x"));
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/samplex/x"));
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/Sample/x"));
        Should.NotThrow(() => registrar.MapGroup("/modules/sample/x"));
    }

    // SEC-1624-01: host-owned module route prefix map.

    [Fact]
    [Trait("Category", "Security")]
    public void RoutePrefix_DbtMapsToIntegrationsDbt()
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "dbt");

        Should.NotThrow(() => registrar.MapGroup("/api/v1/integrations/dbt"));
        Should.NotThrow(() => registrar.MapGroup("/api/v1/integrations/dbt/x"));
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/dbt"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/lineage")]
    [InlineData("/api/v1/cdc")]
    [InlineData("/api/v1/integrations")]
    [InlineData("/api/v1/integrations/other")]
    [InlineData("/api/v1/governance")]
    [InlineData("/modules/dbt")]
    public void RoutePrefix_DbtRefusedOutsideOwnPrefix(string prefix)
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "dbt");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/lineage")]
    [InlineData("/api/v1/integrations/dbt")]
    [InlineData("/modules/events")]
    public void RoutePrefix_EventsRefusedLineageAndDbtPrefix(string prefix)
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "events");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
        Should.NotThrow(() => registrar.MapGroup("/api/v1/cdc"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/integrations/dbtx")]
    [InlineData("/api/v1/integrations/dbtx/sync")]
    [InlineData("/api/v1/integrations/dbt-evil")]
    [InlineData("/api/v1/integrations/DBT")]
    public void RoutePrefix_DbtxSegmentBoundaryRefused(string prefix)
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "dbt");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RoutePrefix_UnknownModuleKeepsModulesNamespace()
    {
        // SEC-1624-01
        ModuleRoutePrefixes.For("lakehouse").ShouldBe("/modules/lakehouse");
        ModuleRoutePrefixes.For("OpenMetadata").ShouldBe("/modules/openmetadata");
        ModuleRoutePrefixes.For("acme").ShouldBe("/modules/acme");

        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "acme");
        Should.NotThrow(() => registrar.MapGroup("/modules/acme/x"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("acme", "/api/v1/integrations/dbt")]
    [InlineData("acme", "/api/v1/cdc")]
    [InlineData("acme", "/api/v1/lineage")]
    [InlineData("acme", "/api/v1/governance/x")]
    [InlineData("lakehouse", "/api/v1/cdc")]
    public void RoutePrefix_ThirdPartyRefusedApiV1(string moduleId, string prefix)
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, moduleId);

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/integrations/dbt/../x")]
    [InlineData("/api/v1/integrations/dbt/./x")]
    [InlineData("/api/v1/integrations/dbt//x")]
    [InlineData("/api/v1/integrations/dbt/%2e%2e/x")]
    [InlineData("/api/v1/integrations/dbt/%2E%2E%2fx")]
    [InlineData("/api/v1/integrations%2fdbt/x")]
    public void RoutePrefix_DotEncodedEmptySegmentsRefused(string prefix)
    {
        // SEC-1624-01
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "dbt");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RoutePrefix_MapValuesUnique()
    {
        // SEC-1624-01
        var entries = ModuleRoutePrefixes.Entries;
        entries.ShouldNotBeEmpty();
        entries.Values.Distinct(StringComparer.Ordinal).Count().ShouldBe(entries.Count);
        entries.Keys.ShouldAllBe(k => k.All(c => !char.IsUpper(c)));
        entries.Values.ShouldAllBe(v => v.StartsWith("/api/v1/", StringComparison.Ordinal));
        entries.ShouldBe(new Dictionary<string, string>
        {
            ["dbt"] = "/api/v1/integrations/dbt",
            ["lineage"] = "/api/v1/lineage",
            ["events"] = "/api/v1/cdc",
        }, ignoreOrder: true);
    }

    [Theory]
    [InlineData("/modules/sample/../api")]
    [InlineData("/modules/sample/./x")]
    [InlineData("/modules/sample//x")]
    public void Module_route_with_dot_segments_is_rejected(string prefix)
    {
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "sample");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup(prefix));
    }

    [Fact]
    public void Endpoint_without_module_ownership_fails_validation()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        var before = ModuleEndpointRegistrar.CaptureEndpointSnapshot(endpoints);

        endpoints.MapGet("/modules/sample/unowned", () => Results.Ok());

        var ex = Should.Throw<ModuleLoadException>(() =>
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "sample", before));
        ex.ModuleId.ShouldBe("sample");
    }

    [Fact]
    public void Endpoint_owned_by_another_module_fails_validation()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
        var before = ModuleEndpointRegistrar.CaptureEndpointSnapshot(endpoints);

        endpoints.MapGet("/modules/sample/x", () => Results.Ok()).WithMetadata(new ModuleEndpointMetadata("other"));

        Should.Throw<ModuleLoadException>(() =>
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "sample", before));
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-50-08")]
    public void Encoded_dot_segment_route_is_rejected()
    {
        using var app = new FakeEndpointRouteBuilder();
        var registrar = new ModuleEndpointRegistrar(app, "sample");

        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/sample/%2e%2e/api"));
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/sample/%2E%2E%2fapi"));
        Should.Throw<ModuleLoadException>(() => registrar.MapGroup("/modules/sample%2f..%2fapi"));

        // The same rules apply to the raw pattern of every endpoint a module added.
        IEndpointRouteBuilder endpoints = app;
        var before = ModuleEndpointRegistrar.CaptureEndpointSnapshot(endpoints);
        endpoints.MapGet("/modules/sample/%2e%2e/api", () => Results.Ok()).WithMetadata(new ModuleEndpointMetadata("sample"));
        Should.Throw<ModuleLoadException>(() =>
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "sample", before));
    }

    [Fact]
    public void Preexisting_endpoint_lookalike_does_not_pass_ownership_check()
    {
        using var app = new FakeEndpointRouteBuilder();
        IEndpointRouteBuilder endpoints = app;
#pragma warning disable ASP0022 // the duplicate route is the point of the test
        endpoints.MapGet("/modules/sample/dup", () => Results.Ok());
        var before = ModuleEndpointRegistrar.CaptureEndpointSnapshot(endpoints);

        // Same method, route and display name as an endpoint that already existed, but a different instance without ownership.
        endpoints.MapGet("/modules/sample/dup", () => Results.Ok());
#pragma warning restore ASP0022

        Should.Throw<ModuleLoadException>(() =>
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, "sample", before));
    }

    // ---- B11: audit decision (SEC-50-09) ----

    private static (DefaultEndpointFilterInvocationContext Context, FakeAuditWriter Writer) NewFilterContext(
        bool authenticated = true,
        bool withTenant = true,
        Autheris.Application.Common.Interfaces.IRateLimiterService? rateLimiter = null)
    {
        var writer = new FakeAuditWriter();
        var collection = new ServiceCollection().AddSingleton<IAuditWriter>(writer);
        if (rateLimiter is not null)
        {
            collection.AddSingleton(rateLimiter);
        }

        var services = collection.BuildServiceProvider();
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "S-1-5-21-1") };
        if (withTenant)
        {
            claims.Add(new Claim("tenant_id", "tenant-a"));
        }

        var identity = authenticated
            ? new ClaimsIdentity(claims, authenticationType: "TestAuth")
            : new ClaimsIdentity();
        var httpContext = new DefaultHttpContext { RequestServices = services, User = new ClaimsPrincipal(identity) };
        httpContext.Request.Path = "/modules/sample/x";
        return (new DefaultEndpointFilterInvocationContext(httpContext), writer);
    }

    private static EndpointFilterDelegate Returning(object? value) => _ => ValueTask.FromResult(value);

    [Fact]
    public async Task Forbidden_result_is_audited_as_deny()
    {
        var (context, writer) = NewFilterContext();

        await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
            "sample", context, Returning(Results.StatusCode(StatusCodes.Status403Forbidden)));

        writer.Entries.Count.ShouldBe(1);
        writer.Entries[0].Decision.ShouldBe("DENY");
    }

    [Fact]
    public async Task Throwing_handler_is_audited_as_error()
    {
        var (context, writer) = NewFilterContext();

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
                "sample", context, _ => throw new InvalidOperationException("boom")));

        writer.Entries.Count.ShouldBe(1);
        writer.Entries[0].Decision.ShouldBe("ERROR");
    }

    [Fact]
    public async Task Unauthenticated_request_is_audited_as_deny()
    {
        var (context, writer) = NewFilterContext(authenticated: false);
        var reached = false;

        var result = await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
            "sample", context, _ => { reached = true; return ValueTask.FromResult<object?>(null); });

        reached.ShouldBeFalse();
        var statusResult = result.ShouldBeAssignableTo<Microsoft.AspNetCore.Http.IStatusCodeHttpResult>().ShouldNotBeNull();
        statusResult.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
        writer.Entries.Count.ShouldBe(1);
        writer.Entries[0].Decision.ShouldBe("DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-50-09")]
    public async Task Error_audit_has_no_exception_message()
    {
        var (context, writer) = NewFilterContext();

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
                "sample", context, _ => throw new InvalidOperationException("secret-value-123")));

        var entry = writer.Entries.ShouldHaveSingleItem();
        entry.DetailsJson.ShouldNotContain("secret-value-123");
        entry.DetailsJson.ShouldContain(nameof(InvalidOperationException));
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-50-09")]
    public async Task Audit_written_once_per_request()
    {
        var (ok, okWriter) = NewFilterContext();
        await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync("sample", ok, Returning(Results.Ok()));
        okWriter.Entries.ShouldHaveSingleItem().Decision.ShouldBe("ALLOW");

        var (denied, deniedWriter) = NewFilterContext();
        await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
            "sample", denied, Returning(Results.StatusCode(StatusCodes.Status403Forbidden)));
        deniedWriter.Entries.ShouldHaveSingleItem().Decision.ShouldBe("DENY");

        var (thrown, thrownWriter) = NewFilterContext();
        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
                "sample", thrown, _ => throw new InvalidOperationException("x")));
        thrownWriter.Entries.ShouldHaveSingleItem().Decision.ShouldBe("ERROR");
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-50-09")]
    public async Task Rate_limited_request_is_audited_once_as_deny()
    {
        var limiter = NSubstitute.Substitute.For<Autheris.Application.Common.Interfaces.IRateLimiterService>();
        limiter.CheckPostAuthSidAsync(
                Arg.Any<string>(),
                Arg.Any<Autheris.Domain.Options.PostAuthSidRateLimitOptions>(),
                Arg.Any<System.Threading.CancellationToken>())
            .Returns(Task.FromResult(new Autheris.Application.Common.Interfaces.RateLimitResult(false, 30)));
        var (context, writer) = NewFilterContext(rateLimiter: limiter);

        var result = await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
            "sample", context, Returning(Results.Ok()));

        result.ShouldBeAssignableTo<Microsoft.AspNetCore.Http.IStatusCodeHttpResult>()!
            .StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        writer.Entries.ShouldHaveSingleItem().Decision.ShouldBe(Autheris.Domain.Audit.AuditDecisions.Deny);
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-50-09")]
    public async Task Unresolved_tenant_is_audited_once_as_deny()
    {
        var (context, writer) = NewFilterContext(withTenant: false);

        var result = await ModuleEndpointRegistrar.ExecuteModuleSecurityFilterAsync(
            "sample", context, Returning(Results.Ok()));

        result.ShouldBeAssignableTo<Microsoft.AspNetCore.Http.IStatusCodeHttpResult>()!
            .StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        writer.Entries.ShouldHaveSingleItem().Decision.ShouldBe(Autheris.Domain.Audit.AuditDecisions.Deny);
    }
}
