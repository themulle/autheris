namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class UsageTariffSecurityTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateOnly Today = new(2026, 11, 15);
    private static readonly DateOnly Tomorrow = Today.AddDays(1);
    private static readonly System.Text.Json.JsonSerializerOptions WebJson = new(System.Text.Json.JsonSerializerDefaults.Web);

    [Fact]
    public async Task Non_canonical_gateway_admin_cannot_add_wildcard_tariff()
    {
        var harness = new TariffHarness();
        var ctxSource = harness.CreateHttpContext("GatewayAdmin", authenticationType: "ForwardAuth");
        var resSource = await UsageEndpoints.HandleAddTariffVersionAsync(
            "*",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Tomorrow,
                BasePerQuery: 0.5m,
                UnitLabel: "credits",
                Reason: "attempt wildcard source"),
            ctxSource,
            harness.Service);
        (await ExecuteAsync(resSource, ctxSource)).Status.ShouldBe(StatusCodes.Status403Forbidden);

        var ctxScope = harness.CreateHttpContext("GatewayAdmin", authenticationType: "ForwardAuth");
        var resScope = await UsageEndpoints.HandleAddTariffVersionAsync(
            "pg-main",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Tomorrow,
                BasePerQuery: 0.5m,
                UnitLabel: "credits",
                Reason: "attempt global scope"),
            ctxScope,
            harness.Service,
            scope: "global");
        (await ExecuteAsync(resScope, ctxScope)).Status.ShouldBe(StatusCodes.Status403Forbidden);

        harness.Repo.Versions.ShouldBeEmpty();
        harness.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Consumer_gets_403_on_tariff_routes()
    {
        var services = new ServiceCollection()
            .AddLogging()
            .AddAuthorization(options => options.AddGatewayAuthorizationPolicies())
            .BuildServiceProvider();
        var builder = new RecordingRouteBuilder(services);
        UsageEndpoints.MapUsageEndpoints(builder);

        var endpoints = builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();
        AssertPolicy(endpoints, "/api/v1/usage/tariffs", "GET", GatewayPolicies.UsageAdmin);
        AssertPolicy(endpoints, "/api/v1/usage/tariffs/{dataSource}/versions", "GET", GatewayPolicies.UsageAdmin);
        AssertPolicy(endpoints, "/api/v1/usage/tariffs/{dataSource}/versions", "POST", GatewayPolicies.UsageAdmin);

        var authService = services.GetRequiredService<IAuthorizationService>();
        var consumer = TariffHarness.BuildPrincipal("Consumer", "S-1-5-21-CONSUMER");
        (await authService.AuthorizeAsync(consumer, null, GatewayPolicies.UsageAdmin)).Succeeded.ShouldBeFalse();
        GatewayPolicies.HasAnyRole(consumer, GatewayPolicies.UsageAdminRoles).ShouldBeFalse();
    }

    [Fact]
    public void Put_and_delete_tariff_return_405()
    {
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        var builder = new RecordingRouteBuilder(services);
        UsageEndpoints.MapUsageEndpoints(builder);

        var endpoints = builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();
        var tariffEndpoints = endpoints
            .Where(e => string.Equals(e.RoutePattern.RawText, "/api/v1/usage/tariffs", StringComparison.Ordinal))
            .ToList();
        tariffEndpoints.SelectMany(e => e.Metadata.OfType<HttpMethodMetadata>().SelectMany(m => m.HttpMethods))
            .ShouldBe(["GET"], ignoreOrder: true);

        var versionEndpoints = endpoints
            .Where(e => string.Equals(e.RoutePattern.RawText, "/api/v1/usage/tariffs/{dataSource}/versions", StringComparison.Ordinal))
            .ToList();
        versionEndpoints.SelectMany(e => e.Metadata.OfType<HttpMethodMetadata>().SelectMany(m => m.HttpMethods))
            .ShouldBe(["GET", "POST"], ignoreOrder: true);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("global")]
    public async Task Retroactive_tariff_rejected_with_and_without_scope(string? scope)
    {
        var harness = new TariffHarness();

        var ctxToday = harness.CreateHttpContext("GatewayAdmin");
        ctxToday.Request.Headers.IfNoneMatch = "*";
        var todayRes = await UsageEndpoints.HandleAddTariffVersionAsync(
            "pg-main",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Today,
                BasePerQuery: 1.0m,
                UnitLabel: "credits",
                Reason: "retroactive today"),
            ctxToday,
            harness.Service,
            scope: scope);
        (await ExecuteAsync(todayRes, ctxToday)).Status.ShouldBe(StatusCodes.Status400BadRequest);

        var ctxPast = harness.CreateHttpContext("GatewayAdmin");
        ctxPast.Request.Headers.IfNoneMatch = "*";
        var pastRes = await UsageEndpoints.HandleAddTariffVersionAsync(
            "pg-main",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Today.AddDays(-5),
                BasePerQuery: 1.0m,
                UnitLabel: "credits",
                Reason: "retroactive past"),
            ctxPast,
            harness.Service,
            scope: scope);
        (await ExecuteAsync(pastRes, ctxPast)).Status.ShouldBe(StatusCodes.Status400BadRequest);

        harness.Repo.Versions.ShouldBeEmpty();
        harness.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Tariff_change_audited_and_fails_closed_503_without_audit()
    {
        var harness = new TariffHarness();

        // Fail audit store -> 503 USAGE_AUDIT_UNAVAILABLE, no repository write.
        harness.Audit.ShouldFail = true;
        var ctxFail = harness.CreateHttpContext("GatewayAdmin");
        ctxFail.Request.Headers.IfNoneMatch = "*";
        var failRes = await UsageEndpoints.HandleAddTariffVersionAsync(
            "pg-main",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Tomorrow,
                BasePerQuery: 0.5m,
                UnitLabel: "credits",
                Reason: "audit outage test"),
            ctxFail,
            harness.Service);
        var (failStatus, failBody) = await ExecuteAsync(failRes, ctxFail);
        failStatus.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        failBody.ShouldContain(ApiErrorCodes.UsageAuditUnavailable);
        harness.Repo.Versions.ShouldBeEmpty();

        // Restore audit store -> 201 Created, UsageTariffVersionAdded audited before write.
        harness.Audit.ShouldFail = false;
        var ctxOk = harness.CreateHttpContext("GatewayAdmin");
        ctxOk.Request.Headers.IfNoneMatch = "*";
        var okRes = await UsageEndpoints.HandleAddTariffVersionAsync(
            "pg-main",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Tomorrow,
                BasePerQuery: 0.5m,
                UnitLabel: "credits",
                Reason: "approved tariff"),
            ctxOk,
            harness.Service);
        (await ExecuteAsync(okRes, ctxOk)).Status.ShouldBe(StatusCodes.Status201Created);
        harness.Repo.Versions.Count.ShouldBe(1);
        harness.Audit.Entries.Count.ShouldBe(1);
        harness.Audit.Entries[0].EventType.ShouldBe(AuditEventTypes.UsageTariffVersionAdded);
        harness.Audit.Entries[0].DetailsJson.ShouldContain("\"oldVersion\":0");
        harness.Audit.Entries[0].DetailsJson.ShouldContain("\"newVersion\":1");
        harness.Audit.Entries[0].DetailsJson.ShouldContain("approved tariff");
    }

    [Fact]
    public async Task Gateway_admin_can_add_wildcard_tariff()
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin");
        ctx.Request.Headers.IfNoneMatch = "*";

        var res = await UsageEndpoints.HandleAddTariffVersionAsync(
            "*",
            new UsageEndpoints.CreateTariffVersionHttpRequest(
                ValidFrom: Tomorrow,
                BasePerQuery: 0.1m,
                UnitLabel: "credits",
                Reason: "domain default"),
            ctx,
            harness.Service,
            scope: "global");

        (await ExecuteAsync(res, ctx)).Status.ShouldBe(StatusCodes.Status201Created);
        harness.Repo.Versions.ShouldContain(v => v.DataSource == "*" && v.Version == 1);
    }

    private static UsageEndpoints.CreateTariffVersionHttpRequest NewVersion(string reason = "scope test") =>
        new(ValidFrom: Tomorrow, BasePerQuery: 0.5m, UnitLabel: "credits", Reason: reason);

    private static async Task<IResult> CallRouteAsync(int route, TariffHarness harness, HttpContext ctx, string? scope, string at = "", UsageEndpoints.CreateTariffVersionHttpRequest? body = null, bool nullBody = false) =>
        route switch
        {
            0 => await UsageEndpoints.HandleGetTariffsAsync(ctx, harness.Service, at: at.Length == 0 ? null : at, scope: scope),
            1 => await UsageEndpoints.HandleGetTariffVersionsAsync("pg-main", ctx, harness.Service, scope),
            _ => await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", nullBody ? null : body ?? NewVersion(), ctx, harness.Service, scope),
        };

    [Theory]
    [InlineData("global", 0)]
    [InlineData("global", 1)]
    [InlineData("global", 2)]
    [InlineData("Global", 0)]
    [InlineData("Global", 1)]
    [InlineData("Global", 2)]
    public async Task Scope_global_by_non_gateway_admin_returns_403_on_all_tariff_routes(string scope, int route)
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GovernanceAdmin");

        var (status, body) = await ExecuteAsync(await CallRouteAsync(route, harness, ctx, scope), ctx);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.ShouldContain(ApiErrorCodes.AccessDenied);
        body.ShouldContain("Only a GatewayAdmin may use the global tariff scope.");
        harness.Repo.Versions.ShouldBeEmpty();
        harness.Audit.Entries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("Global", 0)]
    [InlineData("Global", 1)]
    [InlineData("Global", 2)]
    [InlineData("", 0)]
    [InlineData("", 1)]
    [InlineData("", 2)]
    [InlineData("platform", 0)]
    [InlineData("platform", 1)]
    [InlineData("platform", 2)]
    [InlineData("*", 0)]
    [InlineData("*", 1)]
    [InlineData("*", 2)]
    [InlineData("global,x", 0)]
    [InlineData("global,x", 1)]
    [InlineData("global,x", 2)]
    public async Task Scope_other_than_exact_global_returns_400_for_gateway_admin(string scope, int route)
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin");

        var (status, body) = await ExecuteAsync(await CallRouteAsync(route, harness, ctx, scope), ctx);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("Supported scope: global.");
        harness.Repo.Versions.ShouldBeEmpty();
        harness.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Scope_check_runs_before_at_and_body_validation()
    {
        var harness = new TariffHarness();

        var ctxAt = harness.CreateHttpContext("GovernanceAdmin");
        (await ExecuteAsync(await CallRouteAsync(0, harness, ctxAt, "global", at: "bad"), ctxAt)).Status.ShouldBe(StatusCodes.Status403Forbidden);

        var ctxBody = harness.CreateHttpContext("GovernanceAdmin");
        (await ExecuteAsync(await CallRouteAsync(2, harness, ctxBody, "global", nullBody: true), ctxBody)).Status.ShouldBe(StatusCodes.Status403Forbidden);

        var ctxAdmin = harness.CreateHttpContext("GatewayAdmin");
        (await ExecuteAsync(await CallRouteAsync(0, harness, ctxAdmin, "Global", at: "bad"), ctxAdmin)).Status.ShouldBe(StatusCodes.Status400BadRequest);

        var ctxAdminBody = harness.CreateHttpContext("GatewayAdmin");
        (await ExecuteAsync(await CallRouteAsync(2, harness, ctxAdminBody, "Global", nullBody: true), ctxAdminBody)).Status.ShouldBe(StatusCodes.Status400BadRequest);
        harness.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Gateway_admin_scope_global_reads_the_single_tariff_bucket()
    {
        var harness = new TariffHarness();
        harness.Repo.Versions.Add(Seed("*"));
        harness.Repo.Versions.Add(Seed("pg-main"));

        var ctx = harness.CreateHttpContext("GatewayAdmin");
        var (status, body) = await ExecuteAsync(await CallRouteAsync(0, harness, ctx, "global"), ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain("\"dataSource\":\"*\"");
        body.ShouldContain("\"dataSource\":\"pg-main\"");

        var ctxVersions = harness.CreateHttpContext("GatewayAdmin");
        var res = await UsageEndpoints.HandleGetTariffVersionsAsync("*", ctxVersions, harness.Service, "global");
        (await ExecuteAsync(res, ctxVersions)).Status.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task Scope_global_post_ignores_a_stray_tenant_member()
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin");
        ctx.Request.Headers.IfNoneMatch = "*";
        var json = System.Text.Json.JsonSerializer.Deserialize<UsageEndpoints.CreateTariffVersionHttpRequest>(
            "{\"validFrom\":\"2026-11-16\",\"basePerQuery\":0.5,\"reason\":\"x\",\"tenantId\":\"tenant-z\"}",
            WebJson);

        var res = await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", json, ctx, harness.Service, "global");

        (await ExecuteAsync(res, ctx)).Status.ShouldBe(StatusCodes.Status201Created);
        harness.Repo.Versions.ShouldHaveSingleItem().DataSource.ShouldBe("pg-main");
    }

    [Fact]
    public async Task Gateway_admin_without_scope_writes_and_reads_versions()
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin");
        ctx.Request.Headers.IfNoneMatch = "*";

        (await ExecuteAsync(await CallRouteAsync(2, harness, ctx, null), ctx)).Status.ShouldBe(StatusCodes.Status201Created);

        var ctxVersions = harness.CreateHttpContext("GatewayAdmin");
        var (status, body) = await ExecuteAsync(await CallRouteAsync(1, harness, ctxVersions, null), ctxVersions);
        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain("\"dataSource\":\"pg-main\"");
    }

    [Fact]
    public async Task Non_gateway_admin_cannot_add_wildcard_data_source_tariff()
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GovernanceAdmin");

        var res = await UsageEndpoints.HandleAddTariffVersionAsync("*", NewVersion(), ctx, harness.Service);

        var (status, body) = await ExecuteAsync(res, ctx);
        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.ShouldContain(ApiErrorCodes.AccessDenied);
        body.ShouldContain("Only a GatewayAdmin may add wildcard data source tariff versions.");
        harness.Repo.Versions.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task Non_canonical_gateway_admin_role_with_scope_global_returns_403(int route)
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin", authenticationType: "ForwardAuth");

        var (status, _) = await ExecuteAsync(await CallRouteAsync(route, harness, ctx, "global"), ctx);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        harness.Repo.Versions.ShouldBeEmpty();
        harness.Repo.CallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Tariff_stale_if_match_returns_412_without_write()
    {
        var harness = new TariffHarness();
        harness.Repo.Versions.Add(Seed("pg-main"));
        harness.Repo.Versions.Add(Seed("*") with { Version = 9 });

        var read = harness.CreateHttpContext("GatewayAdmin");
        await ExecuteAsync(await UsageEndpoints.HandleGetTariffVersionsAsync("pg-main", read, harness.Service), read);
        read.Response.Headers.ETag.ToString().ShouldBe("\"1\"", "the tag is the data source's own latest version, never the wildcard default's");

        var stale = harness.CreateHttpContext("GatewayAdmin");
        stale.Request.Headers.IfMatch = "\"9\"";
        var (status, body) = await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), stale, harness.Service), stale);

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        body.ShouldContain("PRECONDITION_FAILED");
        harness.Repo.Versions.Count.ShouldBe(2);
        harness.Audit.Entries.ShouldBeEmpty();

        var current = harness.CreateHttpContext("GatewayAdmin");
        current.Request.Headers.IfMatch = read.Response.Headers.ETag.ToString();
        (await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), current, harness.Service), current))
            .Status.ShouldBe(StatusCodes.Status201Created);
        current.Response.Headers.ETag.ToString().ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Tariff_added_after_read_returns_412_without_write()
    {
        var harness = new TariffHarness();
        harness.Repo.Versions.Add(Seed("pg-main"));

        // A concurrent writer appends version 2 after the service judged If-Match "1" and before the store appends.
        harness.Repo.BeforeAppend = () =>
        {
            harness.Repo.BeforeAppend = null;
            harness.Repo.Versions.Add(Seed("pg-main") with { Version = 2 });
        };
        var ctx = harness.CreateHttpContext("GatewayAdmin");
        ctx.Request.Headers.IfMatch = "\"1\"";
        var (status, body) = await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), ctx, harness.Service), ctx);

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        body.ShouldContain("PRECONDITION_FAILED");
        harness.Repo.Versions.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Tariff_without_precondition_returns_428_and_if_none_match_adds_the_first_version()
    {
        var harness = new TariffHarness();
        var missing = harness.CreateHttpContext("GatewayAdmin");
        var (status, body) = await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), missing, harness.Service), missing);

        status.ShouldBe(StatusCodes.Status428PreconditionRequired);
        body.ShouldContain("PRECONDITION_REQUIRED");
        harness.Repo.Versions.ShouldBeEmpty();

        var create = harness.CreateHttpContext("GatewayAdmin");
        create.Request.Headers.IfNoneMatch = "*";
        (await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), create, harness.Service), create))
            .Status.ShouldBe(StatusCodes.Status201Created);

        var again = harness.CreateHttpContext("GatewayAdmin");
        again.Request.Headers.IfNoneMatch = "*";
        (await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), again, harness.Service), again))
            .Status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        harness.Repo.Versions.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Tariff_star_on_missing_version_list_returns_412_and_creates_nothing()
    {
        var harness = new TariffHarness();
        var ctx = harness.CreateHttpContext("GatewayAdmin");
        ctx.Request.Headers.IfMatch = "*";

        var (status, _) = await ExecuteAsync(await UsageEndpoints.HandleAddTariffVersionAsync("pg-main", NewVersion(), ctx, harness.Service), ctx);

        status.ShouldBe(StatusCodes.Status412PreconditionFailed);
        harness.Repo.Versions.ShouldBeEmpty();
    }

    private static UsageTariffVersion Seed(string dataSource) =>
        new(dataSource, 1, Today.AddDays(-30), null, 0.1m, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "seed", Now, "seed");

    // Helper types placed after all [Fact]/[Theory] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private static async Task<(int Status, string Body)> ExecuteAsync(IResult result, HttpContext httpContext)
    {
        await result.ExecuteAsync(httpContext);
        httpContext.Response.Body.Position = 0;
        using var reader = new StreamReader(httpContext.Response.Body);
        return (httpContext.Response.StatusCode, await reader.ReadToEndAsync());
    }

    private static void AssertPolicy(List<RouteEndpoint> endpoints, string pattern, string method, string expectedPolicy)
    {
        var endpoint = endpoints.FirstOrDefault(e =>
            string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal) &&
            e.Metadata.OfType<HttpMethodMetadata>().Any(m => m.HttpMethods.Contains(method, StringComparer.OrdinalIgnoreCase)));
        endpoint.ShouldNotBeNull($"Expected {method} {pattern} to be mapped.");
        endpoint!.Metadata.GetOrderedMetadata<IAuthorizeData>()
            .Select(a => a.Policy)
            .ShouldContain(expectedPolicy);
        var ingress = endpoint.Metadata.GetMetadata<IngressTransportMetadata>();
        ingress.ShouldNotBeNull();
        ingress!.Transport.ShouldBe(DataSourceTransportFlags.Rest);
    }

    private sealed class TariffHarness
    {
        public InMemorySecurityTariffRepo Repo { get; } = new();
        public ToggleableAuditWriter Audit { get; } = new();
        public FakeTimeProvider Clock { get; } = new(Now);
        public IUsageTariffService Service { get; }
        public IServiceProvider RequestServices { get; }

        public TariffHarness()
        {
            Service = new UsageTariffService(
                Repo,
                Audit,
                Options.Create(new UsageAccountingOptions()),
                NullLogger<UsageTariffService>.Instance,
                Clock,
                ds => ds == "pg-main");

            RequestServices = new ServiceCollection()
                .AddLogging()
                .AddSingleton<TimeProvider>(Clock)
                .BuildServiceProvider();
        }

        public static ClaimsPrincipal BuildPrincipal(string role, string sid, string authenticationType = "Test")
        {
            var claims = new List<Claim>
            {
                new(ClaimTypes.PrimarySid, sid),
                new("sub", sid),
                new(ClaimTypes.Role, role)
            };

            return new ClaimsPrincipal(new ClaimsIdentity(claims, authenticationType));
        }

        public DefaultHttpContext CreateHttpContext(string role, string sid = "S-1-5-21-TEST-ADMIN", string authenticationType = "Test")
        {
            var context = new DefaultHttpContext
            {
                RequestServices = RequestServices,
                User = BuildPrincipal(role, sid, authenticationType)
            };
            context.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(context);
            context.Response.Body = new MemoryStream();
            return context;
        }
    }

    private sealed class RecordingRouteBuilder(IServiceProvider serviceProvider) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = serviceProvider;
        public ICollection<EndpointDataSource> DataSources { get; } = [];
        public IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
    }

    private sealed class InMemorySecurityTariffRepo : IUsageRepository
    {
        public List<UsageTariffVersion> Versions { get; } = [];
        public int CallCount { get; private set; }

        public Task<IReadOnlyList<UsageTariffVersion>> GetTariffsAsync(DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default)
        {
            CallCount++;
            var result = Versions
                .Where(v => v.ValidFrom <= toUtc
                            && (!v.ValidUntil.HasValue || v.ValidUntil.Value > fromUtc))
                .ToList();
            return Task.FromResult<IReadOnlyList<UsageTariffVersion>>(result);
        }

        /// <summary>Runs before the store compares the latest version: a test can append a version here to simulate a concurrent writer.</summary>
        public Action? BeforeAppend { get; set; }

        public Task<UsageTariffVersion> AddTariffVersionAsync(UsageTariffVersion tariff, int? expectedLatestVersion, CancellationToken ct = default)
        {
            BeforeAppend?.Invoke();
            var latest = Versions.Where(v => string.Equals(v.DataSource, tariff.DataSource, StringComparison.OrdinalIgnoreCase))
                .Select(v => v.Version).DefaultIfEmpty(0).Max();
            if (expectedLatestVersion is { } expected && latest != expected)
            {
                throw new Autheris.Application.Common.ResourcePreconditionFailedException();
            }

            CallCount++;
            int nextVer = Versions.Count + 1;
            var created = tariff with { Version = nextVer };
            Versions.Add(created);
            return Task.FromResult(created);
        }

        public Task AccumulateAsync(UsageGenerationSnapshot snapshot, CancellationToken ct = default) => Task.CompletedTask;
        public Task<UsageReportPage> QueryAsync(UsageReportQuery query, CancellationToken ct = default) => Task.FromResult(new UsageReportPage([], null));
        public Task<int> PurgeAsync(DateOnly cutoffExclusive, int batchSize = 10_000, CancellationToken ct = default) => Task.FromResult(0);
        public Task<int> EraseUserAsync(string userKey, CancellationToken ct = default) => Task.FromResult(0);
        public Task<UsageGrantRefRecord?> GetGrantRefAsync(string grantId, CancellationToken ct = default) => Task.FromResult<UsageGrantRefRecord?>(null);
        public Task<IReadOnlyList<ConsumerAppDailySummary>> QueryConsumerAppDailyAsync(TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ConsumerAppDailySummary>>([]);
        public Task<IReadOnlyDictionary<string, int>> QueryDistinctActorCountsAsync(TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) => Task.FromResult<IReadOnlyDictionary<string, int>>(new Dictionary<string, int>());
        public Task<UsageQuotaTenantSnapshot> GetQuotaSnapshotAsync(DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) => Task.FromResult(UsageQuotaTenantSnapshot.Empty);
    }

    private sealed class ToggleableAuditWriter : IAuditWriter
    {
        public bool ShouldFail { get; set; }
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (ShouldFail)
            {
                throw new AuditUnavailableException("Audit pipeline unavailable in test.");
            }

            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }
}
