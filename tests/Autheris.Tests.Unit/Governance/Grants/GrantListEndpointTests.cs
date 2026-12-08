namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Paging;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The REST grant list endpoint: query validation, cursor binding, tenant resolution and the audit description.</summary>
public sealed class GrantListEndpointTests
{
    private static readonly ListCursorCodec Codec = new(
        Microsoft.Extensions.Options.Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "grant-list-endpoint-cursor-test-key-0123456789" } },
        }),
        new TestHostEnvironment("Production"));

    private static readonly ServiceProvider Services = new ServiceCollection()
        .AddLogging()
        .AddSingleton<IListCursorCodec>(Codec)
        .BuildServiceProvider();

    private static Consent Grant(int n, string? sid = null) => new()
    {
        Id = new Guid(n, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]),
        TenantId = GrantListHarness.TenantA,
        TableIdentifier = GrantListHarness.Orders,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid ?? "user:alice"),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(5)
    };

    private static GrantListHarness Harness(int grants = 2, bool morePages = false)
    {
        var h = new GrantListHarness();
        var all = Enumerable.Range(1, grants).Select(static i => Grant(i)).ToList();
        h.Consents.GetConsentPageAsync(Arg.Any<ConsentPageQuery>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            h.Queries.Add(call.Arg<ConsentPageQuery>());
            return Task.FromResult(new ConsentPage(all, morePages ? all[^1].Id : null));
        });
        return h;
    }

    private static DefaultHttpContext Ctx(SecurityPrincipalContext security, params (string Name, string Value)[] query)
    {
        var ctx = new DefaultHttpContext { RequestServices = Services, User = security.Principal! };
        ctx.Items[SecurityPrincipalContext.ItemKey] = security;
        ctx.Request.Query = new QueryCollection(query
            .GroupBy(static q => q.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(static g => g.Key, static g => new StringValues(g.Select(static q => q.Value).ToArray())));
        ctx.Response.Body = new MemoryStream();
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    private static async Task<(int Status, string Body, DefaultHttpContext Context)> CallAsync(GrantListHarness h, DefaultHttpContext ctx)
    {
        var result = await GrantListEndpoints.ListAsync(ctx, h.Service, h.Consents);
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync(), ctx);
    }

    private static Task<(int Status, string Body, DefaultHttpContext Context)> CallAsync(GrantListHarness h, SecurityPrincipalContext security, params (string, string)[] query) =>
        CallAsync(h, Ctx(security, query));

    private static (string, string)[] Pairs(string name, string first, string? second) =>
        second is null ? [(name, first)] : [(name, first), (name, second)];

    private static string? NextCursor(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("nextCursor").GetString();
    }

    private static string WithoutRequestIdentity(string body) =>
        System.Text.RegularExpressions.Regex.Replace(body, "\"(correlationId|traceId|instance)\":\"[^\"]*\"", "\"$1\":\"x\"");

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("table", "sales.dbo.orders", null)]
    [InlineData("datasetId", "sales.dbo.orders", null)]
    [InlineData("grantee", "user:bob", null)]
    [InlineData("granteeType", "User", null)]
    [InlineData("kind", "data", null)]
    [InlineData("includeInactive", "true", null)]
    [InlineData("includeGroups", "true", null)]
    [InlineData("domain", "sales", null)]
    [InlineData("pageSize", "10", null)]
    [InlineData("offset", "10", null)]
    [InlineData("TABLE", "sales.dbo.orders", null)]
    [InlineData("table", "a", "b")]
    [InlineData("grantee", "user:a", "user:b")]
    public async Task Retired_parameter_returns_400(string name, string first, string? second)
    {
        var h = Harness();

        var (status, body, _) = await CallAsync(h, GrantListHarness.Context(), Pairs(name, first, second));

        status.ShouldBe(400);
        if (first.Length > 3)
        {
            body.ShouldNotContain(first);
        }

        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Theory]
    [InlineData("objectId", "not-a-table", null)]
    [InlineData("objectId", "", null)]
    [InlineData("objectId", "a.b.c", "a.b.d")]
    [InlineData("granteeRef.type", "ROLE", null)]
    [InlineData("granteeRef.type", "7", null)]
    [InlineData("domainId", "not-a-guid", null)]
    [InlineData("grantKind", "CATALOG", null)]
    [InlineData("grantKind", "bogus", null)]
    [InlineData("state", "nope", null)]
    [InlineData("state", "ACTIVE", "ALL")]
    [InlineData("mine", "maybe", null)]
    [InlineData("clamped", "1", null)]
    [InlineData("granteeRef.id", "user:a\u0001b", null)]
    public async Task Malformed_value_returns_400(string name, string first, string? second)
    {
        var h = Harness();

        var (status, _, _) = await CallAsync(h, GrantListHarness.Context(), Pairs(name, first, second));

        status.ShouldBe(400);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task Overlong_granteeRef_id_returns_400()
    {
        var h = Harness();

        (await CallAsync(h, GrantListHarness.Context(), ("granteeRef.id", new string('a', 257)))).Status.ShouldBe(400);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task ObjectId_with_domainId_returns_400()
    {
        var h = Harness();

        var (status, _, _) = await CallAsync(h, GrantListHarness.Context(), ("objectId", "sales.dbo.orders"), ("domainId", Guid.NewGuid().ToString()));

        status.ShouldBe(400);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task Mine_with_grantee_returns_400()
    {
        var h = Harness();

        var (status, _, _) = await CallAsync(h, GrantListHarness.Context(), ("mine", "true"), ("granteeRef.id", "user:alice"));

        status.ShouldBe(400);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("201")]
    [InlineData("abc")]
    [InlineData("")]
    public async Task Limit_zero_or_above_max_returns_400(string limit)
    {
        var h = Harness();

        (await CallAsync(h, GrantListHarness.Context(), ("limit", limit))).Status.ShouldBe(400);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
        (await CallAsync(Harness(), GrantListHarness.Context(), ("limit", "200"))).Status.ShouldBe(200);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Tampered_cursor_returns_400()
    {
        var h = Harness(morePages: true);
        var security = GrantListHarness.Context();
        var cursor = NextCursor((await CallAsync(h, security, ("limit", "1"))).Body)!;
        h.Queries.Clear();

        var flipped = cursor[..^1] + (cursor[^1] == 'A' ? 'B' : 'A');
        foreach (var bad in new[] { flipped, cursor[..(cursor.Length / 2)], "garbage", cursor + "x" })
        {
            (await CallAsync(h, security, ("limit", "1"), ("cursor", bad))).Status.ShouldBe(400, bad);
        }

        // A validly signed cursor whose position is not a consent id is refused as well.
        var withBinding = Ctx(security, ("limit", "1"));
        withBinding.TryCreateBinding("grants.list:" + GrantListView.Self, out var binding, out _).ShouldBeTrue();
        var foreignPosition = Codec.Encode("not-a-guid", binding);
        (await CallAsync(h, security, ("limit", "1"), ("cursor", foreignPosition))).Status.ShouldBe(400);
        h.Queries.ShouldBeEmpty();

        (await CallAsync(h, security, ("limit", "1"), ("cursor", cursor))).Status.ShouldBe(200);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_from_other_caller_tenant_filter_or_view_returns_400()
    {
        var h = Harness(morePages: true);
        var alice = GrantListHarness.Context();
        var cursor = NextCursor((await CallAsync(h, alice, ("limit", "1"))).Body)!;

        (await CallAsync(h, alice, ("limit", "1"), ("cursor", cursor))).Status.ShouldBe(200);
        (await CallAsync(h, GrantListHarness.Context("user:bob"), ("limit", "1"), ("cursor", cursor))).Status.ShouldBe(400);
        (await CallAsync(h, alice with { TenantId = new TenantId("tenant-b") }, ("limit", "1"), ("cursor", cursor))).Status.ShouldBe(400);
        (await CallAsync(h, alice, ("limit", "1"), ("state", "ALL"), ("cursor", cursor))).Status.ShouldBe(400);
        (await CallAsync(h, alice, ("limit", "1"), ("mine", "true"), ("cursor", cursor))).Status.ShouldBe(400);
        (await CallAsync(h, GrantListHarness.Context(role: "GovernanceAdmin"), ("limit", "1"), ("cursor", cursor))).Status.ShouldBe(400);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_after_role_change_returns_400()
    {
        var h = Harness(morePages: true);
        var asUser = GrantListHarness.Context();
        var asAdmin = GrantListHarness.Context(role: "GovernanceAdmin");
        var userCursor = NextCursor((await CallAsync(h, asUser, ("limit", "1"))).Body)!;
        var adminCursor = NextCursor((await CallAsync(h, asAdmin, ("limit", "1"))).Body)!;

        (await CallAsync(h, asAdmin, ("limit", "1"), ("cursor", userCursor))).Status.ShouldBe(400);
        (await CallAsync(h, asUser, ("limit", "1"), ("cursor", adminCursor))).Status.ShouldBe(400);
        (await CallAsync(h, asAdmin, ("limit", "1"), ("cursor", adminCursor))).Status.ShouldBe(200);
    }

    [Fact]
    public async Task Last_page_has_null_nextCursor()
    {
        var h = Harness(grants: 2, morePages: false);

        var (status, body, _) = await CallAsync(h, GrantListHarness.Context());

        status.ShouldBe(200);
        NextCursor(body).ShouldBeNull();
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("items").GetArrayLength().ShouldBe(2);
        doc.RootElement.TryGetProperty("totalCount", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Page_with_more_rows_carries_a_signed_cursor()
    {
        var h = Harness(grants: 3, morePages: true);

        var (_, body, _) = await CallAsync(h, GrantListHarness.Context(), ("limit", "3"));

        NextCursor(body).ShouldNotBeNull().ShouldStartWith("l1.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unresolved_tenant_returns_403()
    {
        var h = Harness();
        var security = GrantListHarness.Context() with { ResolvedTenant = null };

        var (status, _, _) = await CallAsync(h, security);

        status.ShouldBe(403);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Request_has_no_tenant_or_group_parameter_effect()
    {
        var h = Harness();
        var ctx = Ctx(
            GrantListHarness.Context(),
            ("tenant", "tenant-b"),
            ("tenantId", "tenant-b"),
            ("groups", "group:evil"),
            ("groupSids", "group:evil"),
            ("view", "Admin"));
        ctx.Request.Headers["X-Tenant-ID"] = "tenant-b";
        ctx.Request.Headers["X-Test-Group-Sids"] = "group:evil";

        var (status, _, _) = await CallAsync(h, ctx);

        status.ShouldBe(200);
        var query = h.Queries.ShouldHaveSingleItem();
        query.Tenant.ShouldBe(GrantListHarness.TenantA);
        query.Grantees.ShouldBe(["user:alice"]);
    }

    [Fact]
    public async Task Groups_truncated_is_reported_only_for_the_own_grants_set()
    {
        var groups = Enumerable.Range(0, 300).Select(static i => new Sid($"group:g{i:D4}")).ToList();
        var user = GrantListHarness.Context(groups: groups);
        var admin = GrantListHarness.Context(role: "GovernanceAdmin", groups: groups);

        using var own = JsonDocument.Parse((await CallAsync(Harness(), user)).Body);
        using var adminAll = JsonDocument.Parse((await CallAsync(Harness(), admin)).Body);
        using var adminMine = JsonDocument.Parse((await CallAsync(Harness(), admin, ("mine", "true"))).Body);

        own.RootElement.GetProperty("groupsTruncated").GetBoolean().ShouldBeTrue();
        adminAll.RootElement.TryGetProperty("groupsTruncated", out _).ShouldBeFalse();
        adminMine.RootElement.GetProperty("groupsTruncated").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Denied_calls_are_audited_as_AuthzGrantsList()
    {
        var h = Harness();
        var cases = new (string Name, (string, string)[] Query, int Status)[]
        {
            ("malformed", [("objectId", "not-a-table")], 400),
            ("retired", [("table", "sales.dbo.orders")], 400),
            ("missing object", [("objectId", GrantListHarness.Missing.ToString())], 404),
            ("foreign grantee", [("granteeRef.id", "user:bob")], 403),
        };

        foreach (var (name, query, status) in cases)
        {
            var result = await CallAsync(h, GrantListHarness.Context(), query);

            result.Status.ShouldBe(status, name);
            var audit = result.Context.Features.Get<AuditContext>()!;
            audit.Decision.ShouldBe("DENY", name);
            audit.EventType.ShouldBe(AuditEventTypes.AuthzGrantsList, name);
            audit.ReasonCode.ShouldNotBeNullOrWhiteSpace(name);
            audit.AdditionalDetails["outcome"].ShouldBe("DENIED");
            string.Join('|', audit.AdditionalDetails.Values.Select(static v => v?.ToString())).ShouldNotContain("user:bob");
        }

        var ok = await CallAsync(h, GrantListHarness.Context());
        var okAudit = ok.Context.Features.Get<AuditContext>()!;
        okAudit.Decision.ShouldBe("ALLOW");
        okAudit.Rows.ShouldBe(2);
        okAudit.AdditionalDetails["view"].ShouldBe("Self");
        okAudit.AdditionalDetails["outcome"].ShouldBe("OK");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Audit_description_names_filter_keys_but_never_values()
    {
        var h = Harness();

        var result = await CallAsync(h, GrantListHarness.Context(), ("state", "ALL"), ("granteeRef.id", "user:alice"));

        var details = result.Context.Features.Get<AuditContext>()!.AdditionalDetails;
        details["filterKeys"].ShouldBe("granteeRef.id,state");
        string.Join('|', details.Values.Select(static v => v?.ToString())).ShouldNotContain("user:alice");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Error_bodies_do_not_echo_filter_values()
    {
        var h = Harness();
        var secrets = new (string Name, string Value)[]
        {
            ("objectId", "zz-secret-object"),
            ("granteeRef.type", "secret-type"),
            ("domainId", "secret-domain"),
            ("grantKind", "secret-kind"),
            ("state", "secret-state"),
            ("mine", "secret-bool"),
            ("clamped", "secret-bool"),
            ("limit", "secret-limit"),
            ("cursor", "secret-cursor"),
            ("table", "secret-table"),
            ("granteeRef.id", "user:secret-grantee"),
            ("objectId", GrantListHarness.Missing.ToString()),
        };

        foreach (var (name, value) in secrets)
        {
            var (status, body, _) = await CallAsync(h, GrantListHarness.Context(), (name, value));

            status.ShouldBeOneOf(400, 403, 404);
            body.ShouldNotContain(value, Case.Insensitive, name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Missing_foreign_tenant_and_hidden_object_answer_with_one_body()
    {
        var bodies = new List<string>();
        foreach (var table in new[] { GrantListHarness.Missing, GrantListHarness.ForeignTenantTable, GrantListHarness.HiddenTable })
        {
            var (status, body, _) = await CallAsync(Harness(), GrantListHarness.Context(), ("objectId", table.ToString()));
            status.ShouldBe(404);
            bodies.Add(WithoutRequestIdentity(body));
        }

        bodies.Distinct().Count().ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Route_metadata_is_ConsentRead_and_AuthzGrantsList()
    {
        var services = new ServiceCollection().AddRouting().AddAuthorization();
        var routes = new TestRouteBuilder(new PermissiveProvider(services.BuildServiceProvider()));
        routes.MapGrantListEndpoints();

        var endpoint = routes.DataSources.SelectMany(static d => d.Endpoints).OfType<RouteEndpoint>().Single();

        endpoint.RoutePattern.RawText.ShouldBe("/api/v1/grants");
        var policy = endpoint.Metadata.GetMetadata<AuditPolicy>().ShouldNotBeNull();
        policy.Level.ShouldBe(AuditLevel.Summarized);
        policy.EventType.ShouldBe(AuditEventTypes.AuthzGrantsList);
        endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Single().Policy.ShouldBe("ConsentRead");
        endpoint.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.ShouldBe(["GET"]);
    }

    private sealed class PermissiveProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => serviceType.IsInterface || inner.GetService(serviceType) != null;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }

    private sealed class TestRouteBuilder(IServiceProvider serviceProvider) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = serviceProvider;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
