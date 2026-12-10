namespace Autheris.Tests.Unit.Governance;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Paging;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

/// <summary>The common cursor, limit and envelope convention on the governance audit list. The grant list (GET /api/v1/grants) has its own convention tests in GrantListEndpointTests.</summary>
public sealed class AuditPagingConventionTests
{
    private static readonly ListCursorCodec Codec = new(
        Microsoft.Extensions.Options.Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "audit-paging-convention-test-key-0123456789" } },
        }),
        new TestHostEnvironment("Production"));

    private static DefaultHttpContext Ctx(string role, string tenant = "t1", params (string Name, string Value)[] query)
    {
        var services = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Codec).BuildServiceProvider();
        var ctx = new DefaultHttpContext { RequestServices = services };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ME"), new Claim("tenant_id", tenant)], "test"));
        ctx.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(tenant);
        ctx.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Value)));
        return ctx;
    }

    private static async Task<InMemoryAuditLogRepository> RepoAsync(int count, string tenant = "t1")
    {
        var repo = new InMemoryAuditLogRepository();
        for (var i = 1; i <= count; i++)
        {
            await repo.RecordAuditEventAsync(new AuditLogEntry
            {
                TenantId = new TenantId(tenant),
                EventType = "TABLE_QUERY",
                ActorSid = new Sid("S-1-5-21-X"),
                TargetTable = "default.sales.orders",
                Decision = "ALLOW",
                TraceId = "t" + i,
            });
        }

        return repo;
    }

    private static async Task<(int Status, string Body)> RunAsync(DefaultHttpContext ctx, IResult result)
    {
        ctx.Response.Body = new MemoryStream();
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private static async Task<(int Status, string Body)> AuditAsync(
        InMemoryAuditLogRepository repo,
        DefaultHttpContext ctx,
        string? objectId = null,
        string? updatedAfter = null,
        string? scope = null,
        string? view = null)
    {
        var result = await GovernanceEndpoints.ListAuditPageAsync(ctx, repo, objectId, null, updatedAfter, scope, view);
        return await RunAsync(ctx, result);
    }

    private static string? NextCursor(string body) => JsonDocument.Parse(body).RootElement.GetProperty("nextCursor").GetString();

    [Fact]
    [Trait("Category", "Security")]
    public async Task LegacyTargetTableParameter_IsRefusedNotIgnored()
    {
        var repo = await RepoAsync(3);

        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("targetTable", "default.sales.other")));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_QUERY");
        body.ShouldNotContain("default.sales.other");
    }

    [Fact]
    public async Task Items_CarryObjectId_NotTargetTable()
    {
        var repo = await RepoAsync(1);

        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1"));

        status.ShouldBe(StatusCodes.Status200OK);
        var item = JsonDocument.Parse(body).RootElement.GetProperty("items")[0];
        item.GetProperty("objectId").GetString().ShouldBe("default.sales.orders");
        item.TryGetProperty("targetTable", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_Cannot_Widen_Scope()
    {
        var repo = await RepoAsync(5);
        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2")));
        status.ShouldBe(StatusCodes.Status200OK);
        var cursor = NextCursor(body)!;
        cursor.ShouldStartWith("l1.");

        // the same scope continues
        (await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2"), ("cursor", cursor)))).Status.ShouldBe(StatusCodes.Status200OK);

        var replays = new Dictionary<string, (int Status, string Body)>
        {
            ["other view"] = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2"), ("cursor", cursor), ("view", "decisions")), view: "decisions"),
            ["other table filter"] = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2"), ("cursor", cursor), ("objectId", "default.sales.orders")), objectId: "default.sales.orders"),
            ["other tenant"] = await AuditAsync(repo, Ctx("GovernanceAdmin", "t2", ("limit", "2"), ("cursor", cursor))),
            ["platform bucket"] = await AuditAsync(repo, Ctx("ClusterAdmin", "t1", ("limit", "2"), ("cursor", cursor), ("scope", "platform")), scope: "platform"),
            ["time filter"] = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2"), ("cursor", cursor), ("updatedAfter", "2026-01-01T00:00:00Z")), updatedAfter: "2026-01-01T00:00:00Z"),
        };

        foreach (var (name, response) in replays)
        {
            response.Status.ShouldBe(StatusCodes.Status400BadRequest, name);
            response.Body.ShouldContain("INVALID_CURSOR", customMessage: name);
            response.Body.ShouldNotContain(cursor, customMessage: name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Grants_Cursor_Is_Not_Valid_On_The_Audit_Route()
    {
        var repo = await RepoAsync(5);

        // a cursor signed for the same caller and tenant on the grant list (GET /api/v1/grants) carries that route in its binding
        var grantsCtx = Ctx("GovernanceAdmin", "t1", ("limit", "2"));
        grantsCtx.TryCreateBinding(GrantListEndpoints.RoutePrefix + Autheris.Application.Governance.Grants.GrantListView.Admin, out var binding, out _).ShouldBeTrue();
        var grantsCursor = Codec.Encode(Guid.NewGuid().ToString("D"), binding);

        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "2"), ("cursor", grantsCursor)));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_CURSOR");
        body.ShouldNotContain(grantsCursor);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("limit", "0")]
    [InlineData("limit", "abc")]
    [InlineData("since", "5")]
    [InlineData("after", "x")]
    public async Task Unauthorized_Caller_Gets_403_Before_Paging_Validation(string name, string value)
    {
        var repo = await RepoAsync(3);

        var auditCtx = Ctx("DataConsumer", "t1", (name, value));
        var audit = await AuditAsync(repo, auditCtx);
        audit.Status.ShouldBe(StatusCodes.Status403Forbidden);

        // an unauthorized caller also gets the 403 for a malformed time filter
        (await AuditAsync(repo, Ctx("DataConsumer"), updatedAfter: "yesterday")).Status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("limit", "abc")]
    [InlineData("since", "5")]
    public async Task Owner_Scope_Caller_Without_Owned_Objects_Gets_403_Before_400_And_No_Audit_Read(string name, string value)
    {
        var reads = 0;
        var repo = Autheris.Tests.Unit.Security.NullFake.Create<IAuditLogRepository>((_, _) =>
        {
            reads++;
            return Autheris.Tests.Unit.Security.NullFake.UseDefault;
        });
        var domains = Autheris.Tests.Unit.Security.NullFake.Create<IGovernanceDomainRepository>((m, _) =>
            m.Name == nameof(IGovernanceDomainRepository.ListAsync)
                ? Task.FromResult<IReadOnlyList<GovernanceDomain>>([])
                : Autheris.Tests.Unit.Security.NullFake.UseDefault);
        var reader = new AuditReadService(
            repo,
            Autheris.Tests.Unit.Security.NullFake.Create<ITableMetadataRepository>(),
            domains,
            Autheris.Tests.Unit.Security.NullFake.Create<IGovernanceCapabilities>());
        var ctx = Ctx("DataConsumer", "t1", (name, value));
        ctx.RequestServices = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Codec).AddSingleton(reader).BuildServiceProvider();

        var result = await GovernanceEndpoints.ListAuditPageAsync(ctx, repo, null, null, null, null);
        var (status, _) = await RunAsync(ctx, result);

        status.ShouldBe(StatusCodes.Status403Forbidden);
        reads.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("yesterday")]
    [InlineData("2026-01-31")]
    [InlineData("2026-01-31T12:00:00")]
    [InlineData("1999-12-31T23:59:59Z")]
    [InlineData("2099-01-01T00:00:00Z")]
    [InlineData("")]
    public async Task UpdatedAfter_Invalid_Returns_400(string value)
    {
        var repo = await RepoAsync(1);

        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin"), updatedAfter: value);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_QUERY");
        if (value.Length > 0)
        {
            body.ShouldNotContain(value);
        }
    }

    [Fact]
    public async Task UpdatedAfter_Valid_Filters_And_Envelope_Has_No_PageSize_Echo()
    {
        var repo = await RepoAsync(3);

        var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin"), updatedAfter: "2026-01-01T00:00:00Z");

        status.ShouldBe(StatusCodes.Status200OK);
        var root = JsonDocument.Parse(body).RootElement;
        root.EnumerateObject().Select(static p => p.Name).Order().ToArray().ShouldBe(["items", "nextCursor", "scopeTruncated"]);
        root.GetProperty("items").GetArrayLength().ShouldBe(3);
        root.GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public async Task Pages_Walk_The_Whole_Log_Without_Gaps_Or_Duplicates()
    {
        var repo = await RepoAsync(5);
        var seen = new List<string>();
        string? cursor = null;
        for (var page = 0; page < 5; page++)
        {
            var query = cursor is null ? new[] { ("limit", "2") } : [("limit", "2"), ("cursor", cursor)];
            var (status, body) = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", query));
            status.ShouldBe(StatusCodes.Status200OK);
            seen.AddRange(JsonDocument.Parse(body).RootElement.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("traceId").GetString()!));
            cursor = NextCursor(body);
            if (cursor is null)
            {
                break;
            }
        }

        seen.Count.ShouldBe(5);
        seen.Distinct().Count().ShouldBe(5);
    }

    [Theory]
    [InlineData("pageSize")]
    [InlineData("offset")]
    [InlineData("since")]
    public async Task Retired_Names_Return_400_Without_Echo(string name)
    {
        var repo = await RepoAsync(1);

        var audit = await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", (name, "73917")));

        audit.Status.ShouldBe(StatusCodes.Status400BadRequest);
        audit.Body.ShouldContain("INVALID_QUERY");
        audit.Body.ShouldNotContain("73917");
    }

    [Fact]
    public async Task Limit_Is_Bounded_To_200_And_Honoured()
    {
        var repo = await RepoAsync(3);

        (await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", "200")))).Status.ShouldBe(StatusCodes.Status200OK);
        foreach (var bad in new[] { "0", "201", "-1", "abc" })
        {
            (await AuditAsync(repo, Ctx("GovernanceAdmin", "t1", ("limit", bad)))).Status.ShouldBe(StatusCodes.Status400BadRequest, bad);
        }
    }
}
