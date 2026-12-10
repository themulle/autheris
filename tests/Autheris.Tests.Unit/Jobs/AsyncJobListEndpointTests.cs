namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Serialization;
using Autheris.Application.Common.Paging;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

/// <summary><c>GET /api/v1/jobs</c>: the caller's own jobs of the request tenant only, strict state filter, caller-bound cursor.</summary>
public sealed class AsyncJobListEndpointTests : IDisposable
{
    private const string Me = "S-1-5-21-1000-1000-1000-1001";
    private const string Other = "S-1-5-21-1000-1000-1000-1002";
    private static readonly DateTimeOffset T0 = DateTimeOffset.Parse("2026-12-01T10:00:00Z");

    private static readonly ListCursorCodec Codec = new(
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "async-job-list-test-key-0123456789abcd" } },
        }),
        new TestHostEnvironment("Production"));

    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-joblist-" + Guid.NewGuid().ToString("N"));
    private readonly AsyncQueryJobManager _manager;

    public AsyncJobListEndpointTests()
    {
        Directory.CreateDirectory(_root);
        _manager = new AsyncQueryJobManager(
            new InMemoryAuditLogRepository(),
            environment: new TestHostEnvironment { ContentRootPath = _root },
            jobOptions: Options.Create(new AsyncJobOptions { ScratchDirectory = Path.Combine(_root, "scratch") }));
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch { }
    }

    private void Seed(string id, string tenant, string owner, AsyncJobState state, int minute) =>
        _manager.UpdateJob(new AsyncJobDescriptor(id, tenant, owner, "SELECT 1", "json", state, T0.AddMinutes(minute)));

    private static DefaultHttpContext Ctx(string tenant = "t1", string sid = Me, params (string Key, string Value)[] query)
    {
        var services = new ServiceCollection().AddLogging().AddGatewayHttpJson().AddSingleton<IListCursorCodec>(Codec).BuildServiceProvider();
        var ctx = new DefaultHttpContext { RequestServices = services };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid), new Claim("tenant_id", tenant)], "test"));
        ctx.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(tenant);
        var values = new Dictionary<string, StringValues>(StringComparer.Ordinal);
        foreach (var group in query.GroupBy(q => q.Key, StringComparer.Ordinal))
        {
            values[group.Key] = new StringValues(group.Select(q => q.Value).ToArray());
        }

        ctx.Request.Query = new QueryCollection(values);
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private async Task<(int Status, JsonElement Body)> ListAsync(DefaultHttpContext ctx)
    {
        var result = await AsyncJobEndpoints.ListJobsHandler(_manager, ctx, CancellationToken.None);
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        var text = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        return (ctx.Response.StatusCode, JsonDocument.Parse(text).RootElement.Clone());
    }

    private static string[] Ids(JsonElement page) =>
        page.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()!).ToArray();

    [Fact]
    [Trait("Category", "Security")]
    public async Task OnlyOwnJobs_ForeignTenantOrOwnerNeverListed()
    {
        Seed("mine-old", "t1", Me, AsyncJobState.Completed, 1);
        Seed("mine-new", "t1", Me, AsyncJobState.Running, 5);
        Seed("other-tenant", "t2", Me, AsyncJobState.Running, 3);
        Seed("other-owner", "t1", Other, AsyncJobState.Running, 4);

        var (status, body) = await ListAsync(Ctx());

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldBe(["mine-new", "mine-old"]);
        var first = body.GetProperty("items")[0];
        first.GetProperty("kind").GetString().ShouldBe("QUERY_JOB");
        first.GetProperty("state").GetString().ShouldBe("RUNNING");
        first.GetProperty("links").GetProperty("self").GetString().ShouldBe("/api/v1/jobs/mine-new");
        body.ToString().ShouldNotContain("other-");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("done")]
    [InlineData("1")]
    [InlineData("")]
    public async Task StateFilter_InvalidValue_Returns400(string state)
    {
        Seed("mine", "t1", Me, AsyncJobState.Completed, 1);

        var (status, body) = await ListAsync(Ctx(query: [("state", state)]));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
        body.TryGetProperty("items", out _).ShouldBeFalse();
        body.ToString().ShouldNotContain("mine");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StateFilter_DuplicateValue_Returns400()
    {
        var (status, _) = await ListAsync(Ctx(query: [("state", "COMPLETED"), ("state", "FAILED")]));

        status.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task StateFilter_ListsOnlyThatState()
    {
        Seed("done", "t1", Me, AsyncJobState.Completed, 1);
        Seed("busy", "t1", Me, AsyncJobState.Running, 2);

        var (status, body) = await ListAsync(Ctx(query: [("state", "COMPLETED")]));

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldBe(["done"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_BoundToCaller()
    {
        Seed("a", "t1", Me, AsyncJobState.Completed, 1);
        Seed("b", "t1", Me, AsyncJobState.Completed, 2);
        Seed("c", "t1", Other, AsyncJobState.Completed, 3);
        Seed("d", "t1", Other, AsyncJobState.Completed, 4);

        var (_, firstPage) = await ListAsync(Ctx(query: [("limit", "1")]));
        Ids(firstPage).ShouldBe(["b"]);
        var cursor = firstPage.GetProperty("nextCursor").GetString().ShouldNotBeNull();

        var (sameStatus, samePage) = await ListAsync(Ctx(query: [("limit", "1"), ("cursor", cursor)]));
        sameStatus.ShouldBe(StatusCodes.Status200OK);
        Ids(samePage).ShouldBe(["a"]);

        var (otherStatus, otherBody) = await ListAsync(Ctx(sid: Other, query: [("limit", "1"), ("cursor", cursor)]));
        otherStatus.ShouldBe(StatusCodes.Status400BadRequest);
        otherBody.GetProperty("code").GetString().ShouldBe("INVALID_CURSOR");

        var (filterStatus, _) = await ListAsync(Ctx(query: [("limit", "1"), ("cursor", cursor), ("state", "COMPLETED")]));
        filterStatus.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ServicePrincipal_SeesOwnJobsOnly()
    {
        const string ServicePrincipal = "6f1c2a3b-0000-4000-8000-00000000c0de";
        Seed("sp-job", "t1", ServicePrincipal, AsyncJobState.Queued, 1);
        Seed("user-job", "t1", Me, AsyncJobState.Queued, 2);

        var ctx = Ctx();
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("oid", ServicePrincipal.ToUpperInvariant()), new Claim("azp", "client-app"), new Claim("tenant_id", "t1")], "test"));

        var (status, body) = await ListAsync(ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldBe(["sp-job"]);
    }
}
