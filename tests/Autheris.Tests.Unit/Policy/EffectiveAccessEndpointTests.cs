namespace Autheris.Tests.Unit.Policy;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Paging;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class EffectiveAccessEndpointTests
{
    private const string Alice = "S-1-5-21-100-200-300-1001";
    private const string Bob = "S-1-5-21-100-200-300-1002";
    private const string Subject = "S-1-5-21-100-200-300-1003";
    private const string OtherSubject = "S-1-5-21-100-200-300-1004";

    private static readonly ServiceProvider Services = new ServiceCollection()
        .AddLogging()
        .AddSingleton<IListCursorCodec>(new ListCursorCodec(
            Microsoft.Extensions.Options.Options.Create(new GatewayOptions
            {
                RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "effective-access-cursor-test-key-0123456789" } },
            }),
            new TestHostEnvironment("Production")))
        .BuildServiceProvider();

    private static DefaultHttpContext Context(string sid, string subject, params (string Name, string Value)[] query)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new("sub", sid),
            new("tenant_id", "tenant-a"),
            new(ClaimTypes.Role, "GovernanceAdmin"),
        };
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")),
            RequestServices = Services,
        };
        ctx.Response.Body = new MemoryStream();
        ctx.Request.RouteValues["subject"] = subject;
        ctx.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Value)));
        return ctx;
    }

    private static async Task<(int Status, string Body)> ExecuteAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body);
        return (ctx.Response.StatusCode, await reader.ReadToEndAsync());
    }

    private sealed class FakeEffectiveAccessService : IEffectiveAccessService
    {
        public string? NextInnerCursor { get; set; }

        public EffectiveAccessReportQuery? LastQuery { get; private set; }

        public Task<EffectiveAccessReportResult> GetEffectiveAccessAsync(
            SecurityPrincipalContext caller,
            EffectiveAccessReportQuery query,
            CancellationToken ct = default)
        {
            LastQuery = query;
            return Task.FromResult(new EffectiveAccessReportResult(
                EffectiveAccessOutcome.Ok,
                new EffectiveAccessReport(query.SubjectSid ?? string.Empty, [], NextInnerCursor)));
        }
    }

    [Fact]
    public async Task Cursor_Replay_Other_Subject_Returns_400()
    {
        // SEC-1620-6, SEC-1620-8
        var service = new FakeEffectiveAccessService { NextInnerCursor = "inner-position-1" };
        var first = Context(Alice, Subject, ("object", "pg.*"), ("limit", "10"));
        var (status, body) = await ExecuteAsync(
            await EffectiveAccessEndpoints.GetEffectiveAccessAsync(Subject, "pg.*", first, service, CancellationToken.None), first);

        status.ShouldBe(StatusCodes.Status200OK);
        service.LastQuery!.PageSize.ShouldBe(10);
        service.LastQuery.Cursor.ShouldBeNull();
        using var doc = JsonDocument.Parse(body);
        var cursor = doc.RootElement.GetProperty("nextCursor").GetString()!;
        cursor.ShouldStartWith("l1.");
        cursor.ShouldNotContain("inner-position-1");
        doc.RootElement.TryGetProperty("items", out _).ShouldBeTrue();
        doc.RootElement.TryGetProperty("objects", out _).ShouldBeFalse();
        doc.RootElement.TryGetProperty("truncated", out _).ShouldBeFalse();

        // The same subject, filter and caller resume at the inner position.
        service.NextInnerCursor = null;
        var same = Context(Alice, Subject, ("object", "pg.*"), ("cursor", cursor));
        (await ExecuteAsync(await EffectiveAccessEndpoints.GetEffectiveAccessAsync(Subject, "pg.*", same, service, CancellationToken.None), same))
            .Status.ShouldBe(StatusCodes.Status200OK);
        service.LastQuery!.Cursor.ShouldBe("inner-position-1");

        var replays = new[]
        {
            (Ctx: Context(Alice, OtherSubject, ("object", "pg.*"), ("cursor", cursor)), Subject: OtherSubject, Pattern: "pg.*"),
            (Ctx: Context(Alice, Subject, ("object", "other.*"), ("cursor", cursor)), Subject: Subject, Pattern: "other.*"),
            (Ctx: Context(Bob, Subject, ("object", "pg.*"), ("cursor", cursor)), Subject: Subject, Pattern: "pg.*"),
        };
        foreach (var replay in replays)
        {
            var (replayStatus, replayBody) = await ExecuteAsync(
                await EffectiveAccessEndpoints.GetEffectiveAccessAsync(replay.Subject, replay.Pattern, replay.Ctx, service, CancellationToken.None), replay.Ctx);
            replayStatus.ShouldBe(StatusCodes.Status400BadRequest);
            replayBody.ShouldContain("INVALID_CURSOR");
            replayBody.ShouldNotContain(cursor);
        }
    }

    [Fact]
    public async Task Legacy_PageSize_And_Out_Of_Range_Limit_Return_400_InvalidQuery()
    {
        var service = new FakeEffectiveAccessService();
        foreach (var query in new (string, string)[][] { [("pageSize", "5")], [("limit", "0")], [("limit", "201")] })
        {
            var ctx = Context(Alice, Subject, query);
            var (status, body) = await ExecuteAsync(
                await EffectiveAccessEndpoints.GetEffectiveAccessAsync(Subject, null, ctx, service, CancellationToken.None), ctx);
            status.ShouldBe(StatusCodes.Status400BadRequest);
            body.ShouldContain("INVALID_QUERY");
            service.LastQuery.ShouldBeNull();
        }
    }
}
