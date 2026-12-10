namespace Autheris.Tests.Unit.Api.ApprovalInbox;

using System.Security.Claims;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Api.ApprovalInbox.InboxTestSupport;

/// <summary>The one approver inbox: merge order, strict query, signed cursor, bounds and fail-closed sources.</summary>
[Trait("Category", "Security")]
public sealed class ApprovalInboxEndpointTests
{
    private static Task<IResult> Get(HttpContext ctx, params IApprovalInboxSource[] sources) =>
        ApprovalInboxEndpoints.GetInboxAsync(ctx, sources);

    [Fact]
    public async Task ServicePrincipal_GetsEmptyPage()
    {
        var source = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "T-1", T0)]);
        var ctx = AppContext();

        var (status, body) = await ExecuteAsync(await Get(ctx, source), ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldBeEmpty();
        NextCursor(body).ShouldBeNull();
        source.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task MergesKinds_NewestFirst()
    {
        var consent = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-new", T0.AddMinutes(5)), Item(ApprovalKind.ConsentRequest, "c-old", T0)]);
        var hitl = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "h-mid", T0.AddMinutes(2))]);
        var tie = new FixedSource(ApprovalKind.ManifestProposal, [Item(ApprovalKind.ManifestProposal, "m-tie", T0)]);
        var ctx = Context(Alice);

        var (status, body) = await ExecuteAsync(await Get(ctx, hitl, consent, tie), ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        // equal timestamps order by kind, then id (ordinal)
        Ids(body).ShouldBe(["c-new", "h-mid", "c-old", "m-tie"]);
        TruncatedKinds(body).ShouldBeNull();
    }

    [Fact]
    public async Task Kind_QueriesOnlyThatSource()
    {
        var consent = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)]);
        var hitl = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "h-1", T0)]);
        var ctx = Context(Alice, null, ("kind", "HITL_TICKET"));

        var (_, body) = await ExecuteAsync(await Get(ctx, consent, hitl), ctx);

        Ids(body).ShouldBe(["h-1"]);
        consent.Calls.ShouldBe(0);
        hitl.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task Kind_ProfileAssignment_QueriesOnlyThatSource()
    {
        var hitl = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "h-1", T0)]);
        var assignments = new FixedSource(ApprovalKind.ProfileAssignment, [Item(ApprovalKind.ProfileAssignment, "pa-1", T0)]);
        var ctx = Context(Alice, null, ("kind", "PROFILE_ASSIGNMENT"));

        var (status, body) = await ExecuteAsync(await Get(ctx, hitl, assignments), ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldBe(["pa-1"]);
        hitl.Calls.ShouldBe(0);
        assignments.Calls.ShouldBe(1);
    }

    [Theory]
    [InlineData("hitl_ticket")]
    [InlineData("1")]
    [InlineData("")]
    [InlineData(" HITL_TICKET")]
    [InlineData("<script>evil</script>")]
    public async Task UnknownKind_Returns400WithoutEcho(string kind)
    {
        // SEC-1621-14
        var source = new FixedSource(ApprovalKind.HitlTicket, []);
        var ctx = Context(Alice, null, ("kind", kind));

        var (status, body) = await ExecuteAsync(await Get(ctx, source), ctx);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_QUERY");
        if (kind.Length > 1)
        {
            body.ShouldNotContain(kind.Trim());
        }

        source.Calls.ShouldBe(0);
    }

    [Theory]
    [InlineData("tenantId")]
    [InlineData("tenant")]
    [InlineData("Kind")]
    [InlineData("filter")]
    public async Task UnknownQueryKey_TenantId_Returns400(string key)
    {
        // SEC-1621-10: a tenant (or anything else) is never read from the request.
        var source = new FixedSource(ApprovalKind.HitlTicket, []);
        var ctx = Context(Alice, null, (key, "tenant-b"));

        var (status, body) = await ExecuteAsync(await Get(ctx, source), ctx);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain(key);
        body.ShouldNotContain("tenant-b");
        source.Calls.ShouldBe(0);
    }

    [Theory]
    [InlineData("pageSize")]
    [InlineData("offset")]
    [InlineData("page")]
    public async Task LegacyPagingNames_Rejected(string key)
    {
        var ctx = Context(Alice, null, (key, "5"));

        var (status, body) = await ExecuteAsync(await Get(ctx, new FixedSource(ApprovalKind.HitlTicket, [])), ctx);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_QUERY");
    }

    [Fact]
    public async Task Cursor_RoundTrip_NoGapsNoDuplicates()
    {
        var consent = new FixedSource(ApprovalKind.ConsentRequest, Enumerable.Range(0, 7).Select(i => Item(ApprovalKind.ConsentRequest, $"c-{i}", T0.AddMinutes(i % 3))).ToList());
        var hitl = new FixedSource(ApprovalKind.HitlTicket, Enumerable.Range(0, 5).Select(i => Item(ApprovalKind.HitlTicket, $"h-{i}", T0.AddMinutes(i % 3))).ToList());
        var seen = new List<string>();
        string? cursor = null;

        for (var page = 0; page < 10; page++)
        {
            var ctx = cursor is null
                ? Context(Alice, null, ("limit", "5"))
                : Context(Alice, null, ("limit", "5"), ("cursor", cursor));
            var (status, body) = await ExecuteAsync(await Get(ctx, consent, hitl), ctx);
            status.ShouldBe(StatusCodes.Status200OK);
            seen.AddRange(Ids(body));
            cursor = NextCursor(body);
            if (cursor is null)
            {
                break;
            }
        }

        seen.Count.ShouldBe(12);
        seen.Distinct().Count().ShouldBe(12);
    }

    [Fact]
    public async Task Cursor_OfOtherCallerOrKind_Rejected()
    {
        // SEC-1621-13
        var source = new FixedSource(ApprovalKind.ConsentRequest, Enumerable.Range(0, 4).Select(i => Item(ApprovalKind.ConsentRequest, $"c-{i}", T0.AddMinutes(i))).ToList());
        var first = Context(Alice, null, ("limit", "2"));
        var (_, body) = await ExecuteAsync(await Get(first, source), first);
        var cursor = NextCursor(body)!;

        var otherCaller = Context(Bob, null, ("limit", "2"), ("cursor", cursor));
        var otherKind = Context(Alice, null, ("limit", "2"), ("cursor", cursor), ("kind", "CONSENT_REQUEST"));
        foreach (var replay in new[] { otherCaller, otherKind })
        {
            var (status, replayBody) = await ExecuteAsync(await Get(replay, source), replay);
            status.ShouldBe(StatusCodes.Status400BadRequest);
            replayBody.ShouldContain("INVALID_CURSOR");
            replayBody.ShouldNotContain(cursor);
        }
    }

    [Theory]
    [InlineData("not-a-cursor")]
    [InlineData("l1.AAAA.BBBB")]
    public async Task Cursor_MalformedPosition_UniformBadRequest(string cursor)
    {
        var ctx = Context(Alice, null, ("cursor", cursor));

        var (status, body) = await ExecuteAsync(await Get(ctx, new FixedSource(ApprovalKind.ConsentRequest, [])), ctx);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldContain("INVALID_CURSOR");
    }

    [Fact]
    public async Task Cursor_MalformedInnerPosition_UniformBadRequest()
    {
        // A correctly signed cursor whose inner position is not ticks|kind|id still gets the uniform 400.
        var source = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)]);
        var seed = Context(Alice);
        seed.TryCreateBindingForTest(out var binding);
        foreach (var inner in new[] { "x", "12|UNKNOWN_KIND|id", "-5|CONSENT_REQUEST|id", "12|CONSENT_REQUEST|", "12||id", "abc|CONSENT_REQUEST|id", "12|CONSENT_REQUEST|bad id<x>" })
        {
            var cursor = seed.WrapForTest(inner, binding!);
            var ctx = Context(Alice, null, ("cursor", cursor));

            var (status, body) = await ExecuteAsync(await Get(ctx, source), ctx);

            status.ShouldBe(StatusCodes.Status400BadRequest, inner);
            body.ShouldContain("INVALID_CURSOR");
        }
    }

    [Fact]
    public async Task SourceCap_And_ScanCap_Bound_Work()
    {
        // SEC-1621-16: every source is asked for at most the per-source cap and a source answering above it is refused.
        var source = new FixedSource(ApprovalKind.ConsentRequest, []);
        var ctx = Context(Alice);

        await ExecuteAsync(await Get(ctx, source), ctx);

        source.LastCap.ShouldBe(InboxSourceLimits.PerSourceCap);
        InboxSourceLimits.ScanCap.ShouldBeGreaterThan(InboxSourceLimits.PerSourceCap);

        var overflow = new FixedSource(ApprovalKind.ConsentRequest, Enumerable.Range(0, InboxSourceLimits.PerSourceCap + 1).Select(i => Item(ApprovalKind.ConsentRequest, $"c-{i}", T0)).ToList());
        var overflowCtx = Context(Alice);
        var (status, _) = await ExecuteAsync(await Get(overflowCtx, overflow), overflowCtx);
        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
    }

    [Fact]
    public async Task EverySource_AtItsCap_IsMerged_NotRefused()
    {
        // Issue #1783: six sources of up to the per-source cap each are a large backlog, not an unavailable inbox.
        var sources = Enum.GetValues<ApprovalKind>()
            .Select(kind => new FixedSource(
                kind,
                Enumerable.Range(0, InboxSourceLimits.PerSourceCap).Select(i => Item(kind, $"{kind}-{i}", T0.AddSeconds(i))).ToList(),
                truncated: true))
            .ToArray();
        sources.Length.ShouldBeGreaterThan(5);
        var ctx = Context(Alice);

        var (status, body) = await ExecuteAsync(await Get(ctx, sources), ctx);

        status.ShouldBe(StatusCodes.Status200OK);
        Ids(body).ShouldNotBeEmpty();
        NextCursor(body).ShouldNotBeNull();
        TruncatedKinds(body)!.Count.ShouldBe(sources.Length);
    }

    [Fact]
    public async Task SourceCap_ReportsTruncatedKinds()
    {
        var capped = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)], truncated: true);
        var other = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "h-1", T0)]);
        var ctx = Context(Alice);

        var (_, body) = await ExecuteAsync(await Get(ctx, other, capped), ctx);

        TruncatedKinds(body).ShouldBe(["CONSENT_REQUEST"]);
    }

    [Fact]
    public async Task TruncatedKinds_OnlyAuthorizedKinds()
    {
        // SEC-1621-15: a source that returns nothing for the caller (not authorized) adds no kind and no count.
        var hidden = new FixedSource(ApprovalKind.DbtProposal, []);
        var visible = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)]);
        var ctx = Context(Alice);

        var (_, body) = await ExecuteAsync(await Get(ctx, hidden, visible), ctx);

        TruncatedKinds(body).ShouldBeNull();
        body.ShouldNotContain("DBT_PROPOSAL");
        body.ShouldNotContain("totalCount");
    }

    [Fact]
    public async Task SourceFailure_Returns503_NotPartial()
    {
        // SEC-1621-17
        var good = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)]);
        var ctx = Context(Alice);

        var (status, body) = await ExecuteAsync(await Get(ctx, good, new FailingSource(ApprovalKind.HitlTicket)), ctx);

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        body.ShouldNotContain("c-1");
        body.ShouldNotContain("secret-connection-detail");
    }

    [Fact]
    public async Task ConsentOnlyToken_SeesConsentKindOnly()
    {
        var identity = new ClaimsIdentity();
        TokenAccessScope.MarkConsentOnly(identity);
        var consent = new FixedSource(ApprovalKind.ConsentRequest, [Item(ApprovalKind.ConsentRequest, "c-1", T0)]);
        var hitl = new FixedSource(ApprovalKind.HitlTicket, [Item(ApprovalKind.HitlTicket, "h-1", T0)]);
        var ctx = Context(Alice, identity.Claims);

        var (_, body) = await ExecuteAsync(await Get(ctx, consent, hitl), ctx);

        Ids(body).ShouldBe(["c-1"]);
        hitl.Calls.ShouldBe(0);
    }

    [Fact]
    public void Route_IsRegisteredOnce_AndTheThreeListRoutesAreGone()
    {
        var services = new ServiceCollection().AddRouting().AddLogging().AddAuthorization().BuildServiceProvider();
        var builder = new TestRouteBuilder(services);
        builder.MapApprovalInboxEndpoints();
        builder.MapHitLEndpoints();

        var routes = builder.DataSources.SelectMany(ds => ds.Endpoints).OfType<RouteEndpoint>()
            .Select(e => e.RoutePattern.RawText).ToList();

        routes.Count(r => r == "/api/v1/me/inbox").ShouldBe(1);
        routes.ShouldNotContain("/api/v1/governance/hitl/pending");
        var inbox = builder.DataSources.SelectMany(ds => ds.Endpoints).OfType<RouteEndpoint>().Single(e => e.RoutePattern.RawText == "/api/v1/me/inbox");
        inbox.Metadata.GetOrderedMetadata<Microsoft.AspNetCore.Authorization.IAuthorizeData>().ShouldContain(a => a.Policy == Autheris.Api.Security.GatewayPolicies.AuthenticatedCaller);
    }

    private sealed class TestRouteBuilder(IServiceProvider services) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider { get; } = services;

        public ICollection<EndpointDataSource> DataSources { get; } = [];

        public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);
    }
}
