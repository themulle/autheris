namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The common cursor, limit and envelope convention on <c>GET /api/v1/integrations/dbt/proposals</c>. It sits next to the unit project's list
/// paging tests under another class name because the dbt module is only reachable from this project.
/// </summary>
public sealed class DbtProposalsPagingTests
{
    private const string Tenant = "tenant-a";
    private const string CallerSid = "S-1-5-21-700-1001";

    private static readonly ListCursorCodec Codec = new(
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "dbt-proposals-paging-test-key-0123456789" } },
        }),
        new TestHostEnvironment("Production"));

    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");

    private readonly IDbtMetadataIngestionService _service = Substitute.For<IDbtMetadataIngestionService>();

    private static DbtMetadataProposal Proposal(int n, TableIdentifier table) => new(
        new Guid(n, 0, 0, new byte[8]), table, "col" + n, "MASK_EMAIL", "HIGH", null, "pii", DbtProposalStatus.PendingReview, DateTimeOffset.UnixEpoch);

    private static DefaultHttpContext Ctx(string role, params (string Name, string Value)[] query)
    {
        var services = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Codec).BuildServiceProvider();
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, CallerSid), new("tenant_id", Tenant), new(ClaimTypes.Role, role) };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var context = new DefaultHttpContext { User = principal, RequestServices = services };
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId(Tenant)) with
        {
            GroupSids = new HashSet<Sid>(),
            GroupResolutionStatus = GroupResolutionStatus.Complete,
        };
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(Tenant);
        context.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Value)));
        context.Response.Body = new MemoryStream();
        return context;
    }

    private async Task<(int Status, string Body)> ListAsync(DefaultHttpContext context)
    {
        var result = await DbtEndpoints.ListProposalsAsync(new ModuleRequestContext(), _service, context);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private static List<Guid> Ids(string body) =>
        [.. JsonDocument.Parse(body).RootElement.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("id").GetGuid())];

    private static string? NextCursor(string body) => JsonDocument.Parse(body).RootElement.GetProperty("nextCursor").GetString();

    private void Seed(int orders, int customers)
    {
        var rows = Enumerable.Range(1, orders).Select(i => Proposal(i, Orders))
            .Concat(Enumerable.Range(100, customers).Select(i => Proposal(i, Customers))).ToList();
        _service.GetPendingProposalsAsync(Arg.Any<TableIdentifier?>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(call => (IReadOnlyList<DbtMetadataProposal>)rows.Where(r => call.ArgAt<TableIdentifier?>(0) is not { } t || r.Table == t).Take(call.ArgAt<int>(1)).ToList());
    }

    [Fact]
    public async Task Load_Is_Bounded_By_The_Host_Row_Ceiling_Plus_One()
    {
        Seed(3, 0);

        (await ListAsync(Ctx("ClusterAdmin"))).Status.ShouldBe(StatusCodes.Status200OK);

        await _service.Received(1).GetPendingProposalsAsync(
            Arg.Any<TableIdentifier?>(), Autheris.Modules.Abstractions.ModuleListPage.RowCeiling + 1, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Pages_Are_Disjoint_And_Last_Page_Has_Null_NextCursor()
    {
        Seed(5, 0);

        var first = await ListAsync(Ctx("ClusterAdmin", ("limit", "2")));
        first.Status.ShouldBe(StatusCodes.Status200OK, first.Body);
        var cursor = NextCursor(first.Body).ShouldNotBeNull();
        var second = await ListAsync(Ctx("ClusterAdmin", ("limit", "2"), ("cursor", cursor)));
        Ids(second.Body).Intersect(Ids(first.Body)).ShouldBeEmpty();

        var last = await ListAsync(Ctx("ClusterAdmin", ("limit", "2"), ("cursor", NextCursor(second.Body)!)));
        Ids(last.Body).Count.ShouldBe(1);
        NextCursor(last.Body).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Authorization_Applied_Before_Slice()
    {
        Seed(5, 0);

        // the global gate answers first: no cursor or limit is read and the store is never asked
        var refused = await ListAsync(Ctx("DataOwner", ("limit", "0"), ("cursor", "garbage")));

        refused.Status.ShouldBe(StatusCodes.Status403Forbidden);
        await _service.DidNotReceiveWithAnyArgs().GetPendingProposalsAsync(default, default, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TotalCount_Excludes_Hidden_Rows()
    {
        Seed(5, 3);

        // the count follows the same table filter that produces the items
        var filtered = await ListAsync(Ctx("ClusterAdmin", ("limit", "2"), ("database", "sales"), ("schema", "dbo"), ("table", "customers")));

        JsonDocument.Parse(filtered.Body).RootElement.GetProperty("totalCount").GetInt32().ShouldBe(3);
        var all = await ListAsync(Ctx("ClusterAdmin", ("limit", "2")));
        JsonDocument.Parse(all.Body).RootElement.GetProperty("totalCount").GetInt32().ShouldBe(8);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_Replay_Across_Routes_Rejected()
    {
        Seed(5, 3);
        var cursor = NextCursor((await ListAsync(Ctx("ClusterAdmin", ("limit", "2")))).Body)!;

        // another filter and another caller bind a different cursor
        var otherFilter = await ListAsync(Ctx("ClusterAdmin", ("limit", "2"), ("cursor", cursor), ("database", "sales"), ("schema", "dbo"), ("table", "customers")));

        otherFilter.Status.ShouldBe(StatusCodes.Status400BadRequest);
        otherFilter.Body.ShouldContain("INVALID_CURSOR");
        otherFilter.Body.ShouldNotContain(cursor);
    }

    [Theory]
    [InlineData("after")]
    [InlineData("pageSize")]
    [InlineData("offset")]
    [Trait("Category", "Security")]
    public async Task Legacy_After_PageSize_Offset_Return_400(string name)
    {
        Seed(2, 0);

        var reply = await ListAsync(Ctx("ClusterAdmin", (name, "7")));

        reply.Status.ShouldBe(StatusCodes.Status400BadRequest);
        reply.Body.ShouldContain("INVALID_QUERY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Row_Ceiling_Rejected_Instead_Of_Unbounded()
    {
        Seed(10_001, 0);

        var reply = await ListAsync(Ctx("ClusterAdmin", ("limit", "2")));

        reply.Status.ShouldBe(StatusCodes.Status400BadRequest);
        reply.Body.ShouldContain("INVALID_QUERY");
    }
}
