using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Governance.Requests;
using HotChocolate;
using HotChocolate.Language;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>GraphQL <c>myAccessRequests</c> and <c>pendingApprovalsForMe</c>: store-side bounded pages and signed cursors, the same convention as their REST counterparts.</summary>
public sealed class ConsentRequestPagesGraphQlTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly Sid SalesOwners = new("group:S-1-5-21-SALES-OWNERS");
    private static readonly TableIdentifier OrdersTable = new("sales", "dbo", "orders");

    public static IListCursorCodec Codec { get; } = new ListCursorCodec(
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "graphql-consent-pages-test-key-0123456789" } },
        }),
        new TestHostEnvironment("Production"));

    public static IHttpContextAccessor AccessorFor(string sid, IReadOnlyCollection<Sid>? groups = null, string tenant = "tenant-a", bool application = false)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("tenant_id", tenant),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete),
            .. application ? new[] { new Claim("idtyp", "app") } : []
        ], "TestAuth"));
        var context = new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = new TenantId(tenant),
            GroupSids = groups?.ToHashSet() ?? [],
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "TestAuth",
            Principal = principal
        };
        var http = new DefaultHttpContext { User = principal };
        http.Items[SecurityPrincipalContext.ItemKey] = context;
        return new HttpContextAccessor { HttpContext = http };
    }

    private static ConsentRequest Request(int index, string requester = "S-USER-1", TableIdentifier? table = null, string tenant = "tenant-a") => new()
    {
        Id = new Guid(index, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]),
        TableId = Guid.NewGuid(),
        TableIdentifier = table ?? new TableIdentifier("sales", "dbo", $"t_{index}"),
        RequesterSid = new Sid(requester),
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = requester,
        BusinessJustification = "Need data access for quarterly reporting.",
        Status = "PENDING",
        RequestedAt = DateTimeOffset.UnixEpoch.AddMinutes(index),
        UpdatedAt = DateTimeOffset.UnixEpoch.AddMinutes(index),
        RequestedValidTo = DateTimeOffset.UnixEpoch.AddDays(30),
        TenantId = new TenantId(tenant),
        Version = 1
    };

    private static async Task<GraphQLException> CaptureAsync(Func<Task> call) => await Should.ThrowAsync<GraphQLException>(call);

    private sealed class PagingApprovalRepository(IReadOnlyList<ConsentRequest> rows) : IConsentApprovalRepository
    {
        public List<ConsentRequestPageQuery> Queries { get; } = [];

        public Task<ConsentRequestPage> QueryTenantConsentRequestsAsync(ConsentRequestPageQuery query, CancellationToken ct = default)
        {
            Queries.Add(query);
            var start = query.Cursor is null ? 0 : int.Parse(query.Cursor, System.Globalization.CultureInfo.InvariantCulture);
            var window = rows
                .Where(r => r.TenantId == query.TenantId && (query.RequesterSid is null || r.RequesterSid.Value == query.RequesterSid))
                .Skip(start)
                .Take(query.Limit + 1)
                .ToList();
            string? next = null;
            if (window.Count > query.Limit)
            {
                window.RemoveAt(window.Count - 1);
                next = (start + query.Limit).ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            return Task.FromResult(new ConsentRequestPage(window, next));
        }

        public Task<IReadOnlyList<ConsentRequest>> GetRequestsByRequesterSidAsync(Sid requesterSid, TenantId tenantId, string? status = null, CancellationToken ct = default) =>
            throw new InvalidOperationException("The unbounded load must not be used.");
        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, TenantId tenantId, CancellationToken ct = default) =>
            throw new InvalidOperationException("The unbounded load must not be used.");
        public Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyAccessRequests_Pages_Store_Side_For_The_Caller_Only()
    {
        var rows = Enumerable.Range(1, 5).Select(i => Request(i)).Append(Request(9, requester: "S-OTHER")).ToList();
        var repo = new PagingApprovalRepository(rows);
        var accessor = AccessorFor("S-USER-1");
        var query = new Query();

        var first = await query.MyAccessRequestsAsync("PENDING", 2, null, repo, Codec, accessor);
        first.Items.Count.ShouldBe(2);
        first.NextCursor.ShouldNotBeNull();
        var second = await query.MyAccessRequestsAsync("PENDING", 2, first.NextCursor, repo, Codec, accessor);
        var third = await query.MyAccessRequestsAsync("PENDING", 2, second.NextCursor, repo, Codec, accessor);

        second.Items.Count.ShouldBe(2);
        third.Items.Count.ShouldBe(1);
        third.NextCursor.ShouldBeNull();
        first.Items.Concat(second.Items).Concat(third.Items).Select(i => i.RequesterSid).ShouldAllBe(s => s == "S-USER-1");
        repo.Queries.ShouldAllBe(q => q.Limit == 2 && q.RequesterSid == "S-USER-1" && q.TenantId == TenantA && q.Status == "PENDING");
    }

    [Fact]
    public async Task MyAccessRequests_Bounds_First_By_The_Configured_Maximum_And_Skips_The_Read_For_Zero()
    {
        var repo = new PagingApprovalRepository(Enumerable.Range(1, 12).Select(i => Request(i)).ToList());
        var accessor = AccessorFor("S-USER-1");
        var options = Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { MaxResponseRows = 3 } });
        var query = new Query();

        (await query.MyAccessRequestsAsync(null, 1000, null, repo, Codec, accessor, gatewayOptions: options)).Items.Count.ShouldBe(3);
        repo.Queries.ShouldHaveSingleItem().Limit.ShouldBe(3);

        repo.Queries.Clear();
        (await query.MyAccessRequestsAsync(null, 0, null, repo, Codec, accessor, gatewayOptions: options)).Items.ShouldBeEmpty();
        repo.Queries.ShouldBeEmpty();

        await CaptureAsync(() => query.MyAccessRequestsAsync(null, -1, null, repo, Codec, accessor, gatewayOptions: options));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_Cannot_Be_Replayed_Across_Callers_Filters_Fields_Or_When_Tampered()
    {
        var repo = new PagingApprovalRepository(Enumerable.Range(1, 5).Select(i => Request(i)).ToList());
        var query = new Query();
        var page = await query.MyAccessRequestsAsync("PENDING", 2, null, repo, Codec, AccessorFor("S-USER-1"));
        var cursor = page.NextCursor!;

        // another caller, another status filter, and a tampered value are all refused with the same error
        foreach (var replay in new Func<Task>[]
        {
            () => query.MyAccessRequestsAsync("PENDING", 2, cursor, repo, Codec, AccessorFor("S-USER-2")),
            () => query.MyAccessRequestsAsync("APPROVED", 2, cursor, repo, Codec, AccessorFor("S-USER-1")),
            () => query.MyAccessRequestsAsync("PENDING", 2, cursor + "x", repo, Codec, AccessorFor("S-USER-1")),
            () => query.MyAccessRequestsAsync("PENDING", 2, "2", repo, Codec, AccessorFor("S-USER-1")),
        })
        {
            (await CaptureAsync(replay)).Errors[0].Code.ShouldBe("INVALID_CURSOR");
        }

        // the cursor of another route (the approver inbox) does not continue this list either
        var inbox = new PermissionInboxServiceTests.InboxFixture([Request(1, "user:bob", OrdersTable), Request(2, "user:bob", OrdersTable)]).Service;
        var owner = AccessorFor("user:owner", [SalesOwners]);
        var inboxPage = await query.PendingApprovalsForMeAsync(1, null, inbox, Codec, owner);
        inboxPage.NextCursor.ShouldNotBeNull();
        (await CaptureAsync(() => query.MyAccessRequestsAsync(null, 1, inboxPage.NextCursor, repo, Codec, owner))).Errors[0].Code.ShouldBe("INVALID_CURSOR");
        (await CaptureAsync(() => query.PendingApprovalsForMeAsync(1, cursor, inbox, Codec, AccessorFor("S-USER-1", [SalesOwners])))).Errors[0].Code.ShouldBe("INVALID_CURSOR");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PendingApprovalsForMe_Pages_Through_The_Bounded_Inbox_With_Signed_Cursors()
    {
        var pending = Enumerable.Range(1, 5).Select(i => Request(i, "user:bob", OrdersTable)).ToList();
        var fixture = new PermissionInboxServiceTests.InboxFixture(pending);
        var owner = AccessorFor("user:owner", [SalesOwners]);
        var query = new Query();

        var seen = new List<Guid>();
        string? after = null;
        var pages = 0;
        do
        {
            var page = await query.PendingApprovalsForMeAsync(2, after, fixture.Service, Codec, owner);
            page.Items.Count.ShouldBeLessThanOrEqualTo(2);
            seen.AddRange(page.Items.Select(i => i.Id));
            after = page.NextCursor;
            pages++;
        }
        while (after is not null && pages < 10);

        seen.Order().ShouldBe(pending.Select(p => p.Id).Order());
        pages.ShouldBe(3);
        fixture.RequestPageQueries.ShouldBeGreaterThan(0);

        // a caller who may decide nothing sees nothing
        (await query.PendingApprovalsForMeAsync(2, null, fixture.Service, Codec, AccessorFor("user:mallory"))).Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PendingApprovalsForMe_Is_Empty_For_An_Application_Identity()
    {
        var fixture = new PermissionInboxServiceTests.InboxFixture([Request(1, "user:bob", OrdersTable)]);
        var app = AccessorFor("user:owner", [SalesOwners], application: true);

        var page = await new Query().PendingApprovalsForMeAsync(10, null, fixture.Service, Codec, app);

        page.Items.ShouldBeEmpty();
        page.NextCursor.ShouldBeNull();
        fixture.RequestPageQueries.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Tenant_Isolation_Positive_Case_And_Cursor_Cannot_Cross_Tenants()
    {
        var own = Enumerable.Range(1, 3).Select(i => Request(i, "user:bob", OrdersTable)).ToList();
        var foreign = Request(7, "user:bob", OrdersTable, tenant: "tenant-b");
        var fixture = new PermissionInboxServiceTests.InboxFixture([.. own, foreign]);
        var query = new Query();
        var owner = AccessorFor("user:owner", [SalesOwners]);

        var page = await query.PendingApprovalsForMeAsync(2, null, fixture.Service, Codec, owner);
        var rest = await query.PendingApprovalsForMeAsync(2, page.NextCursor, fixture.Service, Codec, owner);

        page.Items.Concat(rest.Items).Select(i => i.Id).Order().ShouldBe(own.Select(r => r.Id).Order());
        page.Items.Concat(rest.Items).ShouldNotContain(i => i.Id == foreign.Id);

        // the same caller in tenant-b cannot continue the tenant-a cursor
        var otherTenant = AccessorFor("user:owner", [SalesOwners], tenant: "tenant-b");
        (await CaptureAsync(() => query.PendingApprovalsForMeAsync(2, page.NextCursor, fixture.Service, Codec, otherTenant)))
            .Errors[0].Code.ShouldBe("INVALID_CURSOR");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Schema_Uses_After_And_No_Offset_On_Both_Fields()
    {
        var services = new ServiceCollection();
        services.AddGraphQLServer().AddQueryType<Query>().AddMutationType<Mutation>();
        var executor = await services.BuildServiceProvider()
            .GetRequiredService<HotChocolate.Execution.IRequestExecutorProvider>().GetExecutorAsync();
        var doc = HotChocolate.Language.Utf8GraphQLParser.Parse(executor.Schema.ToString());
        var query = doc.Definitions.OfType<HotChocolate.Language.ObjectTypeDefinitionNode>().Single(o => o.Name.Value == "Query");

        foreach (var name in new[] { "myAccessRequests", "pendingApprovalsForMe" })
        {
            var field = query.Fields.Single(f => f.Name.Value == name);
            field.Arguments.Select(a => a.Name.Value).ShouldNotContain("offset");
            field.Arguments.Select(a => a.Name.Value).ShouldContain("after");
            field.Type.NamedType().Name.Value.ShouldBe("ConsentRequestsPage");
        }
    }
}
