using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance.Grants;
using HotChocolate;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// <c>myActiveConsents</c> pages through the grant list service: store-side bounded keyset pages and signed cursors bound to the
/// tenant, the caller, the GraphQL route and the table filter.
/// </summary>
public sealed class MyActiveConsentsPagingTests
{
    private const string Sentinel = "SENTINEL-9f3a";

    private static MyActiveConsentsHarness HarnessWith(int count) =>
        new(Enumerable.Range(0, count).Select(static _ => MyActiveConsentsHarness.Grant()));

    private static IOptions<GatewayOptions> Gateway(int maxRows) =>
        Options.Create(new GatewayOptions { GraphQL = new GraphQLOptions { MaxResponseRows = maxRows } });

    private static async Task<GraphQLException> FailureAsync(Func<Task> call) => await Should.ThrowAsync<GraphQLException>(call);

    private static string ValidCursor(MyActiveConsentsHarness h, ListCursorBinding binding) => h.Codec.Encode(Guid.NewGuid().ToString("D"), binding);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Reads_one_store_page_of_at_most_first_rows_with_600_grants()
    {
        var h = HarnessWith(600);

        var page = await h.RunAsync(first: 7);

        page.Items.Count.ShouldBe(7);
        page.NextCursor.ShouldNotBeNull();
        h.Grants.Queries.ShouldHaveSingleItem().PageSize.ShouldBe(7);
        h.Grants.Queries[0].GrantKind.ShouldBeNull();
        h.Grants.Queries[0].IncludeInactive.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Default_first_is_100_and_clamped_to_500_and_MaxResponseRows()
    {
        var h = HarnessWith(600);

        (await h.RunAsync()).Items.Count.ShouldBe(100);
        (await h.RunAsync(first: 5000)).Items.Count.ShouldBe(500);
        (await h.RunAsync(first: 5000, gateway: Gateway(40))).Items.Count.ShouldBe(40);
        (await h.RunAsync(gateway: Gateway(40))).Items.Count.ShouldBe(40);

        h.Grants.Queries.Select(static q => q.PageSize).ShouldBe([100, 500, 40, 40]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task First_int_max_clamps_to_cap_and_reads_once()
    {
        var h = HarnessWith(600);

        var page = await h.RunAsync(first: int.MaxValue);

        page.Items.Count.ShouldBe(500);
        h.Grants.Queries.ShouldHaveSingleItem().PageSize.ShouldBe(500);
    }

    [Fact]
    public async Task First_zero_returns_empty_page_without_store_read()
    {
        var h = HarnessWith(3);

        var page = await h.RunAsync(first: 0);

        page.Items.ShouldBeEmpty();
        page.NextCursor.ShouldBeNull();
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task First_negative_is_INVALID_QUERY()
    {
        var h = HarnessWith(3);

        var ex = await FailureAsync(() => h.RunAsync(first: -1));

        ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_QUERY");
        ex.Errors[0].Message.ShouldBe("Argument 'first' must not be negative.");
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Two_pages_follow_nextCursor_without_duplicates()
    {
        var h = HarnessWith(5);

        var first = await h.RunAsync(first: 3);
        var second = await h.RunAsync(first: 3, after: first.NextCursor);

        first.Items.Count.ShouldBe(3);
        second.Items.Count.ShouldBe(2);
        second.NextCursor.ShouldBeNull();
        first.Items.Concat(second.Items).Select(static i => i.Id).Distinct().Count().ShouldBe(5);
        first.Items.Concat(second.Items).Select(static i => i.Id).ShouldBe(h.Stored.OrderBy(static c => c.Id).Select(static c => c.Id));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Rest_route_cursor_is_INVALID_CURSOR()
    {
        var h = HarnessWith(2);
        var rest = ValidCursor(h, MyActiveConsentsHarness.Binding("tenant-a", MyActiveConsentsHarness.UserSid, "grants.list:Self"));

        var ex = await FailureAsync(() => h.RunAsync(after: rest));

        ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_CURSOR");
        ex.Errors[0].Message.ShouldBe("The cursor is invalid.");
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_of_other_caller_or_tenant_is_INVALID_CURSOR()
    {
        var h = HarnessWith(2);
        var otherCaller = ValidCursor(h, MyActiveConsentsHarness.Binding("tenant-a", "S-1-5-21-OTHER"));
        var otherTenant = ValidCursor(h, MyActiveConsentsHarness.Binding("tenant-b", MyActiveConsentsHarness.UserSid));

        foreach (var cursor in new[] { otherCaller, otherTenant })
        {
            var ex = await FailureAsync(() => h.RunAsync(after: cursor));
            ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_CURSOR");
        }

        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_with_changed_table_is_INVALID_CURSOR()
    {
        var h = HarnessWith(2);
        var forOrders = ValidCursor(h, MyActiveConsentsHarness.Binding("tenant-a", MyActiveConsentsHarness.UserSid, table: GrantListHarness.Orders));

        var otherTable = await FailureAsync(() => h.RunAsync(table: GrantListHarness.Payroll.ToString(), after: forOrders));
        var noTable = await FailureAsync(() => h.RunAsync(after: forOrders));
        var same = await h.RunAsync(table: GrantListHarness.Orders.ToString(), after: forOrders);

        otherTable.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_CURSOR");
        noTable.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_CURSOR");
        same.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Tampered_or_non_guid_cursor_is_INVALID_CURSOR()
    {
        var h = HarnessWith(2);
        var binding = MyActiveConsentsHarness.Binding("tenant-a", MyActiveConsentsHarness.UserSid);
        var valid = ValidCursor(h, binding);
        var parts = valid.Split('.');
        var tampered = $"{parts[0]}.{parts[1]}A.{parts[2]}";
        var nonGuid = h.Codec.Encode("not-a-guid", binding);
        var wrongFormat = h.Codec.Encode(Guid.NewGuid().ToString("N"), binding);

        foreach (var cursor in new[] { tampered, nonGuid, wrongFormat, "garbage", string.Empty })
        {
            var ex = await FailureAsync(() => h.RunAsync(after: cursor));
            ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("INVALID_CURSOR");
            ex.Errors[0].Message.ShouldBe("The cursor is invalid.");
        }

        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invisible_table_is_NOT_FOUND_without_store_read()
    {
        var h = HarnessWith(2);

        var ex = await FailureAsync(() => h.RunAsync(table: GrantListHarness.HiddenTable.ToString()));

        ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("NOT_FOUND");
        ex.Errors[0].Message.ShouldBe("The requested resource was not found.");
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Nonexistent_and_invisible_table_return_identical_error()
    {
        var h = HarnessWith(2);

        var missing = await FailureAsync(() => h.RunAsync(table: GrantListHarness.Missing.ToString()));
        var hidden = await FailureAsync(() => h.RunAsync(table: GrantListHarness.HiddenTable.ToString()));
        var foreign = await FailureAsync(() => h.RunAsync(table: GrantListHarness.ForeignTenantTable.ToString()));

        foreach (var ex in new[] { hidden, foreign })
        {
            ex.Errors[0].Code.ShouldBe(missing.Errors[0].Code);
            ex.Errors[0].Message.ShouldBe(missing.Errors[0].Message);
            (ex.Errors[0].Extensions?.Count ?? 0).ShouldBe(missing.Errors[0].Extensions?.Count ?? 0);
        }

        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_is_not_decoded_before_authorization()
    {
        var h = HarnessWith(2);
        var foreign = ValidCursor(h, MyActiveConsentsHarness.Binding("tenant-b", "S-1-5-21-OTHER"));

        var ex = await FailureAsync(() => h.RunAsync(table: GrantListHarness.HiddenTable.ToString(), after: foreign));

        ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("NOT_FOUND");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Forbidden_scope_is_FORBIDDEN()
    {
        var h = HarnessWith(2);
        var principal = MyActiveConsentsHarness.Principal();
        var unauthenticatedContext = new SecurityPrincipalContext
        {
            UserSid = new Sid(MyActiveConsentsHarness.UserSid),
            TenantId = MyActiveConsentsHarness.TenantA,
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            Principal = principal,
            IsAuthenticated = false
        };

        var ex = await FailureAsync(() => h.RunAsync(principal, requestContext: unauthenticatedContext));

        ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("FORBIDDEN");
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unauthenticated_is_UNAUTHORIZED()
    {
        var h = HarnessWith(2);

        var anonymous = await FailureAsync(() => h.RunAsync(new ClaimsPrincipal(new ClaimsIdentity())));
        var noTenant = await FailureAsync(() => h.RunAsync(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, MyActiveConsentsHarness.UserSid)], "TestAuth"))));

        anonymous.Errors.ShouldHaveSingleItem().Code.ShouldBe("UNAUTHORIZED");
        noTenant.Errors.ShouldHaveSingleItem().Code.ShouldBe("UNAUTHORIZED");
        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Blank_table_is_invalid_table()
    {
        var h = HarnessWith(2);

        foreach (var table in new[] { string.Empty, "  ", "not-a-valid-table" })
        {
            var ex = await FailureAsync(() => h.RunAsync(table: table));
            ex.Errors.ShouldHaveSingleItem().Code.ShouldBe("BAD_REQUEST");
            ex.Errors[0].Message.ShouldBe("The table identifier is invalid.");
        }

        h.Grants.Queries.ShouldBeEmpty();
    }

    [Fact]
    public async Task GroupsTruncated_is_reported_from_scope()
    {
        var h = HarnessWith(1);
        var groups = Enumerable.Range(0, 300).Select(static i => $"S-1-5-21-9000-{i:D4}").ToList();

        var truncated = await h.RunAsync(MyActiveConsentsHarness.Principal(groups: groups));
        var within = await h.RunAsync(MyActiveConsentsHarness.Principal(groups: groups.Take(3)), first: 0);

        truncated.GroupsTruncated.ShouldBeTrue();
        within.GroupsTruncated.ShouldBeFalse();
        h.Grants.Queries[0].Grantees!.Count.ShouldBe(ConsentPageQuery.MaxGranteeFilterCount);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Caller_comes_from_security_context_not_arguments()
    {
        var h = HarnessWith(2);
        var other = new Sid("S-1-5-21-CTX-1");
        var requestContext = GrantListHarness.Context(other.Value);

        var page = await h.RunAsync(MyActiveConsentsHarness.Principal(), table: GrantListHarness.Orders.ToString(), first: 1, requestContext: requestContext);

        var query = h.Grants.Queries.ShouldHaveSingleItem();
        query.Grantees.ShouldBe([other.Value]);
        query.Grantee.ShouldBeNull();
        query.Table.ShouldBe(GrantListHarness.Orders);
        h.Codec.TryDecode(page.NextCursor, MyActiveConsentsHarness.Binding("tenant-a", other.Value, table: GrantListHarness.Orders), out _).ShouldBeTrue();
        h.Codec.TryDecode(page.NextCursor, MyActiveConsentsHarness.Binding("tenant-a", MyActiveConsentsHarness.UserSid, table: GrantListHarness.Orders), out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Session_principal_override_uses_override_tenant_and_sid()
    {
        var h = HarnessWith(2);
        var overridePrincipal = MyActiveConsentsHarness.Principal("S-1-5-21-OVR", "tenant-o");
        var httpPrincipal = MyActiveConsentsHarness.Principal();
        var httpContext = GrantListHarness.Context(MyActiveConsentsHarness.UserSid);

        var page = await h.RunAsync(
            httpPrincipal,
            first: 1,
            resolverContext: MyActiveConsentsHarness.SessionOverride(overridePrincipal),
            requestContext: httpContext);

        var query = h.Grants.Queries.ShouldHaveSingleItem();
        query.Tenant.Value.ShouldBe("tenant-o");
        query.Grantees.ShouldBe(["S-1-5-21-OVR"]);
        h.Codec.TryDecode(page.NextCursor, MyActiveConsentsHarness.Binding("tenant-o", "S-1-5-21-OVR"), out _).ShouldBeTrue();
        h.Codec.TryDecode(page.NextCursor, MyActiveConsentsHarness.Binding("tenant-a", MyActiveConsentsHarness.UserSid), out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admin_and_service_principal_roles_still_get_subject_set_only()
    {
        var h = HarnessWith(1);
        var admin = MyActiveConsentsHarness.Principal(groups: ["S-1-5-21-9000-0001"], roles: ["GovernanceAdmin", "TenantAdmin"]);
        var servicePrincipal = MyActiveConsentsHarness.Principal(
            groups: ["S-1-5-21-9000-0001"],
            roles: ["Consent.Read.All"],
            extra: [new Claim("azp", "client-1"), new Claim("idtyp", "app")]);

        await h.RunAsync(admin);
        await h.RunAsync(servicePrincipal);

        h.Grants.Queries.Count.ShouldBe(2);
        foreach (var query in h.Grants.Queries)
        {
            query.Grantees.ShouldBe([MyActiveConsentsHarness.UserSid, "S-1-5-21-9000-0001"]);
            query.Grantee.ShouldBeNull();
            query.DomainId.ShouldBeNull();
            query.GranteeType.ShouldBeNull();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invalid_cursor_and_invalid_table_errors_do_not_echo_input()
    {
        var h = HarnessWith(2);

        var badCursor = await FailureAsync(() => h.RunAsync(after: Sentinel));
        var badTable = await FailureAsync(() => h.RunAsync(table: Sentinel));
        var negative = await FailureAsync(() => h.RunAsync(first: -4242));

        foreach (var ex in new[] { badCursor, badTable, negative })
        {
            var error = ex.Errors.ShouldHaveSingleItem();
            error.Message.ShouldNotContain(Sentinel);
            error.Message.ShouldNotContain("4242");
            error.Exception.ShouldBeNull();
            foreach (var extension in error.Extensions ?? new Dictionary<string, object?>())
            {
                $"{extension.Key}={extension.Value}".ShouldNotContain(Sentinel);
                $"{extension.Key}={extension.Value}".ShouldNotContain("4242");
            }
        }
    }
}
