namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>The common cursor, limit and envelope convention on the consent list routes.</summary>
public sealed class ConsentPagingConventionTests
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private static readonly Sid AliceSid = new("S-1-5-21-700-1001");
    private static readonly Sid BobSid = new("S-1-5-21-700-1002");
    private static readonly TableIdentifier OrdersTable = new("sales", "dbo", "orders");

    private static ClaimsPrincipal Person(Sid sid, string tenant = TenantA) =>
        ConsentApiTestHarness.BuildPrincipal("user", tenant, sid.Value, roles: ["reader"]);

    private static Consent Grant(int n, Sid grantee, string tenant = TenantA, bool revoked = false, PermissionGrantKind kind = PermissionGrantKind.Data) => new()
    {
        // Ids ascend with n, so the keyset order of the store is the seeding order.
        Id = new Guid(n, 0, 0, new byte[8]),
        TableIdentifier = OrdersTable,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = grantee,
        GrantKind = kind,
        ValidFrom = ConsentApiTestHarness.FixedNow.AddDays(-1),
        ValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
        IsRevoked = revoked,
        TenantId = new TenantId(tenant),
    };

    private static void SeedGrants(ConsentApiTestHarness harness, int count, Sid grantee)
    {
        for (var i = 1; i <= count; i++)
        {
            harness.Store.Consents.Add(Grant(i, grantee));
        }
    }

    private static List<Guid> Ids(ExecutedEndpointResponse response) =>
        response.ReadJson().GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("id").GetGuid()).ToList();

    private static string? NextCursor(ExecutedEndpointResponse response) =>
        response.ReadJson().GetProperty("nextCursor").GetString();

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cursor_Replayed_On_Other_Route_Tenant_Filter_Returns_400()
    {
        await using var harness = ConsentApiTestHarness.Create();
        SeedGrants(harness, 3, AliceSid);
        harness.Store.Consents.Add(Grant(10, AliceSid, TenantB));
        var alice = Person(AliceSid);

        var first = await harness.ListGrantsAsync(alice, query: [("limit", "1")]);
        first.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var cursor = NextCursor(first)!;
        cursor.ShouldNotBeNullOrEmpty();

        // the same caller, route and filter continues
        (await harness.ListGrantsAsync(alice, query: [("limit", "1"), ("cursor", cursor)])).StatusCode.ShouldBe(StatusCodes.Status200OK);

        var replays = new Dictionary<string, ExecutedEndpointResponse>
        {
            ["other filter"] = await harness.ListGrantsAsync(alice, kind: "data", query: [("limit", "1"), ("cursor", cursor), ("kind", "data")]),
            ["other tenant"] = await harness.ListGrantsAsync(Person(AliceSid, TenantB), query: [("limit", "1"), ("cursor", cursor)]),
            ["other caller"] = await harness.ListGrantsAsync(Person(BobSid), query: [("limit", "1"), ("cursor", cursor)]),
            ["other route"] = await harness.ListRequestsAsync(alice, ("limit", "1"), ("cursor", cursor)),
            ["tampered"] = await harness.ListGrantsAsync(alice, query: [("limit", "1"), ("cursor", cursor[..^2] + (cursor[^2] == 'A' ? "B" : "A") + cursor[^1])]),
            ["garbage"] = await harness.ListGrantsAsync(alice, query: [("cursor", "not-a-cursor")]),
        };

        foreach (var (name, response) in replays)
        {
            response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest, name);
            response.Body.ShouldContain("INVALID_CURSOR", customMessage: name);
            response.Body.ShouldNotContain(cursor, customMessage: name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Grants_TotalCount_Absent()
    {
        await using var harness = ConsentApiTestHarness.Create();
        SeedGrants(harness, 3, AliceSid);
        var alice = Person(AliceSid);

        var first = await harness.ListGrantsAsync(alice, query: [("limit", "2")]);
        var last = await harness.ListGrantsAsync(alice, query: [("limit", "2"), ("cursor", NextCursor(first)!)]);
        var empty = await harness.ListGrantsAsync(Person(BobSid));

        foreach (var response in new[] { first, last, empty })
        {
            response.StatusCode.ShouldBe(StatusCodes.Status200OK);
            response.ReadJson().TryGetProperty("totalCount", out _).ShouldBeFalse();
            response.ReadJson().TryGetProperty("pageSize", out _).ShouldBeFalse();
            response.ReadJson().GetProperty("groupsTruncated").GetBoolean().ShouldBeFalse();
        }

        Ids(first).Count.ShouldBe(2);
        Ids(last).Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Events_SinceSeq_Only_Own_Tenant_Visible_Items()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var otherSystem = harness.RegisterExternalSystem(TenantA, "other-client", true);
        var tenantBSystem = harness.RegisterExternalSystem(TenantB, "tenant-b-client", true);
        var now = ConsentApiTestHarness.FixedNow;
        harness.Store.AddEvent(TenantA, 10, ConsentEventTypes.RequestCreated, "S-1-5-21-USER-1", "{}", now, harness.RegisteredSystemId);
        harness.Store.AddEvent(TenantA, 11, ConsentEventTypes.RequestCreated, "S-1-5-21-USER-2", "{}", now, otherSystem);
        harness.Store.AddEvent(TenantA, 12, ConsentEventTypes.RequestCreated, "S-1-5-21-USER-3", "{}", now, harness.RegisteredSystemId);
        harness.Store.AddEvent(TenantB, 13, ConsentEventTypes.RequestCreated, "S-1-5-21-USER-4", "{}", now, tenantBSystem);
        var reader = ConsentApiTestHarness.BuildAppPrincipal(TenantA, harness.RegisteredClientId, ExternalApiPermissions.ConsentRead);

        var feed = await harness.GetEventsAsync(reader, sinceSeq: 9);

        feed.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var json = feed.ReadJson();
        json.GetProperty("items").EnumerateArray().Select(static e => e.GetProperty("seq").GetInt64()).ToArray().ShouldBe([10L, 12L]);
        json.GetProperty("nextSinceSeq").GetInt64().ShouldBe(12);
        feed.Body.ShouldNotContain("S-1-5-21-USER-4");
        json.TryGetProperty("events", out _).ShouldBeFalse();
        json.TryGetProperty("nextSince", out _).ShouldBeFalse();

        // an empty page keeps the checkpoint instead of jumping to a tenant-wide high-water mark
        var empty = await harness.GetEventsAsync(reader, sinceSeq: 12);
        empty.ReadJson().GetProperty("items").GetArrayLength().ShouldBe(0);
        empty.ReadJson().GetProperty("nextSinceSeq").GetInt64().ShouldBe(12);

        // a checkpoint is a plain non-negative integer, a limit is 1..500
        foreach (var bad in new[] { "-1", "abc", "1.5", "99999999999999999999" })
        {
            var response = await harness.GetEventsAsync(reader, ("sinceSeq", bad));
            response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest, bad);
            response.Body.ShouldNotContain("99999999999999999999");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Page2_Reapplies_Authorization_After_Revocation()
    {
        await using var harness = ConsentApiTestHarness.Create();
        SeedGrants(harness, 3, AliceSid);
        var alice = Person(AliceSid);

        var first = await harness.ListGrantsAsync(alice, query: [("limit", "1")]);
        var cursor = NextCursor(first)!;
        Ids(first).ShouldBe([new Guid(1, 0, 0, new byte[8])]);

        // grant 2 is revoked between the pages: the cursor carries a position only, never a decision
        harness.Store.Consents.RemoveAll(c => c.Id == new Guid(2, 0, 0, new byte[8]));
        harness.Store.Consents.Add(Grant(2, AliceSid, revoked: true));

        var second = await harness.ListGrantsAsync(alice, query: [("limit", "5"), ("cursor", cursor)]);
        second.StatusCode.ShouldBe(StatusCodes.Status200OK);
        Ids(second).ShouldBe([new Guid(3, 0, 0, new byte[8])]);

        // a person without the caller's identity gets nothing from the same cursor, and the revoked grant stays hidden
        var other = await harness.ListGrantsAsync(Person(BobSid), query: [("limit", "5"), ("cursor", cursor)]);
        other.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Limit_200_Is_Honoured_On_Grants()
    {
        await using var harness = ConsentApiTestHarness.Create();
        SeedGrants(harness, 205, AliceSid);
        var alice = Person(AliceSid);

        var page = await harness.ListGrantsAsync(alice, query: [("limit", "200")]);

        page.StatusCode.ShouldBe(StatusCodes.Status200OK);
        Ids(page).Count.ShouldBe(200);
        NextCursor(page).ShouldNotBeNull();
        (await harness.ListGrantsAsync(alice)).ReadJson().GetProperty("items").GetArrayLength().ShouldBe(50);

        foreach (var bad in new[] { "0", "201", "-1", "abc", "" })
        {
            (await harness.ListGrantsAsync(alice, query: [("limit", bad)])).StatusCode.ShouldBe(StatusCodes.Status400BadRequest, bad);
        }
    }

    [Theory]
    [InlineData("grants", "pageSize")]
    [InlineData("grants", "offset")]
    [InlineData("requests", "pageSize")]
    [InlineData("requests", "updatedSince")]
    [InlineData("events", "since")]
    [InlineData("events", "pageSize")]
    [InlineData("events", "cursor")]
    public async Task Retired_Names_Return_400_Without_Echo(string route, string name)
    {
        await using var harness = ConsentApiTestHarness.Create();
        const string Value = "73917";
        var query = new[] { (name, Value) };
        var reader = ConsentApiTestHarness.BuildAppPrincipal(TenantA, harness.RegisteredClientId, ExternalApiPermissions.ConsentRead);

        var response = route switch
        {
            "grants" => await harness.ListGrantsAsync(Person(AliceSid), query: query),
            "requests" => await harness.ListRequestsAsync(Person(AliceSid), query),
            _ => await harness.GetEventsAsync(reader, query),
        };

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain("INVALID_QUERY");
        response.Body.ShouldNotContain(Value);
    }

    [Theory]
    [InlineData("yesterday")]
    [InlineData("2026-01-31")]
    [InlineData("2026-01-31T12:00:00")]
    [InlineData("1999-12-31T23:59:59Z")]
    [InlineData("2099-01-01T00:00:00Z")]
    public async Task Requests_UpdatedAfter_Invalid_Returns_400_Without_Echo(string value)
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await harness.ListRequestsAsync(Person(AliceSid), ("updatedAfter", value));

        response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        response.Body.ShouldContain("INVALID_QUERY");
        response.Body.ShouldNotContain(value);
    }

    [Fact]
    public async Task Requests_UpdatedAfter_Valid_Is_Accepted_And_Envelope_Has_No_Extra_Fields()
    {
        await using var harness = ConsentApiTestHarness.Create();

        var response = await harness.ListRequestsAsync(Person(AliceSid), ("updatedAfter", "2026-11-01T00:00:00Z"));

        response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        response.ReadJson().EnumerateObject().Select(static p => p.Name).Order().ToArray().ShouldBe(["items", "nextCursor"]);
    }
}
