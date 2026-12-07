namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ExternalCatalogCursorSecurityTests
{
    private const string PersistentSigningKey = "01234567890123456789012345678901-external-cursor";

    private static ClaimsPrincipal User(string sid = "S-1-5-21-SEC-USER", string tenant = "tenant-a", string? role = null)
    {
        var roles = role is null ? Array.Empty<string>() : [role];
        return ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(tenant, sid, scopes: ExternalApiPermissions.CatalogRead, roles: roles);
    }

    private static string ReplaceSegment(string cursor, int index, string newValue)
    {
        PageCursor.TryDecode(cursor, ExternalCatalogCursor.MaxCursorLength, out var raw).ShouldBeTrue();
        var parts = raw.Split('|');
        parts.Length.ShouldBe(5);
        parts[index] = newValue;
        return PageCursor.Encode(string.Join('|', parts));
    }

    [Fact]
    public async Task Cursor_ForgedCount_Is400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        harness.AddTable("pg", "t2");
        var user = User();

        var p1 = (await harness.ListObjectsAsync(user, pageSize: 1)).ReadJson();
        var cursor = p1.GetProperty("nextCursor").GetString()!;
        var forged = ReplaceSegment(cursor, 2, "999999");

        var resp = await harness.ListObjectsAsync(user, pageSize: 1, cursor: forged);
        resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        resp.Body.ShouldContain("INVALID_CURSOR");
    }

    [Fact]
    public async Task Cursor_TamperedMac_Is400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        harness.AddTable("pg", "t2");
        var user = User();

        var p1 = (await harness.ListObjectsAsync(user, pageSize: 1)).ReadJson();
        var cursor = p1.GetProperty("nextCursor").GetString()!;
        PageCursor.TryDecode(cursor, ExternalCatalogCursor.MaxCursorLength, out var raw).ShouldBeTrue();
        var parts = raw.Split('|');
        var mac = parts[4];
        parts[4] = (mac[0] == 'A' ? 'B' : 'A') + mac[1..];
        var tampered = PageCursor.Encode(string.Join('|', parts));

        var resp = await harness.ListObjectsAsync(user, pageSize: 1, cursor: tampered);
        resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        resp.Body.ShouldContain("INVALID_CURSOR");
    }

    [Fact]
    public async Task Cursor_OtherTenant_Is400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1", ownerTenantId: "tenant-a");
        harness.AddTable("pg", "t2", ownerTenantId: "tenant-a");

        var userA = User(tenant: "tenant-a");
        var userB = User(tenant: "tenant-b");

        var p1 = (await harness.ListObjectsAsync(userA, pageSize: 1)).ReadJson();
        var cursor = p1.GetProperty("nextCursor").GetString()!;

        var replay = await harness.ListObjectsAsync(userB, pageSize: 1, cursor: cursor);
        replay.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        replay.Body.ShouldContain("INVALID_CURSOR");
    }

    [Fact]
    public async Task Cursor_OtherCaller_Is400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        harness.AddTable("pg", "t2");

        var alice = User(sid: "S-1-5-21-ALICE");
        var bob = User(sid: "S-1-5-21-BOB");
        var aliceElevated = User(sid: "S-1-5-21-ALICE", role: "GovernanceAdmin");

        var p1 = (await harness.ListObjectsAsync(alice, pageSize: 1)).ReadJson();
        var cursor = p1.GetProperty("nextCursor").GetString()!;

        (await harness.ListObjectsAsync(bob, pageSize: 1, cursor: cursor)).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await harness.ListObjectsAsync(aliceElevated, pageSize: 1, cursor: cursor)).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Cursor_EveryFilterChangeBreaksBinding()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        var user = User();
        var key = ExternalCatalogCursor.ResolvePersistentKey(
            new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = PersistentSigningKey } } })!;

        var baseQuery = new ExternalCatalogListQuery(
            Kind: "table",
            Domain: "sales",
            Schema: "dbo",
            Owner: "Alice",
            Tag: "finance",
            ProtectionClass: "CONFIDENTIAL",
            Pii: true,
            SinceSeq: 5,
            AccessStatus: "granted",
            Q: "orders");

        var baseBinding = ExternalCatalogCursor.ComputeBinding(baseQuery, "table", DiscoveryAccessState.Granted, "orders", new TenantId("tenant-a"), user);
        var cursor = ExternalCatalogCursor.Encode("sales.dbo.orders", 10, baseBinding, key);

        var mutations = new (string Name, ExternalCatalogListQuery Query)[]
        {
            ("q", baseQuery with { Q = "other" }),
            ("accessStatus", baseQuery with { AccessStatus = "none" }),
            ("kind", baseQuery with { Kind = "view" }),
            ("domain", baseQuery with { Domain = "hr" }),
            ("schema", baseQuery with { Schema = "public" }),
            ("owner", baseQuery with { Owner = "Bob" }),
            ("tag", baseQuery with { Tag = "pii" }),
            ("protectionClass", baseQuery with { ProtectionClass = "INTERNAL" }),
            ("pii", baseQuery with { Pii = false }),
            ("sinceSeq", baseQuery with { SinceSeq = 6 })
        };

        foreach (var (name, mutated) in mutations)
        {
            var resp = await harness.GetReader().ListObjectsAsync(user, new TenantId("tenant-a"), mutated with { Cursor = cursor });
            resp.IsSuccess.ShouldBeFalse(name);
            resp.Error!.StatusCode.ShouldBe(400, name);
            resp.Error.Code.ShouldBe("INVALID_CURSOR", name);
        }
    }

    [Fact]
    public async Task Cursor_OffsetAndV1_Are400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        var user = User();

        var offsetCursor = PageCursor.Encode("1.abc");
        var v1Cursor = PageCursor.Encode("v1|pg.dbo.t1|1|abc|sig");
        var overLength = "c1." + new string('A', 510);

        foreach (var bad in new[] { offsetCursor, v1Cursor, overLength, "not-c1-prefix", string.Empty })
        {
            var resp = await harness.ListObjectsAsync(user, pageSize: 1, cursor: bad);
            resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest, bad);
            resp.Body.ShouldContain("INVALID_CURSOR", Case.Sensitive, bad);
        }
    }

    [Fact]
    public async Task Cursor_NegativeOrHugeCount_Is400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        harness.AddTable("pg", "t2");
        var user = User();

        var key = ExternalCatalogCursor.ResolvePersistentKey(
            new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = PersistentSigningKey } } })!;
        var binding = ExternalCatalogCursor.ComputeBinding(new ExternalCatalogListQuery(), null, null, null, new TenantId("tenant-a"), user);

        // Even with a valid MAC over a negative/non-numeric/overflow count, decode rejects it.
        var negCountCursor = ExternalCatalogCursor.Encode("pg.dbo.t1", -5, binding, key);
        PageCursor.TryDecode(negCountCursor, ExternalCatalogCursor.MaxCursorLength, out var raw).ShouldBeTrue();
        var parts = raw.Split('|');
        parts[2].ShouldBeEmpty(); // Encode clamps/omits negative count; craft signed invalid counts directly:
        ExternalCatalogCursor.TryDecode(PageCursor.Encode($"v2|pg.dbo.t1|-1|{binding}|sig"), binding, key, out _, out _).ShouldBeFalse();
        ExternalCatalogCursor.TryDecode(PageCursor.Encode($"v2|pg.dbo.t1|99999999999999999999|{binding}|sig"), binding, key, out _, out _).ShouldBeFalse();
        ExternalCatalogCursor.TryDecode(PageCursor.Encode($"v2|pg.dbo.t1|abc|{binding}|sig"), binding, key, out _, out _).ShouldBeFalse();

        var p1 = (await harness.ListObjectsAsync(user, pageSize: 1)).ReadJson();
        var realCursor = p1.GetProperty("nextCursor").GetString()!;
        foreach (var badCount in new[] { "-1", "99999999999999999999", "notanumber" })
        {
            var mutated = ReplaceSegment(realCursor, 2, badCount);
            var resp = await harness.ListObjectsAsync(user, pageSize: 1, cursor: mutated);
            resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
            resp.Body.ShouldContain("INVALID_CURSOR");
        }
    }

    [Fact]
    public async Task Cursor_ErrorBodyDoesNotEchoCursor()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        harness.AddTable("pg", "t1");
        harness.AddTable("pg", "t2");
        var user = User();

        const string sentinel = "SENTINEL_CURSOR_VALUE_SHOULD_NEVER_BE_ECHOED";
        var bad = PageCursor.Encode(sentinel);
        var respBad = await harness.ListObjectsAsync(user, pageSize: 1, cursor: bad);
        respBad.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        respBad.Body.ShouldNotContain(sentinel);
        respBad.Body.ShouldNotContain(bad);

        var p1 = (await harness.ListObjectsAsync(user, pageSize: 1)).ReadJson();
        var valid = p1.GetProperty("nextCursor").GetString()!;
        var respMismatch = await harness.ListObjectsAsync(user, pageSize: 1, domain: "other", cursor: valid);
        respMismatch.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        respMismatch.Body.ShouldNotContain(valid);

        // Fixed error detail does not distinguish malformed vs mismatch.
        respBad.ReadJson().GetProperty("detail").GetString()
            .ShouldBe(respMismatch.ReadJson().GetProperty("detail").GetString());
    }

    [Fact]
    public void Cursor_BindingFieldsAreLengthPrefixed()
    {
        var user = User();
        var tenant = new TenantId("tenant-a");
        var q1 = new ExternalCatalogListQuery(Domain: "a|b", Schema: "c");
        var q2 = new ExternalCatalogListQuery(Domain: "a", Schema: "b|c");

        var m1 = ExternalCatalogCursor.FormatBindingMaterial(q1, null, null, null, tenant, "scope");
        var m2 = ExternalCatalogCursor.FormatBindingMaterial(q2, null, null, null, tenant, "scope");
        m1.ShouldNotBe(m2);

        var b1 = ExternalCatalogCursor.ComputeBinding(q1, null, null, null, tenant, user);
        var b2 = ExternalCatalogCursor.ComputeBinding(q2, null, null, null, tenant, user);
        b1.ShouldNotBe(b2);
    }

    [Fact]
    public void No_Key_Fails_Startup_Not_Unsigned()
    {
        // SEC-1620-2
        var noKey = new GatewayOptions { RestApi = new RestApiOptions() };

        Should.Throw<InvalidOperationException>(() => ExternalCatalogCursor.ResolvePersistentKey(noKey));
        Should.Throw<InvalidOperationException>(() =>
            ExternalCatalogCursor.ResolvePersistentKey(noKey, environment: new Autheris.Tests.Common.TestHostEnvironment("Production")));
        Should.Throw<InvalidOperationException>(() =>
            ExternalCatalogCursor.ResolvePersistentKey(
                new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "short" } } },
                environment: new Autheris.Tests.Common.TestHostEnvironment("Production")));

        // Development without a configured key still signs, with an ephemeral key.
        ExternalCatalogCursor.ResolvePersistentKey(noKey, environment: new Autheris.Tests.Common.TestHostEnvironment("Development"))
            .Length.ShouldBe(32);
    }

    [Fact]
    public async Task Unsigned_Cursor_Rejected()
    {
        // SEC-1620-2
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        for (var i = 0; i < 4; i++)
        {
            harness.AddTable("pg", $"t_{i:00}");
        }

        var user = User();
        var p1 = await harness.ListObjectsAsync(user, pageSize: 2);
        p1.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var cursor = p1.ReadJson().GetProperty("nextCursor").GetString()!;
        cursor.ShouldNotBeNull();

        // A cursor with an empty MAC (the shape of the former unkeyed cursor) is rejected for every count variant.
        foreach (var unsigned in new[] { ReplaceSegment(ReplaceSegment(cursor, 4, string.Empty), 2, string.Empty), ReplaceSegment(cursor, 4, string.Empty) })
        {
            var resp = await harness.ListObjectsAsync(user, pageSize: 2, cursor: unsigned);
            resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
            resp.Body.ShouldContain("INVALID_CURSOR");
        }

        // A v1-style cursor (other version, no MAC) is rejected as well.
        PageCursor.TryDecode(cursor, ExternalCatalogCursor.MaxCursorLength, out var raw).ShouldBeTrue();
        var v1 = PageCursor.Encode("v1" + raw[2..]);
        (await harness.ListObjectsAsync(user, pageSize: 2, cursor: v1)).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task TotalCount_Not_Taken_From_Unsigned_Cursor()
    {
        // SEC-1620-9
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey);
        for (var i = 0; i < 5; i++)
        {
            harness.AddTable("pg", $"t_{i:00}");
        }

        var user = User();
        var cursor = (await harness.ListObjectsAsync(user, pageSize: 2)).ReadJson().GetProperty("nextCursor").GetString()!;

        // An injected count with the MAC removed must not be accepted (and so never reaches totalCount).
        var injected = ReplaceSegment(ReplaceSegment(cursor, 2, "999"), 4, string.Empty);
        var resp = await harness.ListObjectsAsync(user, pageSize: 2, cursor: injected);
        resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        resp.Body.ShouldNotContain("999");

        // The genuine, signed cursor reports the real count.
        var genuine = await harness.ListObjectsAsync(user, pageSize: 2, cursor: cursor);
        genuine.StatusCode.ShouldBe(StatusCodes.Status200OK);
        genuine.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(5);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Cursor_HiddenTableWithActiveConsent_OmittedFromItemsTotalCountAndNextCursor(bool useSnapshot)
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey, catalogSnapshot: useSnapshot);
        var hiddenStart = harness.AddTable("dom", "a_hidden_consented", hidden: true);
        var vis1 = harness.AddTable("dom", "b_visible_01", hidden: false);
        var vis2 = harness.AddTable("dom", "c_visible_02", hidden: false);
        var hiddenMid = harness.AddTable("dom", "d_hidden_consented", hidden: true);
        var vis3 = harness.AddTable("dom", "e_visible_03", hidden: false);
        harness.AddTable("dom", "f_hidden_unconsented", hidden: true);
        var vis4 = harness.AddTable("dom", "g_visible_04", hidden: false);
        var hiddenEnd = harness.AddTable("dom", "h_hidden_consented", hidden: true);

        const string userSid = "S-1-5-21-ALICE";
        var consentedIds = new HashSet<TableIdentifier>
        {
            hiddenStart.Identifier,
            vis1.Identifier,
            vis2.Identifier,
            hiddenMid.Identifier,
            vis3.Identifier,
            vis4.Identifier,
            hiddenEnd.Identifier
        };
        foreach (var table in harness.Tables.Tables.Where(t => consentedIds.Contains(t.Identifier)))
        {
            harness.Consents.Consents.Add(new Consent
            {
                Id = Guid.NewGuid(),
                TableId = table.Table.Id,
                TableIdentifier = table.Identifier,
                TenantId = new TenantId("tenant-a"),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(userSid),
                ValidFrom = ExternalCatalogTestHarness.FixedNow.AddDays(-1),
                ValidTo = ExternalCatalogTestHarness.FixedNow.AddDays(1),
                ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
            });
        }

        harness.Pdp.Decide = req => consentedIds.Contains(req.Object.Identifier)
            ? TableAccessDecision.Allowed(
                req.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(),
                hasUnconstrainedColumnAllow: true)
            : TableAccessDecision.Denied(req.Object.Identifier, "Denied");

        var user = User(sid: userSid);
        string[] expectedIds =
        [
            vis1.Identifier.ToString(),
            vis2.Identifier.ToString(),
            vis3.Identifier.ToString(),
            vis4.Identifier.ToString()
        ];

        foreach (var (accessStatus, q) in new (string? AccessStatus, string? Q)[]
        {
            (null, null),
            ("granted", null),
            (null, "dom"),
            ("granted", "dom")
        })
        {
            var p1 = await harness.ListObjectsAsync(user, pageSize: 2, accessStatus: accessStatus, q: q);
            p1.StatusCode.ShouldBe(StatusCodes.Status200OK);
            p1.Body.ShouldNotContain("hidden_");
            var j1 = p1.ReadJson();
            j1.GetProperty("totalCount").GetInt32().ShouldBe(4);
            j1.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("objectId").GetString()!)
                .ShouldBe(expectedIds[..2]);
            var cursor = j1.GetProperty("nextCursor").GetString();
            cursor.ShouldNotBeNullOrWhiteSpace();

            var p2 = await harness.ListObjectsAsync(user, pageSize: 2, cursor: cursor, accessStatus: accessStatus, q: q);
            p2.StatusCode.ShouldBe(StatusCodes.Status200OK);
            p2.Body.ShouldNotContain("hidden_");
            var j2 = p2.ReadJson();
            j2.GetProperty("totalCount").GetInt32().ShouldBe(4);
            j2.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("objectId").GetString()!)
                .ShouldBe(expectedIds[2..]);
            (!j2.TryGetProperty("nextCursor", out var next) || next.ValueKind == System.Text.Json.JsonValueKind.Null).ShouldBeTrue();
        }
    }

    [Fact]
    public async Task Cursor_AdminAndOwner_PageOverHiddenTables_WhileUnownedConsentedHiddenStaysOmitted()
    {
        await using var harness = ExternalCatalogTestHarness.Create(cursorSigningKey: PersistentSigningKey, catalogSnapshot: true);
        var hiddenOwned = harness.AddTable("dom", "a_hidden_owned", hidden: true);
        var hiddenUnownedConsented = harness.AddTable("dom", "b_hidden_unowned_consented", hidden: true);
        var vis1 = harness.AddTable("dom", "c_visible_01", hidden: false);
        var vis2 = harness.AddTable("dom", "d_visible_02", hidden: false);

        const string ownerSid = "S-1-5-21-OWNER";
        harness.Owners.AssignOwner(hiddenOwned.Identifier, ownerSid, "Owner");
        foreach (var table in new[] { hiddenOwned, hiddenUnownedConsented, vis1, vis2 })
        {
            harness.Consents.Consents.Add(new Consent
            {
                Id = Guid.NewGuid(),
                TableId = table.Table.Id,
                TableIdentifier = table.Identifier,
                TenantId = new TenantId("tenant-a"),
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(ownerSid),
                ValidFrom = ExternalCatalogTestHarness.FixedNow.AddDays(-1),
                ValidTo = ExternalCatalogTestHarness.FixedNow.AddDays(1),
                ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
            });
        }

        var owner = User(sid: ownerSid);
        var ownerPage1 = (await harness.ListObjectsAsync(owner, pageSize: 2)).ReadJson();
        ownerPage1.GetProperty("totalCount").GetInt32().ShouldBe(3);
        var ownerItems1 = ownerPage1.GetProperty("items").EnumerateArray().ToList();
        ownerItems1.Select(static i => i.GetProperty("objectId").GetString()).ShouldBe([hiddenOwned.Identifier.ToString(), vis1.Identifier.ToString()]);
        ownerItems1[0].GetProperty("hidden").GetBoolean().ShouldBeTrue();
        ownerItems1[1].GetProperty("hidden").GetBoolean().ShouldBeFalse();

        var ownerCursor = ownerPage1.GetProperty("nextCursor").GetString()!;
        var ownerPage2 = (await harness.ListObjectsAsync(owner, pageSize: 2, cursor: ownerCursor)).ReadJson();
        ownerPage2.GetProperty("totalCount").GetInt32().ShouldBe(3);
        ownerPage2.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("objectId").GetString()).ShouldBe([vis2.Identifier.ToString()]);
        (!ownerPage2.TryGetProperty("nextCursor", out var ownerNext) || ownerNext.ValueKind == System.Text.Json.JsonValueKind.Null).ShouldBeTrue();

        var admin = User(sid: "S-1-5-21-ADMIN", role: "GovernanceAdmin");
        var adminPage1 = (await harness.ListObjectsAsync(admin, pageSize: 2)).ReadJson();
        adminPage1.GetProperty("totalCount").GetInt32().ShouldBe(4);
        var adminItems1 = adminPage1.GetProperty("items").EnumerateArray().ToList();
        adminItems1.Select(static i => i.GetProperty("objectId").GetString())
            .ShouldBe([hiddenOwned.Identifier.ToString(), hiddenUnownedConsented.Identifier.ToString()]);
        adminItems1.ShouldAllBe(i => i.GetProperty("hidden").GetBoolean());

        var adminCursor = adminPage1.GetProperty("nextCursor").GetString()!;
        var adminPage2 = (await harness.ListObjectsAsync(admin, pageSize: 2, cursor: adminCursor)).ReadJson();
        adminPage2.GetProperty("totalCount").GetInt32().ShouldBe(4);
        adminPage2.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("objectId").GetString())
            .ShouldBe([vis1.Identifier.ToString(), vis2.Identifier.ToString()]);
        (!adminPage2.TryGetProperty("nextCursor", out var adminNext) || adminNext.ValueKind == System.Text.Json.JsonValueKind.Null).ShouldBeTrue();

        (await harness.ListObjectsAsync(owner, pageSize: 2, cursor: adminCursor)).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }
}
