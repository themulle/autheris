namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Catalog.ExternalCatalogRelationTestSupport;

/// <summary>Table relations in the external catalog show only tables and columns the caller can see, with counts after filtering.</summary>
[Trait("Category", "Security")]
public sealed class ExternalCatalogRelationsSecurityTests
{
    private const string Sid = "S-1-5-21-1541-1541-1541-1001";
    private const string OtherSid = "S-1-5-21-1541-1541-1541-1003";
    private const string OwnerSid = "S-1-5-21-1541-1541-1541-1002";
    private const string Key = ExternalCatalogRelationsTests.Key;

    private static ClaimsPrincipal Person(string sid = Sid) =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", sid, scopes: ExternalApiPermissions.CatalogRead);

    private static TableMetadata Add(
        ExternalCatalogTestHarness harness,
        string name,
        string tenant = "tenant-a",
        bool hidden = false,
        params (string Name, bool Sensitive, bool Hidden)[] columns) =>
        harness.AddTable(
            "pg", name, ownerTenantId: tenant, hidden: hidden,
            columns: columns.Length > 0
                ? columns
                : [("id", false, false), ("customer_id", false, false), ("tenant_id", false, false)]);

    private static void Link(ExternalCatalogTestHarness harness, TableMetadata parent, TableMetadata child, string pk = "id", string fk = "customer_id") =>
        harness.Relations.Add(Relation(parent, child, [pk], [fk]));

    /// <summary>orders -> customers (visible), vault (hidden), ledger (other tenant); items and shadow (hidden) reference orders.</summary>
    private static (TableMetadata Orders, TableMetadata Customers, TableMetadata Vault) Seed(ExternalCatalogTestHarness harness)
    {
        var customers = Add(harness, "customers");
        var vault = Add(harness, "vault", hidden: true);
        harness.Owners.AssignOwner(vault.Identifier, OwnerSid, "Owner");
        var ledger = Add(harness, "ledger", tenant: "tenant-b");
        var orders = Add(harness, "orders");
        var items = Add(harness, "items");
        var shadow = Add(harness, "shadow", hidden: true);
        Link(harness, customers, orders);
        Link(harness, vault, orders, fk: "tenant_id");
        Link(harness, ledger, orders, fk: "id");
        Link(harness, orders, items, pk: "id", fk: "customer_id");
        Link(harness, orders, shadow, pk: "id", fk: "customer_id");
        return (orders, customers, vault);
    }

    private static string WithoutVolatile(string body) =>
        Regex.Replace(body, "\"(correlationId|traceId|instance)\":\"[^\"]*\"", "\"$1\":\"\"");

    private static List<string?> Names(JsonElement items) =>
        items.EnumerateArray().Select(static i => i.GetProperty("target").GetProperty("name").GetString()).ToList();

    private static JsonElement Relations(ExecutedCatalogResponse detail) => detail.ReadJson().GetProperty("relations");

    [Fact]
    public async Task Relations_UnknownId_MatchesObjectDetail404()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        Seed(harness);

        var detail = await harness.GetObjectByIdAsync(Person(), "pg.dbo.does_not_exist");
        var relations = await harness.ListRelationsAsync(Person(), "pg.dbo.does_not_exist");

        detail.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        relations.StatusCode.ShouldBe(detail.StatusCode);
        WithoutVolatile(relations.Body).ShouldBe(WithoutVolatile(detail.Body));
    }

    [Fact]
    public async Task Relations_HiddenOrForeignTenantOrContainerInvisibleId_MatchesObjectDetail404()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        Seed(harness);
        var retired = Add(harness, "retired");
        harness.Tables.Tables[harness.Tables.Tables.IndexOf(retired)] = retired with { Table = retired.Table with { IsActive = false } };

        foreach (var name in new[] { "vault", "ledger", "retired", "shadow" })
        {
            var id = harness.Tables.Tables.Single(t => t.Identifier.TableName == name).Identifier.ToString();
            var detail = await harness.GetObjectByIdAsync(Person(), id);
            var relations = await harness.ListRelationsAsync(Person(), id);

            detail.StatusCode.ShouldBe(StatusCodes.Status404NotFound, name);
            relations.StatusCode.ShouldBe(detail.StatusCode, name);
            WithoutVolatile(relations.Body).ShouldBe(WithoutVolatile(detail.Body), name);
        }
    }

    [Fact]
    public async Task Detail_RelationToInvisibleTarget_OmittedFromListAndCounts()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);

        var resp = await harness.GetObjectByIdAsync(Person(), orders.Identifier.ToString());

        resp.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var relations = Relations(resp);
        Names(relations.GetProperty("outgoing")).ShouldBe(["customers"]);
        relations.GetProperty("outgoingCount").GetInt32().ShouldBe(1);
        relations.GetProperty("incomingCount").GetInt32().ShouldBe(1);
        relations.ToString().ShouldNotContain("vault");
        relations.ToString().ShouldNotContain("ledger");
        relations.ToString().ShouldNotContain("shadow");
    }

    [Fact]
    public async Task Detail_RelationToInvisibleTarget_ListedAfterGrant()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);

        var owner = Relations(await harness.GetObjectByIdAsync(Person(OwnerSid), orders.Identifier.ToString()));
        var person = Relations(await harness.GetObjectByIdAsync(Person(), orders.Identifier.ToString()));

        Names(owner.GetProperty("outgoing")).ShouldBe(["customers", "vault"]);
        owner.GetProperty("outgoingCount").GetInt32().ShouldBe(2);
        Names(person.GetProperty("outgoing")).ShouldBe(["customers"]);
    }

    [Fact]
    public async Task Detail_AllRelationsInvisible_ByteIdenticalToNoRelations()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        Seed(harness);
        var vault = harness.Tables.Tables.Single(t => t.Identifier.TableName == "vault");
        var lonely = Add(harness, "lonely");
        var plain = Add(harness, "plain");
        Link(harness, vault, lonely, fk: "tenant_id");

        var hiddenOnly = await harness.GetObjectByIdAsync(Person(), lonely.Identifier.ToString());
        var none = await harness.GetObjectByIdAsync(Person(), plain.Identifier.ToString());

        const string Empty = "{\"outgoing\":[],\"outgoingCount\":0,\"incomingCount\":0}";
        Relations(hiddenOnly).GetRawText().ShouldBe(Empty);
        Relations(none).GetRawText().ShouldBe(Empty);
    }

    [Fact]
    public async Task Relations_TotalCount_ExcludesInvisibleTargets()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);

        var outgoing = (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString())).ReadJson();
        var incoming = (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), direction: "incoming")).ReadJson();

        outgoing.GetProperty("totalCount").GetInt32().ShouldBe(1);
        outgoing.GetProperty("items").GetArrayLength().ShouldBe(1);
        incoming.GetProperty("totalCount").GetInt32().ShouldBe(1);
        Names(incoming.GetProperty("items")).ShouldBe(["items"]);
    }

    private static void DenyColumn(ExternalCatalogTestHarness harness, string table, string column) =>
        harness.Pdp.Decide = r => TableAccessDecision.Allowed(
            r.Object.Identifier,
            r.Object.Identifier.TableName == table
                ? new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { [column] = ColumnAccessLevel.Deny }
                : new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true);

    [Fact]
    public async Task Relations_TargetColumnDenied_RelationOmitted()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);
        DenyColumn(harness, "customers", "id");

        var page = (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString())).ReadJson();
        var detail = Relations(await harness.GetObjectByIdAsync(Person(OtherSid), orders.Identifier.ToString()));

        page.GetProperty("totalCount").GetInt32().ShouldBe(0);
        page.GetProperty("items").GetArrayLength().ShouldBe(0);
        detail.GetProperty("outgoingCount").GetInt32().ShouldBe(0);
    }

    [Fact]
    public async Task Relations_TargetColumnVisible_RelationListed()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);
        DenyColumn(harness, "customers", "tenant_id");

        var page = (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString())).ReadJson();

        Names(page.GetProperty("items")).ShouldBe(["customers"]);
        page.GetProperty("totalCount").GetInt32().ShouldBe(1);
    }

    [Fact]
    public async Task Relations_OwnHiddenColumn_OmittedUnlessOwner()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var customers = Add(harness, "customers");
        var subject = Add(harness, "subject", columns: [("id", false, false), ("customer_id", false, false), ("internal_ref", false, true)]);
        Link(harness, customers, subject, fk: "customer_id");
        Link(harness, customers, subject, fk: "internal_ref");
        var vault = Add(harness, "vault", hidden: true, columns: [("id", false, false), ("secret_key", false, true)]);
        harness.Owners.AssignOwner(vault.Identifier, OwnerSid, "Owner");
        Link(harness, vault, subject, pk: "secret_key", fk: "customer_id");

        harness.RegisterExternalSystem("tenant-a", "catalog-sync-admin", enabled: true);
        var regular = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "regular-app", ExternalApiPermissions.CatalogRead);
        var admin = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a", "catalog-sync-admin", ExternalApiPermissions.CatalogRead, ExternalApiPermissions.CatalogReadAdmin);
        var id = subject.Identifier.ToString();

        var person = (await harness.ListRelationsAsync(Person(), id)).ReadJson();
        var owner = (await harness.ListRelationsAsync(Person(OwnerSid), id)).ReadJson();
        var regularApp = (await harness.ListRelationsAsync(regular, id)).ReadJson();
        var adminApp = (await harness.ListRelationsAsync(admin, id)).ReadJson();

        // A person never sees a hidden column (not even as the owner of a hidden table), so no relation over one is listed;
        // the relation over a visible column stays (positive control).
        var items = person.GetProperty("items").EnumerateArray().ToList();
        items.Count.ShouldBe(1);
        items[0].GetProperty("columns").EnumerateArray().Single().GetProperty("from").GetString().ShouldBe("customer_id");
        person.ToString().ShouldNotContain("internal_ref");
        person.ToString().ShouldNotContain("secret_key");
        Names(owner.GetProperty("items")).ShouldBe(["customers"]);
        owner.ToString().ShouldNotContain("secret_key");
        regularApp.GetProperty("totalCount").GetInt32().ShouldBe(1);
        regularApp.ToString().ShouldNotContain("internal_ref");

        // An app that may view hidden columns sees them on both sides.
        Names(adminApp.GetProperty("items")).ShouldBe(["customers", "customers", "vault"]);
        adminApp.ToString().ShouldContain("internal_ref");
        adminApp.ToString().ShouldContain("secret_key");
    }

    [Fact]
    public async Task Relations_UngrantedTarget_NoColumnsNoRelation()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, customers, _) = Seed(harness);
        var archive = Add(harness, "archive");
        Link(harness, archive, orders, fk: "id");
        harness.Pdp.Decide = r => r.Object.Identifier.TableName == "archive"
            ? TableAccessDecision.Denied(r.Object.Identifier, "no grant")
            : TableAccessDecision.Allowed(r.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        var page = (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString())).ReadJson();

        Names(page.GetProperty("items")).ShouldBe(["customers"]);
        page.ToString().ShouldNotContain("archive");
        customers.Identifier.TableName.ShouldBe("customers");
    }

    [Fact]
    public async Task Relations_AppPrincipalWithoutCatalogReadAdmin_HiddenTargetExcluded()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (orders, _, _) = Seed(harness);
        harness.RegisterExternalSystem("tenant-a", "catalog-sync-admin", enabled: true);
        var regular = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "regular-app", ExternalApiPermissions.CatalogRead);
        var admin = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a", "catalog-sync-admin", ExternalApiPermissions.CatalogRead, ExternalApiPermissions.CatalogReadAdmin);

        var regularPage = await harness.ListRelationsAsync(regular, orders.Identifier.ToString());
        var regularDetail = await harness.GetObjectByIdAsync(regular, orders.Identifier.ToString());
        var adminPage = await harness.ListRelationsAsync(admin, orders.Identifier.ToString());

        Names(regularPage.ReadJson().GetProperty("items")).ShouldBe(["customers"]);
        Relations(regularDetail).GetProperty("outgoingCount").GetInt32().ShouldBe(1);
        Relations(regularDetail).GetProperty("incomingCount").GetInt32().ShouldBe(1);
        Names(adminPage.ReadJson().GetProperty("items")).ShouldBe(["customers", "vault"]);
    }

    private static (ExternalCatalogTestHarness Harness, Func<bool> ThrowSwitch, Action Enable) ThrowingProbe()
    {
        var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true, cursorSigningKey: Key);
        var enabled = false;
        harness.Pdp.Decide = r => enabled && r.Object.Identifier.TableName == "customers"
            ? throw new InvalidOperationException("probe store down")
            : TableAccessDecision.Allowed(r.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        return (harness, () => enabled, () => enabled = true);
    }

    [Fact]
    public async Task Detail_ProbeThrows_NoRelationsAndZeroCounts()
    {
        var (harness, _, enable) = ThrowingProbe();
        await using var _ = harness;
        var (orders, _, _) = Seed(harness);

        var control = Relations(await harness.GetObjectByIdAsync(Person(), orders.Identifier.ToString()));
        control.GetProperty("outgoingCount").GetInt32().ShouldBe(1);

        enable();
        var failed = await harness.GetObjectByIdAsync(Person(OtherSid), orders.Identifier.ToString());

        failed.StatusCode.ShouldBe(StatusCodes.Status200OK);
        Relations(failed).GetRawText().ShouldBe("{\"outgoing\":[],\"outgoingCount\":0,\"incomingCount\":0}");
    }

    [Fact]
    public async Task Relations_ProbeThrows_EmptyPageTotalZero()
    {
        var (harness, _, enable) = ThrowingProbe();
        await using var _ = harness;
        var (orders, _, _) = Seed(harness);

        (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString())).ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(1);

        enable();
        var failed = await harness.ListRelationsAsync(Person(OtherSid), orders.Identifier.ToString());

        failed.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var json = failed.ReadJson();
        json.GetProperty("items").GetArrayLength().ShouldBe(0);
        json.GetProperty("totalCount").GetInt32().ShouldBe(0);
        json.GetProperty("nextCursor").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    [Fact]
    public async Task Relations_NoSnapshot_EmptyPageTotalZero()
    {
        await using var withSnapshot = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var (ordersWith, _, _) = Seed(withSnapshot);
        await using var withoutSnapshot = ExternalCatalogTestHarness.Create(catalogSnapshot: false);
        var (ordersWithout, _, _) = Seed(withoutSnapshot);

        var control = await withSnapshot.ListRelationsAsync(Person(), ordersWith.Identifier.ToString());
        var empty = await withoutSnapshot.ListRelationsAsync(Person(), ordersWithout.Identifier.ToString());

        control.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(1);
        empty.StatusCode.ShouldBe(StatusCodes.Status200OK);
        empty.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(0);
        empty.ReadJson().GetProperty("items").GetArrayLength().ShouldBe(0);
    }

    private static (ExternalCatalogTestHarness Harness, TableMetadata Orders, TableMetadata Other) SeedForCursors()
    {
        var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true, cursorSigningKey: Key);
        var parents = new[] { "customers", "products", "regions" }.Select(n => Add(harness, n)).ToList();
        var orders = Add(harness, "orders");
        var other = Add(harness, "invoices");
        foreach (var p in parents)
        {
            Link(harness, p, orders);
            Link(harness, p, other);
        }

        return (harness, orders, other);
    }

    private static async Task<string> FirstCursorAsync(ExternalCatalogTestHarness harness, TableMetadata subject, string? direction = null, string? q = null, string? groupBy = null)
    {
        var resp = await harness.ListRelationsAsync(Person(), subject.Identifier.ToString(), direction: direction, q: q, pageSize: 1, groupBy: groupBy);
        resp.StatusCode.ShouldBe(StatusCodes.Status200OK);
        return resp.ReadJson().GetProperty("nextCursor").GetString().ShouldNotBeNull();
    }

    private static void ShouldBeInvalidCursor(ExecutedCatalogResponse resp)
    {
        resp.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        resp.Body.ShouldContain("INVALID_CURSOR");
    }

    [Fact]
    public async Task Relations_CursorFromOtherCaller_InvalidCursor()
    {
        var (harness, orders, _) = SeedForCursors();
        await using var _ = harness;
        var cursor = await FirstCursorAsync(harness, orders);

        (await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), cursor: cursor, pageSize: 1)).StatusCode.ShouldBe(StatusCodes.Status200OK);
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(OtherSid), orders.Identifier.ToString(), cursor: cursor, pageSize: 1));
    }

    [Fact]
    public async Task Relations_CursorFromOtherObject_InvalidCursor()
    {
        var (harness, orders, other) = SeedForCursors();
        await using var _ = harness;
        var cursor = await FirstCursorAsync(harness, orders);

        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), other.Identifier.ToString(), cursor: cursor, pageSize: 1));
    }

    [Fact]
    public async Task Relations_CursorWithChangedDirectionQOrGroupBy_InvalidCursor()
    {
        var (harness, orders, _) = SeedForCursors();
        await using var _ = harness;
        var id = orders.Identifier.ToString();
        var cursor = await FirstCursorAsync(harness, orders);
        var qCursor = await FirstCursorAsync(harness, orders, q: "o");

        (await harness.ListRelationsAsync(Person(), id, cursor: qCursor, q: "o", pageSize: 1)).StatusCode.ShouldBe(StatusCodes.Status200OK);
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), id, direction: "incoming", cursor: cursor, pageSize: 1));
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), id, q: "c", cursor: cursor, pageSize: 1));
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), id, cursor: qCursor, pageSize: 1));
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), id, groupBy: "target", cursor: cursor, pageSize: 1));
    }

    [Fact]
    public async Task Relations_TamperedCursor_InvalidCursor()
    {
        var (harness, orders, _) = SeedForCursors();
        await using var _ = harness;
        var cursor = await FirstCursorAsync(harness, orders);
        var tampered = cursor[..^3] + (cursor[^3] == 'A' ? 'B' : 'A') + cursor[^2..];

        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), cursor: tampered, pageSize: 1));
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), cursor: new string('A', ExternalCatalogCursor.MaxCursorLength + 1), pageSize: 1));
        ShouldBeInvalidCursor(await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), cursor: "not-a-cursor", pageSize: 1));
    }

    [Fact]
    public void Relations_WorstCaseCursor_FitsMaxCursorLength()
    {
        var key = ExternalCatalogCursor.ResolvePersistentKey(new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = Key } } }, null, null);
        var table = Guid.NewGuid().ToString("N");
        var relation = Guid.NewGuid().ToString("N");
        var worstDisplay = ExternalCatalogRelationSelector.NormalizeDisplayKey(new string('€', 64));
        var sortKey = new RelationSortKey(1, worstDisplay, table, relation);
        var user = Person();
        var binding = ExternalCatalogRelationCursor.ComputeBinding(
            new TableIdentifier(new string('d', 120), new string('s', 120), new string('t', 120)), "incoming", new string('q', ExternalCatalogReader.MaxSearchTextLength), "target", new TenantId("tenant-a"), user);

        var cursor = ExternalCatalogCursor.Encode(ExternalCatalogRelationCursor.EncodeKey(sortKey), totalCount: null, binding, key);

        worstDisplay.Length.ShouldBe(ExternalCatalogRelationSelector.DisplayKeyLength);
        cursor.Length.ShouldBeLessThanOrEqualTo(ExternalCatalogCursor.MaxCursorLength);
        ExternalCatalogCursor.TryDecode(cursor, binding, key, out var encodedKey, out _).ShouldBeTrue();
        ExternalCatalogRelationCursor.TryDecodeKey(encodedKey, out var decoded).ShouldBeTrue();
        decoded.ShouldBe(sortKey);
    }

    [Fact]
    public void Relations_TargetCapExceeded_ExcessDroppedNeverUnfiltered()
    {
        var orders = Table("orders");
        var parents = Enumerable.Range(0, 5).Select(i => Table($"parent_{i}")).ToList();
        var snapshot = Snapshot(
            [orders, .. parents],
            parents.Select(p => Relation(p, orders, ["id"], ["customer_id"])).ToArray());

        var candidates = ExternalCatalogRelationSelector.CandidateTargets(snapshot, orders, max: 3);
        var visible = AllColumns(parents.Where(p => candidates.Contains(p.Identifier)));
        var (outgoing, _) = ExternalCatalogRelationSelector.Select(snapshot, orders, Columns(orders), visible);

        candidates.Count.ShouldBe(3);
        outgoing.Count.ShouldBe(3);
        outgoing.Select(static r => r.Target.Identifier).ShouldBe(
            parents.OrderBy(static p => p.Table.Id).Take(3).Select(static p => p.Identifier), ignoreOrder: true);
    }
}
