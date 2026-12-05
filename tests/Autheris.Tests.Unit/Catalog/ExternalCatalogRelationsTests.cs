namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Catalog.ExternalCatalogRelationTestSupport;

public sealed class ExternalCatalogRelationsTests
{
    private const string Sid = "S-1-5-21-1541-1541-1541-1001";

    private static ClaimsPrincipal Person() =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", Sid, scopes: ExternalApiPermissions.CatalogRead);

    private static TableMetadata Add(ExternalCatalogTestHarness harness, string name, DiscoveryObjectKind kind = DiscoveryObjectKind.Table) =>
        harness.AddTable(
            "pg", name, ownerTenantId: "tenant-a", kind: kind,
            columns: [("id", false, false), ("customer_id", false, false), ("tenant_id", false, false)]);

    private static void Link(ExternalCatalogTestHarness harness, TableMetadata parent, TableMetadata child, string pk = "id", string fk = "customer_id") =>
        harness.Relations.Add(Relation(parent, child, [pk], [fk]));

    [Fact]
    public async Task Detail_Lists_Outgoing_And_Counts()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var customers = Add(harness, "customers");
        var products = Add(harness, "products");
        var orders = Add(harness, "orders");
        Link(harness, customers, orders);
        Link(harness, products, orders, fk: "tenant_id");

        var resp = await harness.GetObjectByIdAsync(Person(), orders.Identifier.ToString());

        resp.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var relations = resp.ReadJson().GetProperty("relations");
        relations.GetProperty("outgoingCount").GetInt32().ShouldBe(2);
        relations.GetProperty("incomingCount").GetInt32().ShouldBe(0);
        var outgoing = relations.GetProperty("outgoing").EnumerateArray().ToList();
        outgoing.Select(static o => o.GetProperty("target").GetProperty("name").GetString()).ShouldBe(["customers", "products"]);
        outgoing[0].GetProperty("kind").GetString().ShouldBe("foreign_key");
        outgoing[0].GetProperty("target").GetProperty("objectId").GetString().ShouldBe(customers.Identifier.ToString());
        var pair = outgoing[0].GetProperty("columns").EnumerateArray().Single();
        pair.GetProperty("from").GetString().ShouldBe("customer_id");
        pair.GetProperty("to").GetString().ShouldBe("id");
    }

    [Fact]
    public async Task Detail_Hub_Has_Counts_Only()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var hub = Add(harness, "hub");
        for (var i = 0; i < ExternalCatalogReader.MaxPageSize + 5; i++)
        {
            Link(harness, Add(harness, $"parent_{i:D3}"), hub);
        }

        for (var i = 0; i < 3; i++)
        {
            Link(harness, hub, Add(harness, $"child_{i}"));
        }

        var resp = await harness.GetObjectByIdAsync(Person(), hub.Identifier.ToString());

        var relations = resp.ReadJson().GetProperty("relations");
        relations.GetProperty("outgoing").GetArrayLength().ShouldBe(ExternalCatalogReader.MaxPageSize);
        relations.GetProperty("outgoingCount").GetInt32().ShouldBe(ExternalCatalogReader.MaxPageSize + 5);
        relations.GetProperty("incomingCount").GetInt32().ShouldBe(3);
        relations.TryGetProperty("incoming", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Relations_Pages_All_Incoming_Without_Duplicates_TotalCount_Matches()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true, cursorSigningKey: Key);
        var customers = Add(harness, "customers");
        const int children = 120;
        for (var i = 0; i < children; i++)
        {
            Link(harness, customers, Add(harness, $"child_{i:D3}"));
        }

        var seen = new List<string>();
        string? cursor = null;
        var pages = 0;
        do
        {
            var resp = await harness.ListRelationsAsync(Person(), customers.Identifier.ToString(), direction: "incoming", cursor: cursor, pageSize: 50);
            resp.StatusCode.ShouldBe(StatusCodes.Status200OK);
            var json = resp.ReadJson();
            json.GetProperty("totalCount").GetInt32().ShouldBe(children);
            seen.AddRange(json.GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("target").GetProperty("objectId").GetString()!));
            var next = json.GetProperty("nextCursor");
            cursor = next.ValueKind == JsonValueKind.Null ? null : next.GetString();
            pages++;
        }
        while (cursor is not null && pages < 10);

        pages.ShouldBe(3);
        seen.Count.ShouldBe(children);
        seen.Distinct().Count().ShouldBe(children);
    }

    [Fact]
    public async Task Relations_Q_Filters()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var customers = Add(harness, "customers");
        var products = Add(harness, "products");
        var orders = Add(harness, "orders");
        Link(harness, customers, orders);
        Link(harness, products, orders, fk: "tenant_id");

        var byName = await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), q: "CUSTOM");
        var byColumn = await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), q: "tenant_id");
        var none = await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), q: "zzz");

        Names(byName).ShouldBe(["customers"]);
        Names(byColumn).ShouldBe(["products"]);
        byName.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(1);
        none.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(0);
    }

    [Fact]
    public async Task Relations_GroupByTarget_Returns_KeySets()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var customers = Add(harness, "customers");
        var orders = Add(harness, "orders");
        Link(harness, customers, orders);
        Link(harness, customers, orders, pk: "tenant_id", fk: "tenant_id");

        var grouped = await harness.ListRelationsAsync(Person(), orders.Identifier.ToString(), groupBy: "target");
        var plain = await harness.ListRelationsAsync(Person(), orders.Identifier.ToString());

        var item = grouped.ReadJson().GetProperty("items").EnumerateArray().Single();
        item.GetProperty("keySets").GetArrayLength().ShouldBe(2);
        grouped.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(1);
        plain.ReadJson().GetProperty("totalCount").GetInt32().ShouldBe(2);
    }

    [Fact]
    public async Task Relations_Invalid_Direction_Or_GroupBy_400()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var orders = Add(harness, "orders");
        var id = orders.Identifier.ToString();

        (await harness.ListRelationsAsync(Person(), id, direction: "sideways")).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await harness.ListRelationsAsync(Person(), id, groupBy: "column")).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await harness.ListRelationsAsync(Person(), id, q: new string('x', ExternalCatalogReader.MaxSearchTextLength + 1)))
            .StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // Validation does not depend on the object: an unknown id answers 400 as well.
        (await harness.ListRelationsAsync(Person(), "pg.dbo.does_not_exist", direction: "sideways")).StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await harness.ListRelationsAsync(Person(), id, direction: "INCOMING")).StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task Detail_Procedure_Has_Null_Relations()
    {
        await using var harness = ExternalCatalogTestHarness.Create(catalogSnapshot: true);
        var proc = Add(harness, "usp_report", DiscoveryObjectKind.Procedure);
        var view = Add(harness, "v_report", DiscoveryObjectKind.View);

        var procResp = await harness.GetObjectByIdAsync(Person(), proc.Identifier.ToString());
        var viewResp = await harness.GetObjectByIdAsync(Person(), view.Identifier.ToString());

        procResp.StatusCode.ShouldBe(StatusCodes.Status200OK);
        procResp.ReadJson().GetProperty("relations").ValueKind.ShouldBe(JsonValueKind.Null);
        viewResp.ReadJson().GetProperty("relations").ValueKind.ShouldBe(JsonValueKind.Object);
    }

    internal const string Key = "01234567890123456789012345678901-external-cursor";

    private static List<string?> Names(ExecutedCatalogResponse resp) =>
        resp.ReadJson().GetProperty("items").EnumerateArray().Select(static i => i.GetProperty("target").GetProperty("name").GetString()).ToList();
}
