namespace Autheris.Tests.Unit.Catalog;

using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Catalog.ExternalCatalogRelationTestSupport;

public sealed class ExternalCatalogRelationSelectorTests
{
    [Fact]
    public void Composite_Key_Is_One_Relation_With_Ordered_Pairs()
    {
        var customers = Table("customers", columns: ["pk1", "pk2"]);
        var orders = Table("orders", columns: ["fk1", "fk2"]);
        var snapshot = Snapshot([customers, orders], Relation(customers, orders, ["pk1", "pk2"], ["fk1", "fk2"]));
        var all = AllColumns([customers, orders]);

        var (outgoing, _) = ExternalCatalogRelationSelector.Select(snapshot, orders, Columns(orders), all);
        var (_, incoming) = ExternalCatalogRelationSelector.Select(snapshot, customers, Columns(customers), all);

        outgoing.Single().Pairs.ShouldBe([("fk1", "pk1"), ("fk2", "pk2")]);
        incoming.Single().Pairs.ShouldBe([("pk1", "fk1"), ("pk2", "fk2")]);
    }

    [Fact]
    public void Outgoing_Is_Child_Side_Incoming_Is_Parent_Side()
    {
        var customers = Table("customers");
        var orders = Table("orders");
        var snapshot = Snapshot([customers, orders], Relation(customers, orders, ["id"], ["customer_id"]));
        var all = AllColumns([customers, orders]);

        var child = ExternalCatalogRelationSelector.Select(snapshot, orders, Columns(orders), all);
        var parent = ExternalCatalogRelationSelector.Select(snapshot, customers, Columns(customers), all);

        child.Outgoing.Count.ShouldBe(1);
        child.Incoming.ShouldBeEmpty();
        child.Outgoing[0].Target.Identifier.ShouldBe(customers.Identifier);
        parent.Outgoing.ShouldBeEmpty();
        parent.Incoming.Count.ShouldBe(1);
        parent.Incoming[0].Target.Identifier.ShouldBe(orders.Identifier);
    }

    [Fact]
    public void ManyToOne_Is_Normalized()
    {
        var customers = Table("customers");
        var orders = Table("orders");
        // Stored from the many side: the parent is the table that holds the foreign key.
        var snapshot = Snapshot([customers, orders], Relation(orders, customers, ["customer_id"], ["id"], RelationCardinality.ManyToOne));

        var (outgoing, incoming) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([customers, orders]));

        incoming.ShouldBeEmpty();
        outgoing.Single().Pairs.ShouldBe([("customer_id", "id")]);
        outgoing[0].Target.Identifier.ShouldBe(customers.Identifier);
    }

    [Fact]
    public void SelfRelation_In_Both_Directions()
    {
        var employees = Table("employees", columns: ["id", "manager_id"]);
        var snapshot = Snapshot([employees], Relation(employees, employees, ["id"], ["manager_id"]));

        var (outgoing, incoming) = ExternalCatalogRelationSelector.Select(
            snapshot, employees, Columns(employees), new Dictionary<Autheris.Domain.Common.TableIdentifier, IReadOnlySet<string>>());

        outgoing.Single().Pairs.ShouldBe([("manager_id", "id")]);
        incoming.Single().Pairs.ShouldBe([("id", "manager_id")]);
        ExternalCatalogRelationSelector.CandidateTargets(snapshot, employees, 10).ShouldBeEmpty();
    }

    [Fact]
    public void Mismatched_Key_Counts_Dropped()
    {
        var customers = Table("customers");
        var orders = Table("orders");
        var snapshot = Snapshot(
            [customers, orders],
            Relation(customers, orders, ["id", "tenant_id"], ["customer_id"]),
            Relation(customers, orders, [], []));

        var (outgoing, _) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([customers, orders]));

        outgoing.ShouldBeEmpty();
    }

    [Fact]
    public void Inactive_Target_Dropped()
    {
        var customers = Table("customers", active: false);
        var orders = Table("orders");
        var snapshot = Snapshot([customers, orders], Relation(customers, orders, ["id"], ["customer_id"]));

        var (outgoing, _) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([customers, orders]));

        outgoing.ShouldBeEmpty();
        ExternalCatalogRelationSelector.CandidateTargets(snapshot, orders, 10).ShouldBeEmpty();
    }

    [Fact]
    public void Order_Kind_Then_DisplayName_Then_Id()
    {
        var orders = Table("orders");
        var beta = Table("t_beta", displayName: "beta");
        var alpha = Table("t_alpha", displayName: "Alpha");
        var snapshot = Snapshot(
            [orders, beta, alpha],
            Relation(beta, orders, ["id"], ["customer_id"]),
            Relation(alpha, orders, ["id"], ["customer_id"]),
            Relation(alpha, orders, ["tenant_id"], ["tenant_id"]));
        var (outgoing, _) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([orders, beta, alpha]));

        var rows = ExternalCatalogRelationSelector.ToRows(outgoing, groupByTarget: false);

        rows.Select(static r => r.Target.Table.DisplayName).ShouldBe(["Alpha", "Alpha", "beta"]);
        rows[0].Key.RelationId.ShouldBeLessThan(rows[1].Key.RelationId);
        for (var i = 1; i < rows.Count; i++)
        {
            RelationSortKey.Compare(rows[i - 1].Key, rows[i].Key).ShouldBeLessThan(0);
        }
    }

    [Fact]
    public void GroupBy_Target_Collects_KeySets()
    {
        var customers = Table("customers");
        var orders = Table("orders");
        var snapshot = Snapshot(
            [customers, orders],
            Relation(customers, orders, ["id"], ["customer_id"]),
            Relation(customers, orders, ["tenant_id"], ["tenant_id"]));
        var (outgoing, _) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([customers, orders]));

        var rows = ExternalCatalogRelationSelector.ToRows(outgoing, groupByTarget: true);

        var row = rows.ShouldHaveSingleItem();
        row.Key.RelationId.ShouldBeEmpty();
        var dto = ExternalCatalogRelationSelector.ToDto(row, grouped: true);
        dto.KeySets!.Count.ShouldBe(2);
        dto.Columns.ShouldBe(dto.KeySets[0]);
        ExternalCatalogRelationSelector.ToDto(row, grouped: false).KeySets.ShouldBeNull();
    }

    [Fact]
    public void Q_Matches_Target_Name_DisplayName_And_Columns()
    {
        var orders = Table("orders");
        var customers = Table("customers", displayName: "Client master");
        var products = Table("products");
        var snapshot = Snapshot(
            [orders, customers, products],
            Relation(customers, orders, ["id"], ["customer_id"]),
            Relation(products, orders, ["id"], ["tenant_id"]));
        var (outgoing, _) = ExternalCatalogRelationSelector.Select(
            snapshot, orders, Columns(orders), AllColumns([orders, customers, products]));

        ExternalCatalogRelationSelector.Filter(outgoing, "CUSTOM").Select(static r => r.Target.Identifier.TableName).ShouldBe(["customers"]);
        ExternalCatalogRelationSelector.Filter(outgoing, " client ").Select(static r => r.Target.Identifier.TableName).ShouldBe(["customers"]);
        ExternalCatalogRelationSelector.Filter(outgoing, "tenant_id").Select(static r => r.Target.Identifier.TableName).ShouldBe(["products"]);
        ExternalCatalogRelationSelector.Filter(outgoing, "nomatch").ShouldBeEmpty();
        ExternalCatalogRelationSelector.Filter(outgoing, "  ").Count.ShouldBe(2);
    }
}
