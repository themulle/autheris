namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class ODataEntityNamesTests
{
    private static readonly TableIdentifier SalesEu = new("sales_eu", "public", "orders");
    private static readonly TableIdentifier SalesEuPublic = new("sales", "eu_public", "orders");
    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
        PrimaryKeyColumns = ["id"]
    };

    [Fact]
    public void NonCollidingNames_KeepTheBaseName()
    {
        var names = ODataEntityNames.For([Table(Customers), Table(SalesEu)]);

        names.NameOf(Customers).ShouldBe("sales_dbo_customers");
        names.NameOf(SalesEu).ShouldBe("sales_eu_public_orders");
    }

    [Fact]
    public void CollidingNames_GetStableDistinctSuffixes_IndependentOfOrder()
    {
        var forward = ODataEntityNames.For([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);
        var backward = ODataEntityNames.For([Table(Customers), Table(SalesEuPublic), Table(SalesEu)]);

        var a = forward.NameOf(SalesEu).ShouldNotBeNull();
        var b = forward.NameOf(SalesEuPublic).ShouldNotBeNull();
        a.ToLowerInvariant().ShouldNotBe(b.ToLowerInvariant());
        a.ShouldStartWith("sales_eu_public_orders_");
        b.ShouldStartWith("sales_eu_public_orders_");
        a.ShouldBe(ODataEntityNames.SuffixedName(SalesEu));
        backward.NameOf(SalesEu).ShouldBe(a);
        backward.NameOf(SalesEuPublic).ShouldBe(b);
        forward.NameOf(Customers).ShouldBe("sales_dbo_customers");
    }

    [Fact]
    public void CollisionDetection_IsCaseInsensitive()
    {
        var upper = new TableIdentifier("Sales", "EU_public", "Orders");

        var names = ODataEntityNames.For([Table(SalesEu), Table(upper)]);

        names.NameOf(SalesEu).ShouldNotBe("sales_eu_public_orders");
        names.NameOf(upper).ShouldNotBe("Sales_EU_public_Orders");
    }

    [Fact]
    public void SuffixedName_ThatEqualsAnotherBaseName_SuffixesThatTableToo()
    {
        var suffixed = ODataEntityNames.SuffixedName(SalesEu);
        var lookalike = new TableIdentifier("sales_eu", "public", suffixed["sales_eu_public_".Length..]);

        var names = ODataEntityNames.For([Table(SalesEu), Table(SalesEuPublic), Table(lookalike)]);

        var all = new[] { names.NameOf(SalesEu), names.NameOf(SalesEuPublic), names.NameOf(lookalike) };
        all.ShouldAllBe(n => n != null);
        all.Distinct(System.StringComparer.OrdinalIgnoreCase).Count().ShouldBe(3);
    }

    [Fact]
    public void TryResolve_MatchesCaseInsensitively_AndOnlyNamesOfTheSet()
    {
        var names = ODataEntityNames.For([Table(SalesEu), Table(SalesEuPublic)]);

        names.TryResolve(ODataEntityNames.SuffixedName(SalesEuPublic).ToUpperInvariant(), out var resolved).ShouldBeTrue();
        resolved.ShouldBe(SalesEuPublic);
        names.TryResolve("sales_eu_public_orders", out _).ShouldBeFalse();
        names.TryResolve("sales_dbo_customers", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Names_IgnoreTablesOutsideTheSet()
    {
        // The set is the caller's authorized tables: a colliding table the caller cannot see must not change the visible name.
        var names = ODataEntityNames.For([Table(SalesEu)]);

        names.NameOf(SalesEu).ShouldBe("sales_eu_public_orders");
        names.NameOf(SalesEuPublic).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Metadata_CollidingTables_HaveUniqueNames()
    {
        var tables = new List<TableMetadata> { Table(SalesEu), Table(SalesEuPublic), Table(Customers) };

        var xml = XDocument.Parse(ODataCsdlGenerator.GenerateMetadataXml(tables));

        XNamespace edm = "http://docs.oasis-open.org/odata/ns/edm";
        var typeNames = xml.Descendants(edm + "EntityType").Select(e => (string)e.Attribute("Name")!).ToList();
        var setNames = xml.Descendants(edm + "EntitySet").Select(e => (string)e.Attribute("Name")!).ToList();
        typeNames.Count.ShouldBe(3);
        typeNames.Distinct(System.StringComparer.OrdinalIgnoreCase).Count().ShouldBe(3);
        setNames.ShouldBe(typeNames);
        typeNames.ShouldContain(ODataEntityNames.SuffixedName(SalesEu));
        typeNames.ShouldContain(ODataEntityNames.SuffixedName(SalesEuPublic));
        typeNames.ShouldContain("sales_dbo_customers");
    }

    [Fact]
    public void ServiceDocument_UsesTheSameNamesAsMetadata()
    {
        var tables = new List<TableMetadata> { Table(SalesEu), Table(SalesEuPublic) };

        var doc = (Dictionary<string, object?>)ODataResponseFormatter.FormatServiceDocument("http://localhost/odata/v4", tables);

        var sets = ((List<object>)doc["value"]!).Cast<Dictionary<string, object?>>().Select(s => (string)s["name"]!).ToList();
        sets.ShouldBe([ODataEntityNames.SuffixedName(SalesEu), ODataEntityNames.SuffixedName(SalesEuPublic)]);
    }

    [Fact]
    public void Index_GroupsOnlyTablesThatShareACandidateName()
    {
        var suffixed = ODataEntityNames.SuffixedName(SalesEu);
        var lookalike = new TableIdentifier("sales_eu", "public", suffixed["sales_eu_public_".Length..]);

        var index = ODataEntityNameIndex.For([Table(SalesEu), Table(SalesEuPublic), Table(lookalike), Table(Customers)]);

        index.TryGetGroup(Customers, out _).ShouldBeFalse();
        index.TryGetGroup(SalesEu, out var group).ShouldBeTrue();
        group.Select(t => t.Identifier).ShouldBe([SalesEu, SalesEuPublic, lookalike], ignoreOrder: true);
        index.TryGetGroup(lookalike, out var sameGroup).ShouldBeTrue();
        sameGroup.ShouldBeSameAs(group);
    }

    [Fact]
    public void Index_NameOverTheVisibleGroupMembers_EqualsTheNameOverTheWholeSet()
    {
        var suffixed = ODataEntityNames.SuffixedName(SalesEu);
        var lookalike = new TableIdentifier("sales_eu", "public", suffixed["sales_eu_public_".Length..]);
        var all = new[] { Table(SalesEu), Table(SalesEuPublic), Table(lookalike), Table(Customers) };
        var index = ODataEntityNameIndex.For(all);

        // Every subset of the catalog stands for one caller's visible set.
        for (var mask = 1; mask < 1 << all.Length; mask++)
        {
            var visible = all.Where((_, i) => (mask & (1 << i)) != 0).ToList();
            var names = ODataEntityNames.For(visible);
            foreach (var table in visible)
            {
                var expected = names.NameOf(table.Identifier);
                var actual = index.TryGetGroup(table.Identifier, out var group)
                    ? ODataEntityNames.For(group.Where(visible.Contains).ToList()).NameOf(table.Identifier)
                    : ODataEntityNames.BaseName(table.Identifier);
                actual.ShouldBe(expected, $"mask {mask}, table {table.Identifier}");
            }
        }
    }
}
