using System.Text;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>Issue #1785 (DB-13): the shape model verifies foreign keys, CHECK constraints and filtered-index predicates (fail closed on drift).</summary>
[Trait("Category", "Security")]
public sealed class GovernanceSchemaShapeConstraintTests
{
    private static readonly string[] Engines = ["postgresql", "sqlserver"];

    private static GovernanceSchemaShape Snapshot(string engine) => GovernanceSchemaShapeLoader.LoadEmbedded(engine);

    private static GovernanceSchemaShape WithTable(GovernanceSchemaShape shape, string name, Func<SchemaTable, SchemaTable> change) =>
        shape with { Tables = shape.Tables.Select(t => t.Name == name ? change(t) : t).ToArray() };

    public static IEnumerable<object[]> ForeignKeys() => Engines.SelectMany(e =>
        Snapshot(e).Tables.SelectMany(t => (t.ForeignKeys ?? []).Select((_, i) => new object[] { e, t.Name, i })));

    public static IEnumerable<object[]> Checks() => Engines.SelectMany(e =>
        Snapshot(e).Tables.SelectMany(t => (t.Checks ?? []).Select((_, i) => new object[] { e, t.Name, i })));

    public static IEnumerable<object[]> FilteredIndexes() => Engines.SelectMany(e =>
        Snapshot(e).Tables.SelectMany(t => t.Indexes.Where(i => i.Filter is not null).Select(i => new object[] { e, t.Name, i.Name })));

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void Snapshot_CarriesForeignKeysChecksAndPredicates(string engine)
    {
        var shape = Snapshot(engine);
        shape.Tables.Sum(t => t.ForeignKeys!.Count).ShouldBeGreaterThan(10);
        shape.Tables.Sum(t => t.Checks!.Count).ShouldBeGreaterThan(30);
        shape.Tables.SelectMany(t => t.Indexes).Count(i => i.Filter is not null).ShouldBeGreaterThan(5);
        GovernanceSchemaShapeComparer.Compare(shape, shape).ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(ForeignKeys))]
    public void MissingForeignKey_IsDrift(string engine, string table, int index)
    {
        var shape = Snapshot(engine);
        var actual = WithTable(shape, table, t => t with { ForeignKeys = t.ForeignKeys!.Where((_, i) => i != index).ToArray() });

        var single = GovernanceSchemaShapeComparer.Compare(shape, actual).ShouldHaveSingleItem();
        single.Kind.ShouldBe(SchemaDeviationKind.MissingForeignKey);
        single.Table.ShouldBe(table);
    }

    [Fact]
    public void ChangedDeleteActionOrTarget_IsAMissingForeignKey()
    {
        var shape = Snapshot("postgresql");
        var table = shape.Tables.First(t => t.ForeignKeys!.Any(f => f.OnDelete == "CASCADE"));
        var fk = table.ForeignKeys!.First(f => f.OnDelete == "CASCADE");

        GovernanceSchemaShapeComparer.Compare(shape, WithTable(shape, table.Name, t => t with
        {
            ForeignKeys = t.ForeignKeys!.Select(f => f == fk ? f with { OnDelete = "NO_ACTION" } : f).ToArray()
        })).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.MissingForeignKey);

        GovernanceSchemaShapeComparer.Compare(shape, WithTable(shape, table.Name, t => t with
        {
            ForeignKeys = t.ForeignKeys!.Select(f => f == fk ? f with { ReferencedTable = "other_table" } : f).ToArray()
        })).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.MissingForeignKey);
    }

    [Theory]
    [MemberData(nameof(Checks))]
    public void MissingCheck_IsDrift(string engine, string table, int index)
    {
        var shape = Snapshot(engine);
        var actual = WithTable(shape, table, t => t with { Checks = t.Checks!.Where((_, i) => i != index).ToArray() });

        var single = GovernanceSchemaShapeComparer.Compare(shape, actual).ShouldHaveSingleItem();
        single.Kind.ShouldBe(SchemaDeviationKind.MissingCheck);
        single.Table.ShouldBe(table);
    }

    [Fact]
    public void ChangedNamedCheckDefinition_IsWrongCheck()
    {
        var shape = Snapshot("postgresql");
        var table = shape.Tables.First(t => t.Name == "object_protection");
        var check = table.Checks!.Single(c => c.Name == "ck_object_protection_source");

        var deviation = GovernanceSchemaShapeComparer.Compare(shape, WithTable(shape, table.Name, t => t with
        {
            Checks = t.Checks!.Select(c => c == check ? c with { Definition = "CHECK (source IS NOT NULL)" } : c).ToArray()
        })).ShouldHaveSingleItem();

        deviation.Kind.ShouldBe(SchemaDeviationKind.WrongCheck);
        deviation.Name.ShouldBe("ck_object_protection_source");
    }

    [Fact]
    public void UnnamedCheck_IsMatchedByDefinition_WhateverTheGeneratedName()
    {
        var expected = new SchemaTable("T", [new SchemaColumn("a", "INT", "integer")], [], [], [], [new SchemaCheck(null, "([a]>(0))")]);
        var renamed = expected with { Checks = [new SchemaCheck(null, "( [A] > (0) )"), new SchemaCheck("CK_EXTRA", "([a]<(9))")] };
        var changed = expected with { Checks = [new SchemaCheck(null, "([a]>(1))")] };

        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [expected]), new("sqlserver", [renamed])).ShouldBeEmpty();
        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [expected]), new("sqlserver", [changed]))
            .ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.MissingCheck);
    }

    [Theory]
    [MemberData(nameof(FilteredIndexes))]
    public void ChangedFilterPredicate_IsWrongIndex(string engine, string table, string index)
    {
        var shape = Snapshot(engine);
        var actual = WithTable(shape, table, t => t with
        {
            Indexes = t.Indexes.Select(i => i.Name == index ? i with { Filter = i.Filter + " AND 1 = 0" } : i).ToArray()
        });
        var dropped = WithTable(shape, table, t => t with
        {
            Indexes = t.Indexes.Select(i => i.Name == index ? i with { Filter = null } : i).ToArray()
        });

        GovernanceSchemaShapeComparer.Compare(shape, actual).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.WrongIndex);
        GovernanceSchemaShapeComparer.Compare(shape, dropped).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.WrongIndex);
    }

    [Theory]
    [InlineData("CHECK (((source)::text = ANY ((ARRAY['ADMIN'::character varying, 'OWNER'::character varying])::text[])))", "CHECK ((source)::text = ANY (ARRAY['ADMIN'::character varying, 'OWNER'::character varying]))")]
    [InlineData("((consent_request_id IS NOT NULL) AND (profile_item_no IS NULL))", "(consent_request_id IS NOT NULL AND profile_item_no IS NULL)")]
    [InlineData("([object_pattern] IS NOT NULL)", "(\"object_pattern\" is not null)")]
    [InlineData("(updated_at > '2020-01-01 00:00:00+00'::timestamp with time zone)", "(updated_at > '2020-01-01 00:00:00+00')")]
    public void DefinitionNormalisation_IgnoresRenderingDifferences(string a, string b) => SchemaDefinitionText.Same(a, b).ShouldBeTrue();

    [Theory]
    [InlineData("CHECK (source IN ('ADMIN'))", "CHECK (source IN ('OWNER'))")]
    [InlineData("(a IS NULL)", "(a IS NOT NULL)")]
    [InlineData("(a > 1)", "(a >= 1)")]
    public void DefinitionNormalisation_KeepsSemanticDifferences(string a, string b) => SchemaDefinitionText.Same(a, b).ShouldBeFalse();

    [Fact]
    public void UnreadablePredicate_OfALeastPrivilegeLogin_StillRequiresAFilteredIndex()
    {
        // SQL Server hides filter_definition and CHECK definitions from a login without VIEW DEFINITION; the object must still exist and be filtered.
        var expected = new SchemaTable("T", [new SchemaColumn("a", "INT", "integer")], [], [new SchemaIndex("UX", true, ["a"], "([a] IS NULL)")], [], [new SchemaCheck("CK", "([a]>(0))")]);
        var hidden = expected with
        {
            Indexes = [new SchemaIndex("UX", true, ["a"], SchemaDefinitionText.Unreadable)],
            Checks = [new SchemaCheck("CK", SchemaDefinitionText.Unreadable)]
        };
        var unfiltered = expected with { Indexes = [new SchemaIndex("UX", true, ["a"])] };

        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [expected]), new("sqlserver", [hidden])).ShouldBeEmpty();
        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [expected]), new("sqlserver", [unfiltered])).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.WrongIndex);
        var unexpectedFilter = expected with { Indexes = [new SchemaIndex("UX", true, ["a"])] };
        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [unexpectedFilter]), new("sqlserver", [hidden])).ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.WrongIndex);
        var unnamed = expected with { Checks = [new SchemaCheck(null, "([a]>(0))"), new SchemaCheck(null, "([a]<(9))")] };
        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [unnamed]), new("sqlserver", [unnamed with { Checks = [new SchemaCheck(null, SchemaDefinitionText.Unreadable), new SchemaCheck(null, SchemaDefinitionText.Unreadable)] }]))
            .ShouldBeEmpty();
        GovernanceSchemaShapeComparer.Compare(new("sqlserver", [unnamed]), new("sqlserver", [unnamed with { Checks = [new SchemaCheck(null, SchemaDefinitionText.Unreadable)] }]))
            .ShouldHaveSingleItem().Kind.ShouldBe(SchemaDeviationKind.MissingCheck);
        SqlServerSchemaCatalogReader.FilterOf(null, hasFilter: true).ShouldBe(SchemaDefinitionText.Unreadable);
        SqlServerSchemaCatalogReader.FilterOf(null, hasFilter: false).ShouldBeNull();
    }

    [Fact]
    public void Message_NamesTheNewDeviationKinds()
    {
        var message = GovernanceSchemaShapeComparer.FormatMessage("PostgreSQL", "gov", [1], [],
        [
            new SchemaDeviation(SchemaDeviationKind.MissingForeignKey, "consent_write_rules", "(consent_id)", "(consent_id) REFERENCES consents (id) ON DELETE CASCADE", null),
            new SchemaDeviation(SchemaDeviationKind.MissingCheck, "tables", "ck_tables_object_kind", "CHECK (...)", null),
            new SchemaDeviation(SchemaDeviationKind.WrongCheck, "object_protection", "ck_object_protection_source", "CHECK (a)", "CHECK (b)")
        ]);

        message.ShouldContain("  missing foreign key consent_write_rules.(consent_id) (expected (consent_id) REFERENCES consents (id) ON DELETE CASCADE)\n");
        message.ShouldContain("  missing check      tables.ck_tables_object_kind (expected CHECK (...))\n");
        message.ShouldContain("  wrong check        object_protection.ck_object_protection_source (expected CHECK (a); found CHECK (b))\n");
        message.ShouldContain("governance_base_v3");
    }

    [Fact]
    public void SnapshotWithoutConstraintKeys_LoadsWithEmptyLists()
    {
        const string json = """{"engine":"postgresql","tables":[{"name":"t","columns":[{"name":"a","type":"INT","family":"integer"}],"primaryKey":["a"],"indexes":[{"name":"ix","unique":false,"columns":["a"]}]}]}""";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));

        var table = GovernanceSchemaShapeLoader.Parse(stream, "postgresql", "test").Tables.ShouldHaveSingleItem();

        table.ForeignKeys.ShouldBeEmpty();
        table.Checks.ShouldBeEmpty();
        table.Indexes.ShouldHaveSingleItem().Filter.ShouldBeNull();
        GovernanceSchemaShapeLoader.Serialize(new GovernanceSchemaShape("postgresql", [table])).ShouldNotContain("\"filter\"");
    }

    [Fact]
    public void DeltaOps_AddAndDropConstraints_AndFailClosedOnInconsistency()
    {
        var shape = new GovernanceSchemaShape("postgresql", [new SchemaTable("t", [new SchemaColumn("a", "INT", "integer")], ["a"], [], [], [])]);
        var fk = new SchemaForeignKey(["a"], "p", ["id"], "CASCADE");
        var check = new SchemaCheck("ck_t_a", "CHECK ((a > 0))");
        var delta = GovernanceSchemaShapeDelta.Parse(
            """
            {"ops":[
              {"op":"addForeignKey","table":"t","foreignKey":{"columns":["a"],"referencedTable":"p","referencedColumns":["id"],"onDelete":"CASCADE"}},
              {"op":"addCheck","table":"t","check":{"name":"ck_t_a","definition":"CHECK ((a > 0))"}},
              {"op":"addIndex","table":"t","name":"ix_t_a","columns":["a"],"filter":"(a > 0)"}
            ]}
            """,
            "test");

        var folded = GovernanceSchemaShapeFolder.Fold(shape, delta).Tables.Single();
        var foldedFk = folded.ForeignKeys.ShouldHaveSingleItem();
        (foldedFk.Columns.Single(), foldedFk.ReferencedTable, foldedFk.ReferencedColumns.Single(), foldedFk.OnDelete).ShouldBe(("a", "p", "id", "CASCADE"));
        folded.Checks.ShouldBe([check]);
        folded.Indexes.ShouldHaveSingleItem().Filter.ShouldBe("(a > 0)");

        var dropped = GovernanceSchemaShapeFolder.Fold(new GovernanceSchemaShape("postgresql", [folded]), new GovernanceSchemaShapeDelta(
        [
            new ShapeOp("dropForeignKey", "t", ForeignKey: fk),
            new ShapeOp("dropCheck", "t", Check: new SchemaCheck("CK_T_A", "ignored when named"))
        ])).Tables.Single();
        dropped.ForeignKeys.ShouldBeEmpty();
        dropped.Checks.ShouldBeEmpty();

        Should.Throw<InvalidOperationException>(() => GovernanceSchemaShapeFolder.Fold(new GovernanceSchemaShape("postgresql", [folded]), new GovernanceSchemaShapeDelta([new ShapeOp("addForeignKey", "t", ForeignKey: fk)])));
        Should.Throw<InvalidOperationException>(() => GovernanceSchemaShapeFolder.Fold(shape, new GovernanceSchemaShapeDelta([new ShapeOp("dropCheck", "t", Check: check)])));
        Should.Throw<InvalidOperationException>(() => GovernanceSchemaShapeFolder.Fold(shape, new GovernanceSchemaShapeDelta([new ShapeOp("addCheck", "t")])));
        Should.Throw<InvalidOperationException>(() => GovernanceSchemaShapeFolder.Fold(shape, new GovernanceSchemaShapeDelta([new ShapeOp("dropForeignKey", "t", ForeignKey: fk)])));
    }

    [Theory]
    [InlineData("postgresql", "object_protection", "ck_object_protection_source")]
    [InlineData("postgresql", "column_classifications", "ck_column_classifications_source")]
    [InlineData("postgresql", "access_profile_assignments", "ck_access_profile_assignments_status")]
    [InlineData("postgresql", "lineage_nodes", "ck_lineage_nodes_node_type")]
    [InlineData("sqlserver", "OBJECT_PROTECTION", "CK_OBJECT_PROTECTION_SOURCE")]
    [InlineData("sqlserver", "COLUMN_CLASSIFICATIONS", "CK_COLUMN_CLASSIFICATIONS_SOURCE")]
    [InlineData("sqlserver", "ACCESS_PROFILE_ASSIGNMENTS", "ck_access_profile_assignments_status")]
    [InlineData("sqlserver", "CONSENT_EVENT_HEADS", "CK_CONSENT_EVENT_HEADS_SEQ")]
    [InlineData("sqlserver", "LINEAGE_NODES", "CK_LINEAGE_NODES_NODE_TYPE")]
    public void FoldedAndNewChecks_ArePartOfTheBaseShape(string engine, string table, string check) =>
        Snapshot(engine).Tables.Single(t => t.Name == table).Checks!.Select(c => c.Name).ShouldContain(check);
}
