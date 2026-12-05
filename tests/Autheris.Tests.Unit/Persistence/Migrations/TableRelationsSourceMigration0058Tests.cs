using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

public sealed class TableRelationsSourceMigration0058Tests
{
    [Fact]
    public void Migration0058_ExistsPassesStepSqlLintAndAddsNotNullSourceColumn()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var steps = SqlMigrationStep.LoadEmbedded(engine);
            var step = steps.Single(s => s.Version == 58 && s.Name == "table_relations_source");
            StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
            step.Sql.ShouldContain("source");
            step.Sql.ShouldContain("'manual'");
            step.Sql.ShouldContain("'dbt'");
            step.Sql.ShouldContain(engine == "postgresql" ? "IF NOT EXISTS" : "COL_LENGTH");

            var shape = GovernanceSchemaShapeLoader.LoadAt(engine, 58, steps.ToDictionary(s => s.Version, s => s.ShapeDelta));
            var relations = shape.Tables.Single(t => string.Equals(t.Name, "TABLE_RELATIONS", StringComparison.OrdinalIgnoreCase));
            var sourceCol = relations.Columns.Single(c => c.Name == "source");
            sourceCol.Nullable.ShouldBeFalse();
        }
    }

    [Fact]
    public void Migration0058_ChecksumMatchesGoldenFile()
    {
        var repoRoot = FindRepoRoot();
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var step = SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 58 && s.Name == "table_relations_source");
            var checksumsPath = Path.Combine(repoRoot, "tests", "Autheris.Tests.Architecture", "Golden", "GovernanceSteps", $"checksums.{engine}.txt");
            var line = File.ReadAllLines(checksumsPath).Single(l => l.StartsWith("0058 table_relations_source ", StringComparison.Ordinal));
            step.Checksum.ShouldBe(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[2]);
        }
    }

    [Theory]
    [InlineData("manual", RelationSource.Manual)]
    [InlineData("dbt", RelationSource.Dbt)]
    [InlineData("DBT", RelationSource.Dbt)]
    [InlineData(null, RelationSource.Manual)]
    public void Hydrator_And_Assembler_RoundTripRelationSource(string? storedSource, RelationSource expected)
    {
        using var reader = BuildRelationRowTable(storedSource, includeSourceColumn: true).CreateDataReader();
        reader.Read().ShouldBeTrue();

        var row = CatalogRowHydrator.ReadRelationRow(reader);
        row.Source.ShouldBe(expected);

        var relations = RelationRowAssembler.Assemble([row]);
        var assembled = relations.ShouldHaveSingleItem();
        assembled.Source.ShouldBe(expected);
        assembled.Inverted().Source.ShouldBe(expected);
    }

    [Fact]
    public void Hydrator_WithoutSourceColumn_DefaultsToManual()
    {
        using var reader = BuildRelationRowTable(null, includeSourceColumn: false).CreateDataReader();
        reader.Read().ShouldBeTrue();

        var row = CatalogRowHydrator.ReadRelationRow(reader);
        row.Source.ShouldBe(RelationSource.Manual);
    }

    private static DataTable BuildRelationRowTable(string? source, bool includeSourceColumn)
    {
        var table = new DataTable();
        (string Name, Type Type)[] baseCols =
        [
            ("id", typeof(string)),
            ("parent_table_id", typeof(string)),
            ("child_table_id", typeof(string)),
            ("relation_name", typeof(string)),
            ("cardinality", typeof(string)),
            ("p_domain", typeof(string)),
            ("p_schema", typeof(string)),
            ("p_table", typeof(string)),
            ("c_domain", typeof(string)),
            ("c_schema", typeof(string)),
            ("c_table", typeof(string)),
            ("key_ordinal", typeof(int)),
            ("parent_column", typeof(string)),
            ("child_column", typeof(string)),
            ("allow_cross_data_source", typeof(bool))
        ];
        foreach (var (name, type) in baseCols)
        {
            table.Columns.Add(name, type);
        }

        if (includeSourceColumn)
        {
            table.Columns.Add("source", typeof(string));
        }

        var row = table.NewRow();
        row["id"] = Guid.NewGuid().ToString();
        row["parent_table_id"] = Guid.NewGuid().ToString();
        row["child_table_id"] = Guid.NewGuid().ToString();
        row["relation_name"] = "orders_to_customers";
        row["cardinality"] = "OneToMany";
        row["p_domain"] = "db";
        row["p_schema"] = "s";
        row["p_table"] = "customers";
        row["c_domain"] = "db";
        row["c_schema"] = "s";
        row["c_table"] = "orders";
        row["key_ordinal"] = 1;
        row["parent_column"] = "id";
        row["child_column"] = "customer_id";
        row["allow_cross_data_source"] = false;
        if (includeSourceColumn)
        {
            row["source"] = (object?)source ?? DBNull.Value;
        }

        table.Rows.Add(row);
        return table;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }
}
