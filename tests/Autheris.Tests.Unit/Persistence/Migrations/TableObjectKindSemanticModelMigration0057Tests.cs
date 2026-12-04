using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.OData;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class TableObjectKindSemanticModelMigration0057Tests
{
    [Fact]
    public void Migration0057_ExistsPassesStepSqlLintAndAllowsSemanticModelObjectKind()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var steps = SqlMigrationStep.LoadEmbedded(engine);
            var step = steps.Single(s => s.Version == 57 && s.Name == "tables_object_kind_semantic_model");
            StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
            step.Sql.ShouldContain("table");
            step.Sql.ShouldContain("view");
            step.Sql.ShouldContain("metric_view");
            step.Sql.ShouldContain("procedure");
            step.Sql.ShouldContain("semantic_model");

            var nonCommentLines = step.Sql
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(static l => !l.StartsWith("--", StringComparison.Ordinal))
                .ToArray();
            foreach (var line in nonCommentLines)
            {
                if (Regex.IsMatch(line, @"\bALTER\b", RegexOptions.IgnoreCase))
                {
                    Regex.IsMatch(line, @"\bALTER\s+TABLE\s+", RegexOptions.IgnoreCase).ShouldBeTrue($"Line must use 'ALTER TABLE ': {line}");
                }

                Regex.IsMatch(line, @"\bALTER\s+(?!TABLE\b)", RegexOptions.IgnoreCase).ShouldBeFalse($"Invalid ALTER target in: {line}");
            }

            var shape = GovernanceSchemaShapeLoader.LoadAt(engine, 57, steps.ToDictionary(static s => s.Version, static s => s.ShapeDelta));
            var tablesTable = shape.Tables.Single(static t => string.Equals(t.Name, "TABLES", StringComparison.OrdinalIgnoreCase));
            tablesTable.Columns.Single(static c => c.Name == "object_kind").Nullable.ShouldBeFalse();
        }
    }

    [Fact]
    public void Migration0057_ChecksumMatchesGoldenFile()
    {
        var repoRoot = FindRepoRoot();
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var step = SqlMigrationStep.LoadEmbedded(engine).Single(static s => s.Version == 57 && s.Name == "tables_object_kind_semantic_model");
            var checksumsPath = Path.Combine(repoRoot, "tests", "Autheris.Tests.Architecture", "Golden", "GovernanceSteps", $"checksums.{engine}.txt");
            var line = File.ReadAllLines(checksumsPath).Single(static l => l.StartsWith("0057 tables_object_kind_semantic_model ", StringComparison.Ordinal));
            step.Checksum.ShouldBe(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[2]);
        }
    }

    [Fact]
    public void Hydrator_Projection_Ratchet_AndOData_SupportSemanticModelKind()
    {
        var table = new DataTable();
        (string Name, Type Type)[] columns =
        [
            ("id", typeof(string)), ("source_type", typeof(string)), ("source_name", typeof(string)), ("schema_name", typeof(string)),
            ("table_name", typeof(string)), ("display_name", typeof(string)), ("is_active", typeof(int)), ("data_source_type", typeof(int)),
            ("http_endpoint_json", typeof(string)), ("plugin_name", typeof(string)), ("description", typeof(string)),
            ("long_description", typeof(string)), ("doc_source", typeof(string)), ("required_filter_columns_json", typeof(string)),
            ("texts_json", typeof(string)), ("min_group_size", typeof(int)), ("non_personal", typeof(int)), ("dbt_unique_id", typeof(string)),
            ("object_kind", typeof(string)), ("metric_view_count_measure", typeof(string))
        ];
        foreach (var (name, type) in columns)
        {
            table.Columns.Add(name, type);
        }

        var row = table.NewRow();
        row["id"] = Guid.NewGuid().ToString();
        row["source_type"] = "dbt";
        row["source_name"] = "semantic";
        row["schema_name"] = "t_0123456789abcdef";
        row["table_name"] = "orders_model";
        row["display_name"] = "Orders Model";
        row["is_active"] = 1;
        row["data_source_type"] = 0;
        row["object_kind"] = "semantic_model";
        table.Rows.Add(row);

        using var reader = table.CreateDataReader();
        reader.Read().ShouldBeTrue();
        var hydrated = CatalogRowHydrator.ReadTableEntity(reader);
        hydrated.ObjectKind.ShouldBe(DiscoveryObjectKind.SemanticModel);

        var metadata = new TableMetadata
        {
            Identifier = new TableIdentifier("semantic", "t_0123456789abcdef", "orders_model"),
            Table = hydrated,
            Columns = [new TableColumn { ColumnName = "order_id", DataType = "varchar" }]
        };

        var projected = CatalogTablePersistedProjection.From(metadata);
        projected.Values["table.object_kind"].ShouldBe("semantic_model");

        var existingView = metadata with { Table = hydrated with { ObjectKind = DiscoveryObjectKind.View } };
        CatalogGovernanceRatchet.Merge(metadata, existingView).Table.ObjectKind.ShouldBe(DiscoveryObjectKind.SemanticModel);

        ODataHandler.IsExposableObjectKind(DiscoveryObjectKind.SemanticModel).ShouldBeFalse();
        DiscoveryObjectKind.SemanticModel.ToWireName().ShouldBe("semantic_model");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Repository root not found.");
    }
}
