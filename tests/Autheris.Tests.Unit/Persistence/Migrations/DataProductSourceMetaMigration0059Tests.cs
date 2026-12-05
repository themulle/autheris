using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Autheris.Infrastructure.Persistence.Products;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class DataProductSourceMetaMigration0059Tests
{
    [Fact]
    public void Migration0059_ExistsPassesStepSqlLintAndAddsSourceMetaJson()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var steps = SqlMigrationStep.LoadEmbedded(engine);
            var step = steps.Single(static s => s.Version == 59 && s.Name == "data_product_source_meta");
            StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
            step.Sql.ShouldContain("source_meta_json");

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

            var shape = GovernanceSchemaShapeLoader.LoadAt(engine, 59, steps.ToDictionary(static s => s.Version, static s => s.ShapeDelta));
            var table = shape.Tables.Single(static t => string.Equals(t.Name, "DATA_PRODUCTS", StringComparison.OrdinalIgnoreCase));
            table.Columns.Single(static c => c.Name == "source_meta_json").Nullable.ShouldBeTrue();
        }
    }

    [Fact]
    public void Migration0059_ChecksumMatchesGoldenFile()
    {
        var repoRoot = FindRepoRoot();
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var step = SqlMigrationStep.LoadEmbedded(engine).Single(static s => s.Version == 59 && s.Name == "data_product_source_meta");
            var checksumsPath = Path.Combine(repoRoot, "tests", "Autheris.Tests.Architecture", "Golden", "GovernanceSteps", $"checksums.{engine}.txt");
            var line = File.ReadAllLines(checksumsPath).Single(static l => l.StartsWith("0059 data_product_source_meta ", StringComparison.Ordinal));
            step.Checksum.ShouldBe(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[2]);
        }
    }

    [Fact]
    public void ReadProduct_HydratesSourceMetaJson_AndIgnoresMissingLegacyColumn()
    {
        var table = BuildProductReaderTable(includeSourceMetaColumn: true);
        var serialized = CatalogTablePersistedProjection.SerializeSourceMeta(new Dictionary<string, string>
        {
            ["git_repository"] = "org/analytics",
            ["git_commit"] = "0123456789abcdef"
        });
        AddProductRow(table, serialized);

        using var reader = table.CreateDataReader();
        reader.Read().ShouldBeTrue();
        var product = DataProductStoreSql.ReadProduct(reader, new TenantId("tenant-a"));
        product.SourceMeta.ShouldNotBeNull();
        product.SourceMeta!["git_repository"].ShouldBe("org/analytics");
        product.SourceMeta!["git_commit"].ShouldBe("0123456789abcdef");

        var legacyTable = BuildProductReaderTable(includeSourceMetaColumn: false);
        AddProductRow(legacyTable, sourceMetaJson: null);
        using var legacyReader = legacyTable.CreateDataReader();
        legacyReader.Read().ShouldBeTrue();
        var legacyProduct = DataProductStoreSql.ReadProduct(legacyReader, new TenantId("tenant-a"));
        legacyProduct.SourceMeta.ShouldBeNull();
    }

    private static DataTable BuildProductReaderTable(bool includeSourceMetaColumn)
    {
        var table = new DataTable();
        (string Name, Type Type)[] columns =
        [
            ("id", typeof(string)),
            ("schema_name", typeof(string)),
            ("name", typeof(string)),
            ("kind", typeof(string)),
            ("definition", typeof(string)),
            ("definition_hash", typeof(string)),
            ("base_objects_json", typeof(string)),
            ("columns_json", typeof(string)),
            ("owner", typeof(string)),
            ("creator_authority", typeof(string)),
            ("status", typeof(string)),
            ("managed_by", typeof(string)),
            ("load_settings_json", typeof(string)),
            ("limits_json", typeof(string)),
            ("description", typeof(string)),
            ("owner_group_sid", typeof(string)),
            ("default_class", typeof(string)),
            ("visibility", typeof(string)),
            ("version", typeof(int)),
            ("created_at", typeof(DateTimeOffset)),
            ("updated_at", typeof(DateTimeOffset))
        ];
        foreach (var (name, type) in columns)
        {
            table.Columns.Add(name, type);
        }

        if (includeSourceMetaColumn)
        {
            table.Columns.Add("source_meta_json", typeof(string));
        }

        return table;
    }

    private static void AddProductRow(DataTable table, string? sourceMetaJson)
    {
        var row = table.NewRow();
        row["id"] = Guid.NewGuid().ToString("D");
        row["schema_name"] = "sales";
        row["name"] = "orders_view";
        row["kind"] = nameof(DataProductKind.View);
        row["definition"] = "SELECT id FROM crm.public.orders";
        row["definition_hash"] = "sha256:0123";
        row["base_objects_json"] = "[\"crm.public.orders\"]";
        row["columns_json"] = "[]";
        row["owner"] = "S-1-5-21-1001";
        row["creator_authority"] = nameof(ProductCreatorAuthority.GitSync);
        row["status"] = nameof(DataProductStatus.Active);
        row["managed_by"] = "Git";
        row["load_settings_json"] = "{\"strategy\":\"Full\",\"schedule\":\"Daily\",\"watermarkColumn\":null,\"lookbackDays\":null}";
        row["limits_json"] = "{\"maxRows\":1000,\"timeoutSeconds\":30}";
        row["description"] = DBNull.Value;
        row["owner_group_sid"] = DBNull.Value;
        row["default_class"] = DBNull.Value;
        row["visibility"] = "on_request";
        row["version"] = 1;
        var now = new DateTimeOffset(2026, 12, 5, 0, 0, 0, TimeSpan.Zero);
        row["created_at"] = now;
        row["updated_at"] = now;
        if (table.Columns.Contains("source_meta_json"))
        {
            row["source_meta_json"] = (object?)sourceMetaJson ?? DBNull.Value;
        }

        table.Rows.Add(row);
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
