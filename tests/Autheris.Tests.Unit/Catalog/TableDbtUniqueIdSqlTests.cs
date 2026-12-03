namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Reflection;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

/// <summary>Issue #666: TABLES.dbt_unique_id is read with the entry, written on insert and kept when an update carries none.</summary>
public sealed class TableDbtUniqueIdSqlTests
{
    private static string Sql(string name) =>
        (string)typeof(GovernanceRepository).GetNestedType("CatalogSql", BindingFlags.NonPublic)!
            .GetField(name, BindingFlags.Public | BindingFlags.Static)!.GetRawConstantValue()!;

    [Theory]
    [InlineData("SelectTableEntitySql")]
    [InlineData("SelectActiveTableEntitiesSql")]
    public void EntityReads_SelectTheUniqueId(string field) => Sql(field).ShouldContain("dbt_unique_id");

    [Fact]
    public void UpsertPg_KeepsStoredUniqueId_WhenIncomingIsNull() =>
        Sql("UpsertTableSqlPg").ShouldContain("dbt_unique_id = COALESCE(EXCLUDED.dbt_unique_id, TABLES.dbt_unique_id)");

    [Fact]
    public void UpsertSs_KeepsStoredUniqueId_WhenIncomingIsNull() =>
        Sql("UpsertTableSqlSs").ShouldContain("dbt_unique_id = COALESCE(@dbtUniqueId, t.dbt_unique_id)");

    [Theory]
    [InlineData("UpsertTableSqlPg")]
    [InlineData("UpsertTableSqlSs")]
    public void Upsert_InsertsTheUniqueId(string field)
    {
        var sql = Sql(field);
        sql.ShouldContain("non_personal, dbt_unique_id, object_kind, metric_view_count_measure, source_description, source_meta_json)");
        sql.ShouldContain("@dbtUniqueId");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void Step0012_IsEmbedded_AddsANullableColumnWithoutBackfill(string engine)
    {
        var step = SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 12);

        step.Name.ShouldBe("dbt_unique_id");
        step.Sql.ShouldContain("dbt_unique_id");
        step.Sql.ShouldContain("NULL");
        step.Sql.ShouldNotContain("UPDATE ");
        step.Sql.ShouldNotContain("NOT NULL");
    }

    [Fact]
    public void PersistedProjection_DetectsReboundUniqueId_AsRestrictiveChange()
    {
        var tableId = Guid.NewGuid();
        var identifier = new TableIdentifier("warehouse", "erp", "tcpvmi001108");
        var before = new TableMetadata
        {
            Identifier = identifier,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSql",
                SourceName = "warehouse",
                SchemaName = "erp",
                TableName = "tcpvmi001108",
                DisplayName = "cpvmi001",
                DbtUniqueId = "source.pkg.erp.cpvmi001"
            }
        };
        var after = before with
        {
            Table = before.Table with { DbtUniqueId = "source.pkg.erp.tcpvmi001108" }
        };

        var diff = CatalogTablePersistedProjection.Compare(
            CatalogTablePersistedProjection.From(before),
            CatalogTablePersistedProjection.From(after));

        diff.Classification.ShouldBe(CatalogWriteClassification.Restrictive);
        diff.ChangedPathCount.ShouldBe(1);
    }
}
