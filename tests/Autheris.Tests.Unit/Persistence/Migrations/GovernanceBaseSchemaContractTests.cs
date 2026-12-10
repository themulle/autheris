using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>
/// The tenant-isolation invariants of the governance schema, asserted against the folded base (SQL text and v0001 shape).
/// They replace the per-step tenant assertions of the retired migration steps.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceBaseSchemaContractTests
{
    private static SchemaTable Table(string engine, string name) =>
        GovernanceSchemaShapeLoader.LoadEmbedded(engine).Tables.Single(t => string.Equals(t.Name, name, StringComparison.OrdinalIgnoreCase));

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void ConsentRequests_TenantId_IsNotNullWithoutDefault(string engine)
    {
        Table(engine, "CONSENT_REQUESTS").Columns.Single(c => c.Name == "tenant_id").Nullable.ShouldBeFalse();
        GovernanceBaseStep.ReadSql(engine).ShouldNotContain("legacy-single-tenant", Case.Insensitive);
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void GoldenQueries_AreTenantScoped(string engine)
    {
        var table = Table(engine, "GOLDEN_QUERIES");
        table.PrimaryKey.ShouldBe(["id"]);
        table.Columns.Single(c => c.Name == "tenant_id").Nullable.ShouldBeFalse();
        table.Columns.Single(c => c.Name == "source_key").Nullable.ShouldBeFalse();
        table.Indexes.ShouldContain(i => i.Unique && i.Columns.SequenceEqual(new[] { "tenant_id", "table_id", "source", "source_key" }, StringComparer.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void DataProducts_KeepTheTenantInEveryKey(string engine)
    {
        foreach (var name in new[] { "DATA_PRODUCTS", "DATA_PRODUCT_VERSIONS" })
        {
            var table = Table(engine, name);
            table.PrimaryKey[0].ShouldBe("tenant_id");
            table.Columns.Single(c => c.Name == "tenant_id").Nullable.ShouldBeFalse();
        }

        Table(engine, "DATA_PRODUCTS").PrimaryKey.ShouldBe(["tenant_id", "product_schema", "product_name"]);
        Table(engine, "DATA_PRODUCTS").Indexes.ShouldContain(i => i.Unique && i.Columns.SequenceEqual(new[] { "tenant_id", "id" }, StringComparer.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void AccessProfileItems_BothTablesHaveTenantIdInPkAndFk(string engine)
    {
        Table(engine, "ACCESS_PROFILE_ITEMS").PrimaryKey.ShouldBe(["tenant_id", "profile_id", "item_no"]);
        Table(engine, "ACCESS_PROFILE_CLASSIFICATION_ACCESS").PrimaryKey.ShouldBe(["tenant_id", "profile_id", "code"]);

        var sql = GovernanceBaseStep.ReadSql(engine);
        sql.ShouldContain("(tenant_id, profile_id, item_no)");
        sql.ShouldContain("(tenant_id, profile_id, code)");
        System.Text.RegularExpressions.Regex.Count(sql, @"FK_ACCESS_PROFILE_(ITEMS|CLASSIFICATION_ACCESS)_PROFILE\s+FOREIGN KEY \(tenant_id, profile_id\)", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            .ShouldBe(2, "both tables reference the profile by (tenant_id, profile_id)");
        sql.ShouldContain("ON DELETE CASCADE");
        sql.ShouldContain("CHECK (access_level IN (0, 1, 2))");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void TenantScopedV3Tables_KeyEveryRowByItsTenant(string engine)
    {
        // Issue #1785: the consent event heads and the lineage tables are tenant-scoped (lineage by the lower-cased tenant key).
        Table(engine, "CONSENT_EVENT_HEADS").PrimaryKey.ShouldBe(["tenant_id"]);
        Table(engine, "CONSENT_EVENT_HEADS").Columns.Single(c => c.Name == "last_seq").Nullable.ShouldBeFalse();
        Table(engine, "LINEAGE_NODES").PrimaryKey.ShouldBe(["tenant_key", "node_id"]);
        Table(engine, "LINEAGE_GRAPH_STATE").PrimaryKey.ShouldBe(["tenant_key"]);
        foreach (var table in new[] { "CONSENT_EVENT_HEADS", "LINEAGE_NODES", "LINEAGE_GRAPH_STATE" })
        {
            Autheris.Infrastructure.Persistence.GovernanceGlobalTables.IsGlobal(table).ShouldBeFalse();
        }
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void FoldedSteps0002And0003_ArePartOfTheBase(string engine)
    {
        var protection = Table(engine, "OBJECT_PROTECTION");
        protection.Columns.Single(c => c.Name == "source").Nullable.ShouldBeFalse();
        var assignments = Table(engine, "ACCESS_PROFILE_ASSIGNMENTS");
        assignments.Columns.Select(c => c.Name).ShouldContain("assignment_id");
        assignments.Columns.Single(c => c.Name == "status").Nullable.ShouldBeFalse();
        assignments.Indexes.ShouldContain(i => i.Unique && i.Columns.SequenceEqual(new[] { "tenant_id", "assignment_id" }, StringComparer.OrdinalIgnoreCase));
    }
}
