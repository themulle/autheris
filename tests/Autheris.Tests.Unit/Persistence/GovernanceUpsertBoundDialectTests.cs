namespace Autheris.Tests.Unit.Persistence;

using System;
using Autheris.Infrastructure.Persistence.Dialects;
using Shouldly;
using Xunit;

/// <summary>
/// #1856: the hand-written upsert pairs of the table write policy and procedure definition stores moved behind
/// <see cref="IGovernanceSqlDialect.UpsertBound"/>. The expected texts are the former hand-written statements, byte for byte, so the move
/// cannot change SQL semantics.
/// </summary>
public sealed class GovernanceUpsertBoundDialectTests
{
    private static readonly GovernanceUpsertColumn[] TableWritePolicyColumns =
    [
        GovernanceUpsertColumn.Key("table_id", "@tableId"),
        new("mode", "@mode"),
        new("allowed_operations_json", "@allowedOps"),
        new("writable_columns_json", "@writableCols"),
        new("require_pk_predicate", "@requirePk"),
        new("require_row_filter", "@requireRowFilter"),
        new("max_rows_per_statement", "@maxRows"),
        new("server_stamped_columns_json", "@stampedCols"),
        new("updated_by", "@updatedBy"),
        new("updated_at", "@updatedAt"),
    ];

    private static readonly GovernanceUpsertColumn[] ProcedureColumns =
    [
        GovernanceUpsertColumn.Key("name", "@name"),
        new("yaml_content", "@yamlContent"),
        new("yaml_hash", "@yamlHash"),
        new("ddl_hash", "@ddlHash"),
        new("product_schema", "@productSchema"),
        new("product_name", "@productName"),
        new("procedure_name", "@procedureName"),
        new("data_source", "@dataSource"),
        new("origin", "@origin"),
        new("state", "@state"),
        new("commit_sha", "@commitSha"),
        GovernanceUpsertColumn.InsertOnly("created_at", "@createdAt"),
        new("updated_at", "@updatedAt"),
    ];

    private const string TableWritePolicyColumnList =
        "table_id, mode, allowed_operations_json, writable_columns_json, require_pk_predicate, require_row_filter, max_rows_per_statement, server_stamped_columns_json, updated_by, updated_at";

    private const string ProcedureColumnList =
        "name, yaml_content, yaml_hash, ddl_hash, product_schema, product_name, " +
        "procedure_name, data_source, origin, state, commit_sha, created_at, updated_at";

    private static readonly IGovernanceSqlDialect Pg = new PostgreSqlGovernanceDialect("Host=localhost;Database=gov");
    private static readonly IGovernanceSqlDialect Ss = new SqlServerGovernanceDialect("Server=localhost;Database=gov");

    [Fact]
    public void Table_write_policy_upsert_matches_the_former_postgresql_statement()
    {
        Pg.UpsertBound(GovernanceTable.TableWritePolicies, TableWritePolicyColumns).ShouldBe(
            "INSERT INTO table_write_policies (" + TableWritePolicyColumnList + ") VALUES (@tableId, @mode, @allowedOps, @writableCols, @requirePk, @requireRowFilter, @maxRows, @stampedCols, @updatedBy, @updatedAt) " +
            "ON CONFLICT (table_id) DO UPDATE SET mode = EXCLUDED.mode, allowed_operations_json = EXCLUDED.allowed_operations_json, writable_columns_json = EXCLUDED.writable_columns_json, " +
            "require_pk_predicate = EXCLUDED.require_pk_predicate, require_row_filter = EXCLUDED.require_row_filter, max_rows_per_statement = EXCLUDED.max_rows_per_statement, " +
            "server_stamped_columns_json = EXCLUDED.server_stamped_columns_json, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at");
    }

    [Fact]
    public void Table_write_policy_upsert_matches_the_former_sql_server_statement()
    {
        Ss.UpsertBound(GovernanceTable.TableWritePolicies, TableWritePolicyColumns).ShouldBe(
            "MERGE dbo.TABLE_WRITE_POLICIES WITH (HOLDLOCK) AS target USING (VALUES (@tableId)) AS source (table_id) " +
            "ON target.table_id = source.table_id " +
            "WHEN MATCHED THEN UPDATE SET mode = @mode, allowed_operations_json = @allowedOps, writable_columns_json = @writableCols, " +
            "require_pk_predicate = @requirePk, require_row_filter = @requireRowFilter, max_rows_per_statement = @maxRows, " +
            "server_stamped_columns_json = @stampedCols, updated_by = @updatedBy, updated_at = @updatedAt " +
            "WHEN NOT MATCHED THEN INSERT (" + TableWritePolicyColumnList + ") VALUES (@tableId, @mode, @allowedOps, @writableCols, @requirePk, @requireRowFilter, @maxRows, @stampedCols, @updatedBy, @updatedAt);");
    }

    [Fact]
    public void Procedure_definition_upsert_matches_the_former_postgresql_statement_and_keeps_created_at_on_conflict()
    {
        Pg.UpsertBound(GovernanceTable.ProcedureDefinitions, ProcedureColumns).ShouldBe(
            "INSERT INTO procedure_definitions (" + ProcedureColumnList + ") " +
            "VALUES (@name, @yamlContent, @yamlHash, @ddlHash, @productSchema, @productName, " +
            "@procedureName, @dataSource, @origin, @state, @commitSha, @createdAt, @updatedAt) " +
            "ON CONFLICT (name) DO UPDATE SET " +
            "yaml_content = EXCLUDED.yaml_content, yaml_hash = EXCLUDED.yaml_hash, ddl_hash = EXCLUDED.ddl_hash, " +
            "product_schema = EXCLUDED.product_schema, product_name = EXCLUDED.product_name, " +
            "procedure_name = EXCLUDED.procedure_name, data_source = EXCLUDED.data_source, " +
            "origin = EXCLUDED.origin, state = EXCLUDED.state, commit_sha = EXCLUDED.commit_sha, " +
            "updated_at = EXCLUDED.updated_at");
    }

    [Fact]
    public void Procedure_definition_upsert_matches_the_former_sql_server_statement_and_keeps_created_at_on_match()
    {
        Ss.UpsertBound(GovernanceTable.ProcedureDefinitions, ProcedureColumns).ShouldBe(
            "MERGE dbo.PROCEDURE_DEFINITIONS WITH (HOLDLOCK) AS target " +
            "USING (VALUES (@name)) AS source (name) " +
            "ON target.name = source.name " +
            "WHEN MATCHED THEN UPDATE SET " +
            "yaml_content = @yamlContent, yaml_hash = @yamlHash, ddl_hash = @ddlHash, " +
            "product_schema = @productSchema, product_name = @productName, " +
            "procedure_name = @procedureName, data_source = @dataSource, " +
            "origin = @origin, state = @state, commit_sha = @commitSha, updated_at = @updatedAt " +
            "WHEN NOT MATCHED THEN INSERT (" + ProcedureColumnList + ") " +
            "VALUES (@name, @yamlContent, @yamlHash, @ddlHash, @productSchema, @productName, " +
            "@procedureName, @dataSource, @origin, @state, @commitSha, @createdAt, @updatedAt);");
    }

    [Fact]
    public void Key_only_upsert_inserts_when_absent_and_never_updates()
    {
        GovernanceUpsertColumn[] columns = [GovernanceUpsertColumn.Key("id", "@id"), GovernanceUpsertColumn.InsertOnly("created_at", "@at")];

        Pg.UpsertBound(GovernanceTable.TableWritePolicies, columns)
            .ShouldBe("INSERT INTO table_write_policies (id, created_at) VALUES (@id, @at) ON CONFLICT (id) DO NOTHING");
        Ss.UpsertBound(GovernanceTable.TableWritePolicies, columns)
            .ShouldBe("MERGE dbo.TABLE_WRITE_POLICIES WITH (HOLDLOCK) AS target USING (VALUES (@id)) AS source (id) ON target.id = source.id " +
                      "WHEN NOT MATCHED THEN INSERT (id, created_at) VALUES (@id, @at);");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Upsert_refuses_unsafe_identifiers_parameters_and_a_missing_key()
    {
        foreach (var dialect in new[] { Pg, Ss })
        {
            Should.Throw<ArgumentException>(() => dialect.UpsertBound(
                GovernanceTable.TableWritePolicies, [GovernanceUpsertColumn.Key("id; DROP TABLE x", "@id")]));
            Should.Throw<ArgumentException>(() => dialect.UpsertBound(
                GovernanceTable.TableWritePolicies, [GovernanceUpsertColumn.Key("id", "@id) OR (1=1")]));
            Should.Throw<ArgumentException>(() => dialect.UpsertBound(
                GovernanceTable.TableWritePolicies, [GovernanceUpsertColumn.Key("id", "id")]));
            Should.Throw<ArgumentException>(() => dialect.UpsertBound(
                GovernanceTable.TableWritePolicies, [new GovernanceUpsertColumn("value", "@value")]));
            Should.Throw<ArgumentException>(() => dialect.UpsertBound(GovernanceTable.TableWritePolicies, []));
        }
    }
}
