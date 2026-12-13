namespace Autheris.Infrastructure.Persistence.Migrations;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;

/// <summary>
/// Fail-closed precondition of governance step 0004 (single governance domain, #1851). It runs inside the step transaction before any
/// statement and refuses the step with <c>GOVERNANCE_MULTI_TENANT_DATA</c> (nothing executed) when
/// <list type="bullet">
/// <item>the tenant columns of the governance tables hold more than one tenant id (the reserved platform bucket, <c>*</c> and empty values
/// excluded), or</item>
/// <item>a key that is rebuilt without the tenant column would hold duplicates.</item>
/// </list>
/// Findings name tables, keys and counts; tenant ids are listed (at most ten) because the operator must split or export them first.
/// </summary>
internal static class TenantRemovalPrecondition
{
    public const string ErrorCode = "GOVERNANCE_MULTI_TENANT_DATA";
    private const int MaxListedValues = 10;

    private static readonly string[] TenantColumns = ["tenant_id", "owner_tenant_id", "tenant_key", "doc_tenant_id"];

    /// <summary>The keys the step rebuilds without the tenant column: table and remaining key columns.</summary>
    internal static readonly (string Table, string Columns)[] RebuiltKeys =
    [
        ("caller_attribute_service_sets", "application_id, attribute_name"),
        ("caller_attributes", "name"),
        ("virtual_filter_access_profiles", "name"),
        ("virtual_filters", "name"),
        ("access_profile_assignment_decisions", "decision_id"),
        ("access_profile_assignments", "profile_id, subject_type, subject_norm"),
        ("access_profile_classification_access", "profile_id, code"),
        ("access_profile_items", "profile_id, item_no"),
        ("access_profiles", "profile_id"),
        ("catalog_changes", "seq"),
        ("catalog_object_versions", "object_id"),
        ("consent_approving_owners", "consent_id, owner_sid_norm"),
        ("consent_events", "seq"),
        ("consent_row_scopes", "consent_id, entry_no"),
        ("consent_workflow_routes", "scope_kind, scope_ref"),
        ("consumer_app_queryname_daily", "table_id, day, application, query_name"),
        ("data_product_versions", "product_id, version"),
        ("data_products", "product_schema, product_name"),
        ("doc_tenant_documents", "app_id, category, doc_id"),
        ("functional_right_mappings", "realm_id, group_or_role, functional_right"),
        ("governance_domain_tables", "table_id"),
        ("grant_record_heads_archive", "step"),
        ("grant_records", "seq"),
        ("identity_group_members", "realm_id, group_id, user_key"),
        ("identity_group_nesting", "realm_id, parent_group_id, child_group_id"),
        ("identity_groups", "realm_id, group_id"),
        ("identity_locks", "realm_id, user_key"),
        ("identity_users", "realm_id, user_key"),
        ("lineage_nodes", "node_id"),
        ("object_protection", "table_id, column_name"),
        ("procedure_definitions", "name"),
        ("profile_assignment_items", "request_id, item_no, owner_sid"),
        ("scim_realm_sync_state", "realm_id"),
        ("table_write_policies", "table_id"),
        ("uc_grant_provisioning", "consent_id"),
        ("usage_grant_daily", "day, grant_id, data_source, table_id"),
        ("usage_grant_ref", "grant_id"),
        ("usage_group_set", "group_set_id, group_sid"),
        ("usage_tariff", "data_source, version"),
        ("access_profile_assignments", "assignment_id"),
        ("access_profile_items", "profile_id, object_ref"),
        ("consent_requests", "external_system_id, external_reference"),
        ("doc_links", "link_digest"),
        ("external_workflow_systems", "client_id"),
        ("golden_queries", "table_id, source, source_key"),
        ("governance_deputy_relations", "source, external_id"),
        ("governance_domains", "name"),
        ("identity_groups", "realm_id, object_sid"),
        ("identity_groups", "realm_id, external_id"),
        ("identity_users", "realm_id, entra_object_id"),
        ("identity_users", "realm_id, immutable_id"),
        ("identity_users", "realm_id, object_sid"),
        ("identity_users", "realm_id, upn"),
        ("identity_users", "realm_id, external_id")
    ];

    public static async Task CheckAsync(MigrationContext ctx, bool postgreSql)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        var columns = await ReadTenantColumnsAsync(ctx, postgreSql).ConfigureAwait(false);
        var values = new SortedSet<string>(StringComparer.Ordinal);
        var tablesWithData = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (table, column) in columns)
        {
            if (string.Equals(table, "tenant_registry", StringComparison.OrdinalIgnoreCase))
            {
                // The registry lists identity-provider tenants seen at ingress, not governance data; the step drops it.
                continue;
            }

            var sql = $"SELECT DISTINCT {column} FROM {Qualify(table, postgreSql)} WHERE {column} IS NOT NULL AND {column} <> '' AND {column} <> '*' AND {column} NOT LIKE '\\_%' ESCAPE '\\'";
            foreach (var value in await ReadStringsAsync(ctx, sql).ConfigureAwait(false))
            {
                values.Add(value);
                tablesWithData.Add(table);
            }
        }

        if (values.Count > 1)
        {
            throw new GovernanceSchemaDriftException(
                ErrorCode,
                $"The governance database holds data of {values.Count} tenants ({string.Join(", ", values.Take(MaxListedValues))}) in " +
                $"{string.Join(", ", tablesWithData)}; Autheris has a single governance domain. Nothing was executed; split or export the extra tenants first.");
        }

        var collisions = new List<string>();
        foreach (var (table, keyColumns) in RebuiltKeys)
        {
            if (!columns.Any(c => string.Equals(c.Table, table, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var sql = $"SELECT COUNT(*) FROM (SELECT {keyColumns} FROM {Qualify(table, postgreSql)} GROUP BY {keyColumns} HAVING COUNT(*) > 1) d";
            var count = await ReadLongAsync(ctx, sql).ConfigureAwait(false);
            if (count > 0)
            {
                collisions.Add($"{table} ({keyColumns}): {count.ToString(CultureInfo.InvariantCulture)}");
            }
        }

        if (collisions.Count > 0)
        {
            throw new GovernanceSchemaDriftException(
                ErrorCode,
                $"Keys rebuilt without the tenant column would collide: {string.Join("; ", collisions)}. Nothing was executed.");
        }
    }

    private static string Qualify(string table, bool postgreSql) => postgreSql ? table : "dbo." + table;

    private static async Task<List<(string Table, string Column)>> ReadTenantColumnsAsync(MigrationContext ctx, bool postgreSql)
    {
        var names = string.Join(", ", TenantColumns.Select(c => "'" + c + "'"));
        var sql = postgreSql
            ? $"SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() AND column_name IN ({names})"
            : $"SELECT t.name, c.name FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id WHERE SCHEMA_NAME(t.schema_id) = 'dbo' AND c.name IN ({names})";
        var result = new List<(string, string)>();
        await using var cmd = ctx.Connection.CreateCommand();
        cmd.Transaction = ctx.Transaction;
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync(ctx.CancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(ctx.CancellationToken).ConfigureAwait(false))
        {
            result.Add((reader.GetString(0), reader.GetString(1)));
        }

        return result;
    }

    private static async Task<List<string>> ReadStringsAsync(MigrationContext ctx, string sql)
    {
        var result = new List<string>();
        await using var cmd = ctx.Connection.CreateCommand();
        cmd.Transaction = ctx.Transaction;
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync(ctx.CancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(ctx.CancellationToken).ConfigureAwait(false))
        {
            result.Add(Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture) ?? string.Empty);
        }

        return result;
    }

    private static async Task<long> ReadLongAsync(MigrationContext ctx, string sql)
    {
        await using var cmd = ctx.Connection.CreateCommand();
        cmd.Transaction = ctx.Transaction;
        cmd.CommandText = sql;
        var value = await cmd.ExecuteScalarAsync(ctx.CancellationToken).ConfigureAwait(false);
        return value is null or DBNull ? 0 : Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }
}
