using System.Data.Common;
using System.Globalization;

namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>
/// Read-only data checks of <c>--verify-governance</c> (Verify mode): case-insensitive duplicates of the catalog natural keys, orphan
/// rows of the catalog and grant foreign key relations, and drift of denormalised natural-key copies from their source row. The schema
/// enforces keys and references (unique keys, foreign keys); the checks catch a database where a constraint was bypassed or disabled, and
/// a copy that a writer outside the catalog transaction changed. Findings carry table and column names and counts only, never row data.
/// </summary>
internal static class GovernanceDataIntegrityChecks
{
    /// <summary>Natural keys that must be unique case-insensitively: table and key expressions.</summary>
    private static readonly (string Table, string Key)[] NaturalKeys =
    [
        ("TABLES", "LOWER(source_name), LOWER(schema_name), LOWER(table_name)"),
        ("TABLE_COLUMNS", "table_id, LOWER(column_name)"),
        ("POLICY_EPOCHS", "LOWER(domain), LOWER(schema_name), LOWER(table_name)"),
    ];

    /// <summary>Foreign key relations of the base schema: child table, child column, parent table, parent column.</summary>
    private static readonly (string Child, string Column, string Parent, string ParentColumn)[] References =
    [
        ("TABLE_COLUMNS", "table_id", "TABLES", "id"),
        ("POLICY_EPOCHS", "table_id", "TABLES", "id"),
        ("TABLE_RELATIONS", "parent_table_id", "TABLES", "id"),
        ("TABLE_RELATIONS", "child_table_id", "TABLES", "id"),
        ("TABLE_RELATION_KEYS", "relation_id", "TABLE_RELATIONS", "id"),
        ("TABLE_PRIMARY_KEY_COLUMNS", "table_id", "TABLES", "id"),
        ("TABLE_INDEXES", "table_id", "TABLES", "id"),
        ("TABLE_INDEX_COLUMNS", "index_id", "TABLE_INDEXES", "id"),
        ("TABLE_TAGS", "table_id", "TABLES", "id"),
        ("TABLE_CATALOG_SETTINGS", "table_id", "TABLES", "id"),
        ("COLUMN_CATALOG_SETTINGS", "table_id", "TABLES", "id"),
        ("CATALOG_DISCOVERY_ARTIFACTS", "table_id", "TABLES", "id"),
        ("GOLDEN_QUERIES", "table_id", "TABLES", "id"),
        ("GOVERNANCE_DOMAIN_TABLES", "table_id", "TABLES", "id"),
        ("OBJECT_PROTECTION", "table_id", "TABLES", "id"),
        ("TABLE_WRITE_POLICIES", "table_id", "TABLES", "id"),
        ("CONSENTS", "table_id", "TABLES", "id"),
        ("CONSENT_REQUESTS", "table_id", "TABLES", "id"),
        ("CONSENT_COLUMN_RULES", "consent_id", "CONSENTS", "id"),
        ("CONSENT_ROW_FILTERS", "consent_id", "CONSENTS", "id"),
        ("APPROVAL_STEPS", "consent_request_id", "CONSENT_REQUESTS", "id"),
    ];

    /// <summary>
    /// Denormalised copies of the catalog natural key: copy table, its key columns, the source table, its key columns, joined on
    /// <c>copy.table_id = source.id</c>. The catalog writer fills the copy from the source row in the same transaction.
    /// </summary>
    private static readonly (string Copy, string[] CopyKey, string Source, string[] SourceKey)[] KeyCopies =
    [
        ("POLICY_EPOCHS", ["domain", "schema_name", "table_name"], "TABLES", ["source_name", "schema_name", "table_name"]),
    ];

    /// <summary>The checks for an object prefix (<c>""</c> on PostgreSQL, <c>"dbo."</c> on SQL Server): finding label and counting statement.</summary>
    internal static IReadOnlyList<(string Label, string Sql)> Checks(string prefix)
    {
        var checks = new List<(string, string)>(NaturalKeys.Length + References.Length + KeyCopies.Length);
        foreach (var (table, key) in NaturalKeys)
        {
            checks.Add((
                $"{table}: case-insensitive duplicate natural keys",
                $"SELECT COUNT(*) FROM (SELECT 1 AS d FROM {prefix}{table} GROUP BY {key} HAVING COUNT(*) > 1) dup"));
        }

        foreach (var (child, column, parent, parentColumn) in References)
        {
            checks.Add((
                $"{child}.{column}: rows without {parent}",
                $"SELECT COUNT(*) FROM {prefix}{child} c WHERE c.{column} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM {prefix}{parent} p WHERE p.{parentColumn} = c.{column})"));
        }

        foreach (var (copy, copyKey, source, sourceKey) in KeyCopies)
        {
            var differs = string.Join(" OR ", copyKey.Select((column, i) => $"LOWER(c.{column}) <> LOWER(s.{sourceKey[i]})"));
            checks.Add((
                $"{copy}: natural key differs from {source}",
                $"SELECT COUNT(*) FROM {prefix}{copy} c JOIN {prefix}{source} s ON s.id = c.table_id WHERE {differs}"));
        }

        return checks;
    }

    /// <summary>Runs every check (read-only) and returns one finding per failed check (label and count).</summary>
    internal static async Task<IReadOnlyList<string>> FindViolationsAsync(DbConnection connection, string prefix, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var findings = new List<string>();
        foreach (var (label, sql) in Checks(prefix))
        {
            await using var cmd = connection.CreateCommand();
            cmd.CommandText = sql;
            var count = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
            if (count > 0)
            {
                findings.Add($"{label} ({count.ToString(CultureInfo.InvariantCulture)})");
            }
        }

        return findings;
    }
}
