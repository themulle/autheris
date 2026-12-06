namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Npgsql;

/// <summary>
/// Canonical, engine-specific dump of a governance database: columns (in position order), constraints, indexes, triggers, function and
/// module bodies, views, sequences and the seed rows of every table (history table excluded, timestamps normalised). Two databases are
/// schema-equivalent when their dumps are equal. A section that comes back empty throws (fail closed): an equivalence check that compares
/// two empty dumps would prove nothing.
/// </summary>
internal static partial class GovernanceCatalogDump
{
    private const string HistoryTable = "autheris_schema_migrations";
    private const string Timestamp = "<ts>";

    private static readonly HashSet<string> TimestampColumnNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "updated_at", "created_at", "purged_at", "applied_at", "archived_at", "audited_at"
    };

    private sealed record Section(string Name, string Sql, bool Required = true, bool NormalizeBody = false);

    [GeneratedRegex(@"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")]
    private static partial Regex IsoTimestampPattern();

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespaceRun();

    /// <summary>
    /// SQL Server catalog names use the catalog collation, definitions and module text the database collation; concatenating both fails
    /// with a collation conflict when they differ (container default). Every text column of the dump is pinned to the database collation.
    /// </summary>
    internal static string PinSqlServerCollation(string sql) => CatalogTextColumn().Replace(sql, "$0 COLLATE DATABASE_DEFAULT");

    [GeneratedRegex(@"\b(?:(?:t|c|ty|col|cc|dc|ck|kc|fk|rt|pc|rc|i|tr|te|o|sm)\.(?:name|definition|type_desc|collation_name|filter_definition|delete_referential_action_desc|update_referential_action_desc)|(?:kc|o)\.type)\b(?!_)", RegexOptions.CultureInvariant)]
    private static partial Regex CatalogTextColumn();

    /// <summary>
    /// Normalises a function, trigger or module definition so that a body submitted with different indentation or header spelling compares equal:
    /// per line trim, empty lines dropped, whitespace runs collapsed, a leading CREATE OR ALTER / CREATE OR REPLACE mapped to CREATE and a
    /// trailing semicolon after the final line removed. Tokens (names, error codes, setting names) are preserved.
    /// </summary>
    internal static string NormalizeDefinition(string definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        var lines = definition.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n')
            .Select(l => WhitespaceRun().Replace(l.Trim(), " "))
            .Where(l => l.Length > 0)
            .ToList();
        for (var i = 0; i < lines.Count; i++)
        {
            foreach (var prefix in new[] { "CREATE OR ALTER ", "CREATE OR REPLACE " })
            {
                if (lines[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    lines[i] = "CREATE " + lines[i][prefix.Length..];
                    break;
                }
            }
        }

        if (lines.Count > 0 && lines[^1].EndsWith(';'))
        {
            lines[^1] = lines[^1][..^1].TrimEnd();
        }

        return string.Join('\n', lines);
    }

    /// <summary>True for an ISO-8601 timestamp text whose year is not 1970 (the fixed literal seed epoch stays comparable).</summary>
    internal static bool IsVolatileTimestampText(string value) =>
        IsoTimestampPattern().IsMatch(value) && !value.StartsWith("1970-", StringComparison.Ordinal);

    private static readonly Section[] PostgreSqlSections =
    [
        new("columns",
            "SELECT c.relname || '.' || (row_number() OVER (PARTITION BY c.relname ORDER BY a.attnum))::text || ' ' || a.attname"
            + " || ' ' || format_type(a.atttypid, a.atttypmod) || ' notnull=' || a.attnotnull::text"
            + " || ' default=' || coalesce(pg_get_expr(d.adbin, d.adrelid), '') || ' collation=' || coalesce(co.collname, '')"
            + " || ' identity=' || a.attidentity::text || ' generated=' || a.attgenerated::text"
            + " FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
            + " LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum"
            + " LEFT JOIN pg_collation co ON co.oid = a.attcollation"
            + " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped AND c.relname <> '" + HistoryTable + "'"),
        new("constraints",
            "SELECT c.relname || ' ' || con.conname || ' ' || pg_get_constraintdef(con.oid)"
            + " FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
            + " WHERE n.nspname = 'public' AND c.relname <> '" + HistoryTable + "'"),
        new("indexes",
            "SELECT tablename || ' ' || indexname || ' ' || indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename <> '" + HistoryTable + "'"),
        new("triggers",
            "SELECT c.relname || ' ' || t.tgname || ' enabled=' || t.tgenabled::text || ' ' || pg_get_triggerdef(t.oid)"
            + " FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
            + " WHERE NOT t.tgisinternal AND n.nspname = 'public'", NormalizeBody: true),
        new("functions",
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
            + " WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p')"
            + " AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')", NormalizeBody: true),
        new("views", "SELECT viewname || ' ' || definition FROM pg_views WHERE schemaname = 'public'", Required: false),
        new("sequences",
            "SELECT sequencename || ' ' || data_type::text || ' start=' || start_value::text || ' inc=' || increment_by::text"
            + " || ' min=' || min_value::text || ' max=' || max_value::text || ' cycle=' || cycle::text"
            + " FROM pg_sequences WHERE schemaname = 'public'"),
    ];

    private static string SysName(string alias) => "CASE WHEN " + alias + ".is_system_named = 1 THEN N'SYS' ELSE " + alias + ".name END";

    private static readonly Section[] SqlServerSections =
    [
        new("columns",
            "SELECT t.name + N'.' + CAST(ROW_NUMBER() OVER (PARTITION BY t.object_id ORDER BY c.column_id) AS nvarchar(10)) + N' ' + c.name + N' ' + ty.name"
            + " + N' len=' + CAST(c.max_length AS nvarchar(10)) + N' prec=' + CAST(c.precision AS nvarchar(10)) + N' scale=' + CAST(c.scale AS nvarchar(10))"
            + " + N' null=' + CAST(c.is_nullable AS nvarchar(1)) + N' coll=' + ISNULL(c.collation_name, N'') + N' identity=' + CAST(c.is_identity AS nvarchar(1))"
            + " + N' computed=' + ISNULL(cc.definition, N'') + N' persisted=' + ISNULL(CAST(cc.is_persisted AS nvarchar(1)), N'')"
            + " FROM sys.tables t JOIN sys.columns c ON c.object_id = t.object_id JOIN sys.types ty ON ty.user_type_id = c.user_type_id"
            + " LEFT JOIN sys.computed_columns cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id"
            + " WHERE t.is_ms_shipped = 0 AND SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"),
        new("constraints",
            "SELECT t.name + N' DEFAULT ' + col.name + N' ' + " + SysName("dc") + " + N' ' + dc.definition"
            + " FROM sys.default_constraints dc JOIN sys.tables t ON t.object_id = dc.parent_object_id JOIN sys.columns col ON col.object_id = dc.parent_object_id AND col.column_id = dc.parent_column_id"
            + " WHERE SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"
            + " UNION ALL "
            + "SELECT t.name + N' CHECK ' + " + SysName("ck") + " + N' ' + ck.definition + N' disabled=' + CAST(ck.is_disabled AS nvarchar(1))"
            + " FROM sys.check_constraints ck JOIN sys.tables t ON t.object_id = ck.parent_object_id"
            + " WHERE SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"
            + " UNION ALL "
            + "SELECT t.name + N' ' + kc.type + N' ' + " + SysName("kc") + " + N' (' + ISNULL((SELECT STRING_AGG(CAST(c.name + CASE WHEN ic.is_descending_key = 1 THEN N' DESC' ELSE N'' END AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY ic.key_ordinal)"
            + " FROM sys.index_columns ic JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id"
            + " WHERE ic.object_id = kc.parent_object_id AND ic.index_id = kc.unique_index_id AND ic.is_included_column = 0), N'') + N') ' + i.type_desc"
            + " FROM sys.key_constraints kc JOIN sys.tables t ON t.object_id = kc.parent_object_id"
            + " JOIN sys.indexes i ON i.object_id = kc.parent_object_id AND i.index_id = kc.unique_index_id"
            + " WHERE SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"
            + " UNION ALL "
            + "SELECT t.name + N' FK ' + " + SysName("fk") + " + N' (' + ISNULL((SELECT STRING_AGG(CAST(pc.name AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY fkc.constraint_column_id)"
            + " FROM sys.foreign_key_columns fkc JOIN sys.columns pc ON pc.object_id = fkc.parent_object_id AND pc.column_id = fkc.parent_column_id WHERE fkc.constraint_object_id = fk.object_id), N'')"
            + " + N') -> ' + rt.name + N' (' + ISNULL((SELECT STRING_AGG(CAST(rc.name AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY fkc.constraint_column_id)"
            + " FROM sys.foreign_key_columns fkc JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id WHERE fkc.constraint_object_id = fk.object_id), N'')"
            + " + N') ON DELETE ' + fk.delete_referential_action_desc + N' ON UPDATE ' + fk.update_referential_action_desc + N' disabled=' + CAST(fk.is_disabled AS nvarchar(1))"
            + " FROM sys.foreign_keys fk JOIN sys.tables t ON t.object_id = fk.parent_object_id JOIN sys.tables rt ON rt.object_id = fk.referenced_object_id"
            + " WHERE SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"),
        new("indexes",
            "SELECT t.name + N' ' + CASE WHEN kc.is_system_named = 1 THEN N'SYS' ELSE i.name END + N' ' + i.type_desc"
            + " + N' unique=' + CAST(i.is_unique AS nvarchar(1)) + N' pk=' + CAST(i.is_primary_key AS nvarchar(1)) + N' uq=' + CAST(i.is_unique_constraint AS nvarchar(1))"
            + " + N' disabled=' + CAST(i.is_disabled AS nvarchar(1))"
            + " + N' keys=(' + ISNULL((SELECT STRING_AGG(CAST(c.name + CASE WHEN ic.is_descending_key = 1 THEN N' DESC' ELSE N'' END AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY ic.key_ordinal)"
            + " FROM sys.index_columns ic JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id"
            + " WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 0), N'')"
            + " + N') include=(' + ISNULL((SELECT STRING_AGG(CAST(c.name AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY c.name)"
            + " FROM sys.index_columns ic JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id"
            + " WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id AND ic.is_included_column = 1), N'')"
            + " + N') filter=' + ISNULL(i.filter_definition, N'')"
            + " FROM sys.indexes i JOIN sys.tables t ON t.object_id = i.object_id"
            + " LEFT JOIN sys.key_constraints kc ON kc.parent_object_id = i.object_id AND kc.unique_index_id = i.index_id"
            + " WHERE i.type > 0 AND SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'"),
        new("triggers",
            "SELECT t.name + N' ' + tr.name + N' instead=' + CAST(tr.is_instead_of_trigger AS nvarchar(1)) + N' disabled=' + CAST(tr.is_disabled AS nvarchar(1))"
            + " + N' events=' + ISNULL((SELECT STRING_AGG(CAST(te.type_desc AS nvarchar(max)), N',') WITHIN GROUP (ORDER BY te.type_desc) FROM sys.trigger_events te WHERE te.object_id = tr.object_id), N'')"
            + " + NCHAR(10) + ISNULL(OBJECT_DEFINITION(tr.object_id), N'')"
            + " FROM sys.triggers tr JOIN sys.tables t ON t.object_id = tr.parent_id WHERE tr.parent_class = 1 AND SCHEMA_NAME(t.schema_id) = N'dbo'", Required: false, NormalizeBody: true),
        new("modules",
            "SELECT o.type_desc + N' ' + o.name + NCHAR(10) + ISNULL(sm.definition, N'') FROM sys.sql_modules sm JOIN sys.objects o ON o.object_id = sm.object_id"
            + " WHERE o.is_ms_shipped = 0 AND o.type <> 'TR' AND SCHEMA_NAME(o.schema_id) = N'dbo'", Required: false, NormalizeBody: true),
    ];

    private static string TablesSql(string engine) => engine == "postgresql"
        ? "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname <> '" + HistoryTable + "'"
        : "SELECT t.name FROM sys.tables t WHERE t.is_ms_shipped = 0 AND SCHEMA_NAME(t.schema_id) = N'dbo' AND t.name <> N'" + HistoryTable + "'";

    private static DbConnection Open(string engine, string connectionString) => engine switch
    {
        "postgresql" => new NpgsqlConnection(connectionString),
        "sqlserver" => new SqlConnection(connectionString),
        _ => throw new ArgumentOutOfRangeException(nameof(engine), engine, null)
    };

    /// <summary>The canonical dump of the database: one entry per catalog item (multi-line bodies are flattened), section-prefixed and sorted.</summary>
    internal static async Task<string[]> DumpAsync(string engine, string connectionString, CancellationToken ct = default)
    {
        await using var conn = Open(engine, connectionString);
        await conn.OpenAsync(ct);
        var lines = new List<string>();
        foreach (var section in engine == "postgresql" ? PostgreSqlSections : SqlServerSections)
        {
            var items = new List<string>();
            await using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = engine == "postgresql" ? section.Sql : PinSqlServerCollation(section.Sql);
                await using var reader = await cmd.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    items.Add(Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture) ?? string.Empty);
                }
            }

            if (items.Count == 0 && section.Required)
            {
                throw new InvalidOperationException($"The catalog dump section '{section.Name}' is empty (fail closed): the dump would prove nothing.");
            }

            AddSorted(lines, "[" + section.Name + "]", section.NormalizeBody ? items.ConvertAll(NormalizeDefinition) : items);
        }

        var seeds = await SeedLinesAsync(engine, conn, ct);
        if (seeds.Count == 0)
        {
            throw new InvalidOperationException("The catalog dump section 'seeds' is empty (fail closed): the dump would prove nothing.");
        }

        AddSorted(lines, "[seeds]", seeds);
        return [.. lines];
    }

    private static void AddSorted(List<string> lines, string tag, List<string> items)
    {
        items.Sort(StringComparer.Ordinal);
        foreach (var item in items)
        {
            var parts = item.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
            for (var i = 0; i < parts.Length; i++)
            {
                lines.Add(i == 0 ? tag + " " + parts[i].TrimEnd() : tag + "   | " + parts[i].TrimEnd());
            }
        }
    }

    private static async Task<List<string>> SeedLinesAsync(string engine, DbConnection conn, CancellationToken ct)
    {
        var tables = new List<string>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = TablesSql(engine);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                tables.Add(reader.GetString(0));
            }
        }

        var seeds = new List<string>();
        foreach (var table in tables.Order(StringComparer.Ordinal))
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = engine == "postgresql" ? $"SELECT * FROM \"{table}\"" : $"SELECT * FROM [dbo].[{table}]";
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var row = new StringBuilder(table).Append(':');
                for (var i = 0; i < reader.FieldCount; i++)
                {
                    row.Append(' ').Append(reader.GetName(i)).Append('=').Append(Render(reader, i));
                }

                seeds.Add(row.ToString());
            }
        }

        return seeds;
    }

    private static string Render(DbDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
        {
            return "NULL";
        }

        var typeName = reader.GetDataTypeName(ordinal);
        if (TimestampColumnNames.Contains(reader.GetName(ordinal))
            || typeName.Contains("timestamp", StringComparison.OrdinalIgnoreCase)
            || typeName.Contains("datetime", StringComparison.OrdinalIgnoreCase))
        {
            return Timestamp;
        }

        var rendered = reader.GetValue(ordinal) switch
        {
            byte[] bytes => Convert.ToHexString(bytes),
            IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
            var other => Convert.ToString(other, CultureInfo.InvariantCulture) ?? string.Empty
        };
        return IsVolatileTimestampText(rendered) ? Timestamp : rendered;
    }

    /// <summary>Only the differing lines of two dumps (multiset difference), for an actionable assertion message.</summary>
    internal static string Diff(string[] expected, string[] actual, string expectedLabel, string actualLabel, int maxLines = 80)
    {
        var onlyExpected = Subtract(expected, actual);
        var onlyActual = Subtract(actual, expected);
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"{expectedLabel} has {expected.Length} lines, {actualLabel} has {actual.Length} lines.").AppendLine();
        foreach (var line in onlyExpected.Take(maxLines))
        {
            sb.Append("- (only in ").Append(expectedLabel).Append(") ").AppendLine(line);
        }

        foreach (var line in onlyActual.Take(maxLines))
        {
            sb.Append("+ (only in ").Append(actualLabel).Append(") ").AppendLine(line);
        }

        if (onlyExpected.Count == 0 && onlyActual.Count == 0)
        {
            sb.AppendLine("The lines are the same multiset in a different order (a body or section order differs).");
        }

        return sb.ToString();
    }

    private static List<string> Subtract(string[] left, string[] right)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var line in right)
        {
            counts[line] = counts.GetValueOrDefault(line) + 1;
        }

        var result = new List<string>();
        foreach (var line in left)
        {
            if (counts.TryGetValue(line, out var n) && n > 0)
            {
                counts[line] = n - 1;
            }
            else
            {
                result.Add(line);
            }
        }

        return result;
    }

    /// <summary>Asserts that two dumps are equal; the failure message lists only the differing lines.</summary>
    internal static void AssertEqual(string[] expected, string[] actual, string expectedLabel, string actualLabel)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new Xunit.Sdk.XunitException("The governance catalog dumps differ." + Environment.NewLine + Diff(expected, actual, expectedLabel, actualLabel));
        }
    }
}
