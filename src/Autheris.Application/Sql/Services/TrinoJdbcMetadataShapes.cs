namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Autheris.Domain.Model;

/// <summary>One visible object with the outcome of the access decision for the caller (input of the <c>system.jdbc</c> views).</summary>
internal sealed record TrinoJdbcEntry(DiscoveryObject Object, bool Accessible, IReadOnlySet<string> AllowedColumns);

/// <summary>Where the rows of a metadata relation come from.</summary>
internal enum TrinoMetadataSource
{
    /// <summary>The same rows for every caller (possibly none).</summary>
    Fixed,
    Catalogs,
    Schemata,
    Tables,
    Views,
    Columns,
    TableComments,
    JdbcCatalogs,
    JdbcSchemas,
    JdbcTables,
    JdbcColumns
}

/// <summary>A column of a metadata relation; a hidden column is left out of <c>*</c>.</summary>
internal sealed record TrinoMetadataColumn(string Name, string Type, bool Hidden = false);

/// <summary>A metadata relation the gateway answers itself, with the columns that carry the catalog, schema and table name (-1: none).</summary>
internal sealed record TrinoMetadataRelation(
    string Schema,
    string Name,
    TrinoMetadataSource Source,
    TrinoMetadataColumn[] Columns,
    int CatalogColumn = -1,
    int SchemaColumn = -1,
    int TableColumn = -1)
{
    public object?[][] FixedRows { get; init; } = [];

    /// <summary>The position of a column (case-insensitive), or -1.</summary>
    public int IndexOf(string column) => Array.FindIndex(Columns, c => string.Equals(c.Name, column, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// The metadata relations of the Trino channel (<c>information_schema</c>, <c>system.jdbc</c>, <c>system.metadata</c>) and the rows of the
/// <c>system.jdbc</c> views. A statement that names any other relation of these schemas is refused and never forwarded to a source.
/// </summary>
internal static class TrinoJdbcMetadataShapes
{
    /// <summary>Longest metadata statement that is read, the length the engine parses: room for an IN list of a few thousand names.</summary>
    internal const int MaxClauseLength = 64 * 1024;

    internal const string NotSupportedMessage = 
        "This metadata statement is not supported. Supported are the columns of one metadata relation with filters on them, ORDER BY and LIMIT.";
    internal const string InformationSchema = "information_schema";
    internal const string SystemCatalog = "system";
    internal const string AccessGranted = "access: granted";
    internal const string AccessNotAccessible = "access: not accessible";

    private const string Text = "varchar";
    private const string Number = "bigint";
    private const string Flag = "boolean";

    /// <summary>The schemas of the <c>system</c> catalog that hold a relation listed here.</summary>
    internal static readonly string[] SystemSchemas = [InformationSchema, "jdbc", "metadata"];

    internal static readonly TrinoMetadataRelation Schemata = new(InformationSchema, "schemata", TrinoMetadataSource.Schemata,
        Columns("catalog_name", "schema_name"), 0, 1);

    internal static readonly TrinoMetadataRelation Tables = new(InformationSchema, "tables", TrinoMetadataSource.Tables,
        [.. Columns("table_catalog", "table_schema", "table_name", "table_type"), new("table_comment", Text, Hidden: true)], 0, 1, 2);

    internal static readonly TrinoMetadataRelation TableColumns = new(InformationSchema, "columns", TrinoMetadataSource.Columns,
        [
            .. Columns("table_catalog", "table_schema", "table_name", "column_name", "#ordinal_position", "column_default", "is_nullable", "data_type"),
            new("comment", Text, Hidden: true), new("extra_info", Text, Hidden: true), new("column_comment", Text, Hidden: true)
        ], 0, 1, 2);

    /// <summary>The catalogs of the tables a caller can query (<c>SHOW CATALOGS</c>); it has no name a query could use.</summary>
    internal static readonly TrinoMetadataRelation Catalogs = new(string.Empty, "catalogs", TrinoMetadataSource.Catalogs, Columns("catalog_name"), 0);

    private static readonly TrinoMetadataRelation[] InformationSchemaRelations =
    [
        Schemata,
        Tables,
        new(InformationSchema, "views", TrinoMetadataSource.Views, Columns("table_catalog", "table_schema", "table_name", "view_definition"), 0, 1, 2),
        TableColumns
    ];

    private static readonly TrinoMetadataRelation[] SystemRelations =
    [
        new("jdbc", "catalogs", TrinoMetadataSource.JdbcCatalogs, Columns("TABLE_CAT"), 0),
        new("jdbc", "schemas", TrinoMetadataSource.JdbcSchemas, Columns("TABLE_SCHEM", "TABLE_CATALOG"), 1, 0),
        new("jdbc", "tables", TrinoMetadataSource.JdbcTables, Columns(
            "TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "TABLE_TYPE", "REMARKS", "TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME",
            "SELF_REFERENCING_COL_NAME", "REF_GENERATION"), 0, 1, 2),
        new("jdbc", "columns", TrinoMetadataSource.JdbcColumns, Columns(
            "TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#DATA_TYPE", "TYPE_NAME", "#COLUMN_SIZE", "#BUFFER_LENGTH",
            "#DECIMAL_DIGITS", "#NUM_PREC_RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB",
            "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE", "SCOPE_CATALOG", "SCOPE_SCHEMA", "SCOPE_TABLE",
            "#SOURCE_DATA_TYPE", "IS_AUTOINCREMENT", "IS_GENERATEDCOLUMN"), 0, 1, 2),
        new("jdbc", "table_types", TrinoMetadataSource.Fixed, Columns("TABLE_TYPE")) { FixedRows = [["TABLE"], ["VIEW"]] },
        new("jdbc", "types", TrinoMetadataSource.Fixed, Columns(
            "TYPE_NAME", "#DATA_TYPE", "#PRECISION", "LITERAL_PREFIX", "LITERAL_SUFFIX", "CREATE_PARAMS", "#NULLABLE", "?CASE_SENSITIVE",
            "#SEARCHABLE", "?UNSIGNED_ATTRIBUTE", "?FIXED_PREC_SCALE", "?AUTO_INCREMENT", "LOCAL_TYPE_NAME", "#MINIMUM_SCALE", "#MAXIMUM_SCALE",
            "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB", "#NUM_PREC_RADIX")) { FixedRows = TypeRows() },
        Empty("procedures", "PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "REMARKS", "#PROCEDURE_TYPE", "SPECIFIC_NAME"),
        Empty("procedure_columns", "PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "COLUMN_NAME", "#COLUMN_TYPE", "#DATA_TYPE", "TYPE_NAME",
            "#PRECISION", "#LENGTH", "#SCALE", "#RADIX", "#NULLABLE", "REMARKS", "COLUMN_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB",
            "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION", "IS_NULLABLE", "SPECIFIC_NAME"),
        Empty("pseudo_columns", "TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "#DATA_TYPE", "#COLUMN_SIZE", "#DECIMAL_DIGITS",
            "#NUM_PREC_RADIX", "COLUMN_USAGE", "REMARKS", "#CHAR_OCTET_LENGTH", "IS_NULLABLE"),
        Empty("udts", "TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "CLASS_NAME", "DATA_TYPE", "REMARKS", "BASE_TYPE"),
        Empty("super_types", "TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "SUPERTYPE_CAT", "SUPERTYPE_SCHEM", "SUPERTYPE_NAME"),
        Empty("super_tables", "TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "SUPERTABLE_NAME"),
        Empty("attributes", "TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "ATTR_NAME", "#DATA_TYPE", "ATTR_TYPE_NAME", "#ATTR_SIZE", "#DECIMAL_DIGITS",
            "#NUM_PREC_RADIX", "#NULLABLE", "REMARKS", "ATTR_DEF", "#SQL_DATA_TYPE", "#SQL_DATETIME_SUB", "#CHAR_OCTET_LENGTH", "#ORDINAL_POSITION",
            "IS_NULLABLE", "SCOPE_CATALOG", "SCOPE_SCHEMA", "SCOPE_TABLE", "#SOURCE_DATA_TYPE"),
        new("metadata", "table_comments", TrinoMetadataSource.TableComments, Columns("catalog_name", "schema_name", "table_name", "comment"), 0, 1, 2)
    ];

    internal static TrinoMetadataNotSupportedException NotSupported() => new(NotSupportedMessage);

    /// <summary>The refusal of a statement above <see cref="MaxClauseLength"/>, which names the limit.</summary>
    internal static WebSqlStatementShapeException TooLong() => new(
        TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded,
        FormattableString.Invariant($"A statement on information_schema or the system catalog may have at most {MaxClauseLength} characters."));

    /// <summary>
    /// The metadata relation a qualified name stands for, with the catalog an <c>information_schema</c> name is limited to. A name without a
    /// catalog or schema takes the session defaults. Null: the name is no metadata relation; a name in a metadata schema that is not
    /// listed here is refused.
    /// </summary>
    internal static (TrinoMetadataRelation Relation, string? Catalog)? Resolve(IReadOnlyList<string> parts, TrinoSession session)
    {
        var name = parts[^1];
        var schema = parts.Count >= 2 ? parts[^2] : session.Schema;
        var catalog = parts.Count >= 3 ? parts[^3] : session.Catalog;
        if (Same(schema, InformationSchema))
        {
            return (Find(InformationSchemaRelations, schema!, name), catalog);
        }

        // "jdbc.tables" without a catalog keeps its meaning for a caller without a session catalog only when the catalog is named
        return Same(catalog, SystemCatalog) && schema is not null ? (Find(SystemRelations, schema, name), null) : null;
    }

    private static TrinoMetadataRelation Find(TrinoMetadataRelation[] relations, string schema, string name) =>
        Array.Find(relations, r => Same(r.Schema, schema) && Same(r.Name, name)) ?? throw NotSupported();

    private static bool Same(string? left, string right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    /// <summary>Column definitions from names; <c>#</c> marks a bigint and <c>?</c> a boolean column, every other column is varchar.</summary>
    private static TrinoMetadataColumn[] Columns(params string[] names) =>
        [.. names.Select(static n => n[0] switch
        {
            '#' => new TrinoMetadataColumn(n[1..], Number),
            '?' => new TrinoMetadataColumn(n[1..], Flag),
            _ => new TrinoMetadataColumn(n, Text)
        })];

    private static TrinoMetadataRelation Empty(string name, params string[] columns) => new("jdbc", name, TrinoMetadataSource.Fixed, Columns(columns));

    private static object?[][] TypeRows() =>
        [.. new[]
        {
            "boolean", "tinyint", "smallint", "integer", "bigint", "real", "double", "decimal", "varchar", "varbinary", "date", "time",
            "timestamp", "timestamp with time zone", "uuid"
        }.Select(static type => new object?[]
        {
            type, JdbcSqlType(type), null, null, null, null, 1L, false, 3L, null, false, null, null, 0L, 0L, null, null,
            type is "tinyint" or "smallint" or "integer" or "bigint" or "decimal" ? 10L : null
        })];

    /// <summary>
    /// True when the statement references a <c>system.*</c> or <c>information_schema.*</c> relation. Comments are skipped
    /// and quoted identifiers decoded only outside string literals; a Unicode-escape identifier (<c>U&amp;"..."</c>) is
    /// always treated as a reference because its name cannot be read without decoding.
    /// </summary>
    internal static bool ReferencesMetadataRelation(string sql)
    {
        var i = 0;
        while (i < sql.Length)
        {
            var c = sql[i];
            if (c == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                while (i < sql.Length && sql[i] != '\n')
                {
                    i++;
                }
            }
            else if (c == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                SkipTrivia(sql, ref i);
            }
            else if (c == '\'')
            {
                i = SkipQuoted(sql, i, '\'', out _);
            }
            else if (c is '"' or '`')
            {
                if (c == '"' && i >= 2 && sql[i - 1] == '&' && (sql[i - 2] is 'U' or 'u'))
                {
                    return true;
                }

                i = SkipQuoted(sql, i, c, out var name);
                if (IsMetadataName(name) && FollowedByDot(sql, i))
                {
                    return true;
                }
            }
            else if (char.IsAsciiLetter(c) || c == '_')
            {
                var start = i;
                while (i < sql.Length && (char.IsAsciiLetterOrDigit(sql[i]) || sql[i] == '_' || sql[i] == '$'))
                {
                    i++;
                }

                if (IsMetadataName(sql[start..i]) && FollowedByDot(sql, i))
                {
                    return true;
                }
            }
            else
            {
                i++;
            }
        }

        return false;
    }

    private static bool IsMetadataName(string name) =>
        Same(name, SystemCatalog) || Same(name, InformationSchema);

    private static bool FollowedByDot(string sql, int index)
    {
        SkipTrivia(sql, ref index);
        return index < sql.Length && sql[index] == '.';
    }

    /// <summary>Skips whitespace and comments.</summary>
    private static void SkipTrivia(string sql, ref int i)
    {
        while (i < sql.Length)
        {
            if (char.IsWhiteSpace(sql[i]))
            {
                i++;
            }
            else if (sql[i] == '-' && i + 1 < sql.Length && sql[i + 1] == '-')
            {
                while (i < sql.Length && sql[i] != '\n')
                {
                    i++;
                }
            }
            else if (sql[i] == '/' && i + 1 < sql.Length && sql[i + 1] == '*')
            {
                var end = sql.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? sql.Length : end + 2;
            }
            else
            {
                return;
            }
        }
    }

    /// <summary>Returns the index after the closing quote (a doubled quote is an escape); an unterminated quote runs to the end.</summary>
    private static int SkipQuoted(string sql, int start, char quote, out string content)
    {
        var sb = new StringBuilder();
        var i = start + 1;
        while (i < sql.Length)
        {
            if (sql[i] == quote)
            {
                if (i + 1 < sql.Length && sql[i + 1] == quote)
                {
                    sb.Append(quote);
                    i += 2;
                    continue;
                }

                content = sb.ToString();
                return i + 1;
            }

            sb.Append(sql[i++]);
        }

        content = sb.ToString();
        return sql.Length;
    }

    /// <summary>The Trino type that announces a catalog data type, the same one a result column of that type gets.</summary>
    internal static TrinoColumnType TrinoType(string dataType) => TrinoColumnTypes.Map(new SqlResultColumn("column", null, DataTypeName: dataType), []);

    /// <summary>The rows of a <c>system.jdbc</c> view that lists catalog objects, built from the caller's visible entries.</summary>
    internal static IEnumerable<object?[]> BuildRows(TrinoMetadataSource source, IReadOnlyList<TrinoJdbcEntry> entries)
    {
        var tables = entries.Where(static e => e.Object.Kind != DiscoveryObjectKind.Procedure);
        return source switch
        {
            TrinoMetadataSource.JdbcCatalogs => BuildCatalogRows(tables),
            TrinoMetadataSource.JdbcSchemas => BuildSchemaRows(tables),
            TrinoMetadataSource.JdbcTables => BuildTableRows(tables),
            _ => BuildColumnRows(tables)
        };
    }

    private static IEnumerable<object?[]> BuildCatalogRows(IEnumerable<TrinoJdbcEntry> tables) =>
        tables.Select(static t => t.Object.Domain)
            .Append(SystemCatalog)
            .Where(static d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(static d => d, StringComparer.OrdinalIgnoreCase)
            .Select(static catalog => new object?[] { catalog });

    private static IEnumerable<object?[]> BuildSchemaRows(IEnumerable<TrinoJdbcEntry> tables) =>
        tables.SelectMany(static t => new[] { (t.Object.Domain, t.Object.Schema), (t.Object.Domain, InformationSchema) })
            .Where(static p => !string.IsNullOrWhiteSpace(p.Domain) && !string.IsNullOrWhiteSpace(p.Item2))
            .Distinct(PairComparer.Instance)
            .OrderBy(static p => p.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static p => p.Item2, StringComparer.OrdinalIgnoreCase)
            .Select(static p => new object?[] { p.Item2, p.Domain });

    private static IEnumerable<TrinoJdbcEntry> OrderEntries(IEnumerable<TrinoJdbcEntry> tables) =>
        tables.OrderBy(static e => e.Object.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static e => e.Object.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static e => e.Object.Name, StringComparer.OrdinalIgnoreCase);

    private static IEnumerable<object?[]> BuildTableRows(IEnumerable<TrinoJdbcEntry> tables)
    {
        foreach (var e in OrderEntries(tables))
        {
            var o = e.Object;
            var tableType = o.Kind switch
            {
                DiscoveryObjectKind.Table => "TABLE",
                DiscoveryObjectKind.View or DiscoveryObjectKind.MetricView or DiscoveryObjectKind.SemanticModel => "VIEW",
                _ => throw new ArgumentOutOfRangeException(nameof(tables), o.Kind, "Unsupported DiscoveryObjectKind for JDBC TABLES.")
            };
            yield return
            [
                o.Domain, o.Schema, o.Name, tableType,
                e.Accessible ? AccessGranted : AccessNotAccessible, null, null, null, null, null
            ];
        }
    }

    private static IEnumerable<object?[]> BuildColumnRows(IEnumerable<TrinoJdbcEntry> tables)
    {
        foreach (var e in OrderEntries(tables.Where(static x => x.Accessible)))
        {
            var o = e.Object;
            var ordinal = 1L;
            foreach (var column in o.Columns)
            {
                if (!Autheris.Application.Catalog.Discovery.DiscoveryColumnVisibility.IsVisible(column.State) || !e.AllowedColumns.Contains(column.Name))
                {
                    continue;
                }

                yield return ColumnRow(o, column, ordinal++);
            }
        }
    }

    private static object?[] ColumnRow(DiscoveryObject o, DiscoveryColumn column, long ordinal)
    {
        var typeName = string.IsNullOrWhiteSpace(column.DataType) ? Text : column.DataType;
        var type = TrinoType(typeName);
        return
        [
            o.Domain, o.Schema, o.Name, column.Name, JdbcSqlType(typeName), type.Name, null, 0L, null, 10L, 1L, null, null, null, null,
            null, ordinal, "YES", null, null, null, null, "NO", "NO"
        ];
    }

    /// <summary>The JDBC type code of a catalog type name, derived from the same type map that announces the type of a result column.</summary>
    private static long JdbcSqlType(string dataType) =>
        TrinoType(dataType).RawType switch
        {
            "bigint" => -5,
            "integer" => 4,
            "smallint" => 5,
            "tinyint" => -6,
            "decimal" => 3,
            "double" => 8,
            "real" => 7,
            "boolean" => 16,
            "date" => 91,
            "time" => 92,
            "timestamp" => 93,
            "timestamp with time zone" => 2014,
            "varbinary" => -3,
            _ => 12
        };

    private sealed class PairComparer : IEqualityComparer<(string Domain, string Schema)>
    {
        public static readonly PairComparer Instance = new();

        public bool Equals((string Domain, string Schema) x, (string Domain, string Schema) y) =>
            string.Equals(x.Domain, y.Domain, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Schema, y.Schema, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Domain, string Schema) obj) =>
            HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Domain), StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Schema));
    }
}
