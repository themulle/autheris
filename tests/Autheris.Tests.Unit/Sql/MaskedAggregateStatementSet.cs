namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// Issue #2022: the statement set of the masked aggregate comparison and its compile for one dialect, once for a caller who sees every column and
/// once for a caller who sees only <c>id</c> and <c>region</c>. The unit tests compile the set for every dialect; the integration tests, which
/// link this file, also run it on the databases.
/// </summary>
internal static class MaskedAggregateStatementSet
{
    public const string Filled = "mask_sales";
    public const string Empty = "mask_empty";

    private static readonly string[] Names = ["id", "region", "amount", "qty", "big", "small", "ratio", "rate", "note", "due", "seen"];

    private static readonly string[] Numbers = ["amount", "qty", "big", "small", "ratio", "rate"];

    /// <summary>The rows of the filled table, without <c>due</c> and <c>seen</c> literals that differ between the databases.</summary>
    public static string Insert(string table, Func<string, string> date, Func<string, string> timestamp) => $"""
        INSERT INTO {table} VALUES
            (1, 'N', 10.25, 3, 30, 2, 0.5, 0.25, 'a', {date("2026-02-01")}, {timestamp("2026-01-01 10:00:00")}),
            (2, 'N', 20.25, 4, 40, 3, 1.5, 0.75, 'b', {date("2026-02-02")}, {timestamp("2026-01-02 10:00:00")}),
            (3, 'S', 30.25, 5, 50, 4, 2.5, 1.25, 'c', {date("2026-02-03")}, {timestamp("2026-01-03 10:00:00")})
        """;

    public static string Create(string table, string[] types) =>
        $"CREATE TABLE {table} ({string.Join(", ", Names.Zip(types, (name, type) => name + " " + type))})";

    private const string ExactDeviation = "STDDEV(amount) AS a, STDDEV(qty) AS b";

    /// <summary>
    /// False for a statement whose clear result the driver cannot read. The standard deviation of an Oracle NUMBER has up to 40 digits, and
    /// ODP.NET throws an OverflowException when it converts more than 28 of them to a .NET decimal, with and without masked columns.
    /// </summary>
    public static bool IsReadable(TargetSqlDialect dialect, string sql) =>
        dialect != TargetSqlDialect.Oracle || !sql.Contains(ExactDeviation, StringComparison.Ordinal);

    public static IEnumerable<string> Statements(string table)
    {
        foreach (var column in Numbers)
        {
            string aggregates = $"COUNT({column}) AS n, SUM({column}) AS s, AVG({column}) AS a, MIN({column}) AS lo, MAX({column}) AS hi";
            yield return $"SELECT region, COUNT(*) AS items, {aggregates} FROM {table} GROUP BY region ORDER BY region";
            yield return $"SELECT {aggregates} FROM {table}";
        }

        foreach (var column in new[] { "note", "due", "seen" })
        {
            yield return $"SELECT region, COUNT({column}) AS n, MIN({column}) AS lo, MAX({column}) AS hi FROM {table} GROUP BY region ORDER BY region";
        }

        foreach (var group in new[] { string.Empty, " GROUP BY region ORDER BY region" })
        {
            yield return $"SELECT CAST(SUM(amount) AS decimal(12,3)) AS a, CAST(MAX(qty) AS bigint) AS b, CAST(AVG(ratio) AS decimal(9,4)) AS c FROM {table}{group}";
            yield return $"SELECT {ExactDeviation} FROM {table}{group}";
            yield return $"SELECT STDDEV(ratio) AS a, STDDEV(rate) AS b FROM {table}{group}";
        }

        yield return $"SELECT id, LAG(amount) OVER (ORDER BY id) AS a, FIRST_VALUE(amount) OVER (ORDER BY id) AS b, MAX(amount) OVER () AS c FROM {table} ORDER BY id";
        yield return $"SELECT COALESCE(SUM(amount), 0) AS a, NULLIF(SUM(amount), 0) AS b FROM {table}";
        yield return $"SELECT SUM(amount) AS a FROM {table} WHERE id > 100";
        yield return $"SELECT SUM(amount) AS a, COUNT(*) AS items FROM {table} HAVING COUNT(*) > 100";
        yield return $"SELECT region, COUNT(*) AS items, SUM(amount) AS a FROM {table} GROUP BY ROLLUP (region) ORDER BY region, items";
        yield return $"SELECT id, SUM(amount) OVER (PARTITION BY region ORDER BY id) AS running, LAG(qty) OVER (ORDER BY id) AS previous FROM {table} ORDER BY id";
        yield return $"WITH c AS (SELECT region, SUM(amount) AS a, MAX(note) AS b FROM {table} GROUP BY region) SELECT region, a, b FROM c ORDER BY region";
        yield return $"SELECT d.region, d.a FROM (SELECT region, SUM(big) AS a FROM {table} GROUP BY region) d ORDER BY d.region";
    }

    private sealed class Policy(bool masked) : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;

        // only columns of the table, as in production: the alias of an item has no mask
        public bool HasMask(TableIdentity table, string column) =>
            masked && Names.Contains(column, StringComparer.OrdinalIgnoreCase) && !(column.ToLowerInvariant() is "id" or "region");

        public MaskSpec GetMask(TableIdentity table, string column) => new(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
    }

    public static CompiledSql Compile(TargetSqlDialect dialect, string schema, string? catalog, bool restricted, string sql)
    {
        string[] types = Types(dialect);
        string Cased(string name) => dialect == TargetSqlDialect.Oracle ? name.ToUpperInvariant() : name;
        TableCatalogEntry Entry(string name) => new(
            catalog is null ? new TableIdentity(schema, Cased(name)) : new TableIdentity(schema, Cased(name), catalog),
            [.. Names.Zip(types, (column, type) => new CatalogColumn(Cased(column), type))], 1);

        var policy = new Policy(restricted);
        string[] masked = restricted ? [Cased(Filled), Cased(Empty), $"{schema}.{Cased(Filled)}", $"{schema}.{Cased(Empty)}"] : [];
        var request = new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowExperimentalDialect = true,
            MaskedAggregates = restricted ? MaskedAggregateMode.Null : MaskedAggregateMode.Refuse,
            Policy = new GovernancePolicy
            {
                RowFilters = policy,
                Masks = policy,
                Catalog = new InMemoryTableCatalog([Entry(Filled), Entry(Empty)], schema),
                TablesWithMaskedColumns = new HashSet<string>(masked, StringComparer.OrdinalIgnoreCase)
            }
        };
        return new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);
    }

    /// <summary>The expected masked flag of an output column of the set: everything except the clear columns and the row count.</summary>
    public static bool IsMaskedOutput(string name) => !(name.ToLowerInvariant() is "id" or "region" or "items");

    /// <summary>The native column types of the tables per dialect, in the order of the columns.</summary>
    public static string[] Types(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.PostgreSql =>
            ["integer", "character varying(20)", "numeric(18,2)", "integer", "bigint", "smallint", "double precision", "real", "character varying(200)", "date", "timestamp without time zone"],
        TargetSqlDialect.SqlServer =>
            ["int", "nvarchar(20)", "decimal(18,2)", "int", "bigint", "smallint", "float", "real", "nvarchar(200)", "date", "datetime2(3)"],
        TargetSqlDialect.Oracle =>
            ["NUMBER(10)", "VARCHAR2(20)", "NUMBER(18,2)", "NUMBER(10)", "NUMBER(19)", "NUMBER(5)", "BINARY_DOUBLE", "BINARY_FLOAT", "VARCHAR2(200)", "DATE", "TIMESTAMP(6)"],
        TargetSqlDialect.Databricks =>
            ["INT", "STRING", "DECIMAL(18,2)", "INT", "BIGINT", "SMALLINT", "DOUBLE", "FLOAT", "STRING", "DATE", "TIMESTAMP_NTZ"],
        TargetSqlDialect.DuckDb =>
            ["INTEGER", "VARCHAR", "DECIMAL(18,2)", "INTEGER", "BIGINT", "SMALLINT", "DOUBLE", "FLOAT", "VARCHAR", "DATE", "TIMESTAMP"],
        _ => throw new ArgumentOutOfRangeException(nameof(dialect))
    };
}
