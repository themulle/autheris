namespace Autheris.Tests.Integration;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #2022: one statement set, compiled once for a caller who sees every column and once with <c>maskedAggregates</c> for a caller who sees
/// only <c>id</c> and <c>region</c>, and run on the same database. Column names, types, row count and the clear values are the same; every other
/// item is NULL. The databases are the authority for the derived types.
/// </summary>
internal static class MaskedAggregateParity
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

        public bool HasMask(TableIdentity table, string column) => masked && !(column.ToLowerInvariant() is "id" or "region");

        public MaskSpec GetMask(TableIdentity table, string column) => new(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
    }

    public static CompiledSql Compile(TargetSqlDialect dialect, string schema, string? catalog, string[] types, bool restricted, string sql)
    {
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

    public sealed record Result(string[] Names, string[] Types, List<string?[]> Rows);

    public static async Task<Result> ReadAsync(DbConnection connection, CompiledSql compiled)
    {
        await using var command = SingleTableGovernedCompile.BoundCommand(connection, compiled);
        await using var reader = await command.ExecuteReaderAsync();
        var columns = SqlResultColumns.Describe(reader);
        var rows = new List<string?[]>();
        while (await reader.ReadAsync())
        {
            rows.Add([.. Enumerable.Range(0, reader.FieldCount).Select(i => reader.IsDBNull(i) ? null : Convert.ToString(reader.GetValue(i), CultureInfo.InvariantCulture))]);
        }

        // the type a caller of POST /api/v1/sql reads for the column
        return new Result([.. columns.Select(c => c.Name)], [.. columns.Select(c => TrinoColumnTypes.Map(c, []).Name)], rows);
    }

    /// <summary>Runs the statement set on both tables and reports every difference at once.</summary>
    public static async Task AssertSameShapeAsync(TargetSqlDialect dialect, string schema, string? catalog, string[] types, Func<CompiledSql, Task<Result>> run)
    {
        var differences = new List<string>();
        foreach (var sql in new[] { Filled, Empty }.SelectMany(Statements))
        {
            var clear = await run(Compile(dialect, schema, catalog, types, restricted: false, sql));
            var compiled = Compile(dialect, schema, catalog, types, restricted: true, sql);
            var masked = await run(compiled);
            var flags = compiled.OutputColumnMasks;

            void Compare(string what, IEnumerable<string?> expected, IEnumerable<string?> actual)
            {
                string left = string.Join(", ", expected.Select(v => v ?? "NULL"));
                string right = string.Join(", ", actual.Select(v => v ?? "NULL"));
                if (left != right) differences.Add($"{what}: [{left}] became [{right}] in {sql}");
            }

            Compare("flags", clear.Names.Select(n => (n is not ("id" or "region" or "items" or "ID" or "REGION" or "ITEMS")).ToString()), flags.Select(f => f.ToString()));
            Compare("names", clear.Names, masked.Names);
            Compare("types", clear.Types, masked.Types);
            Compare("rows", [clear.Rows.Count.ToString(CultureInfo.InvariantCulture)], [masked.Rows.Count.ToString(CultureInfo.InvariantCulture)]);
            foreach (var (expected, actual) in clear.Rows.Zip(masked.Rows))
            {
                Compare("values", expected.Select((value, i) => flags[i] ? null : value), actual);
            }
        }

        differences.ShouldBeEmpty();
    }
}
