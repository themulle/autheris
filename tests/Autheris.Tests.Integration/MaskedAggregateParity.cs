namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using static Autheris.Tests.Unit.Sql.MaskedAggregateStatementSet;

/// <summary>
/// Issue #2022: one statement set, compiled once for a caller who sees every column and once with <c>maskedAggregates</c> for a caller who sees
/// only <c>id</c> and <c>region</c>, and run on the same database. Column names, types, row count and the clear values are the same; every other
/// item is NULL. The databases are the authority for the derived types.
/// </summary>
internal static class MaskedAggregateParity
{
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
    public static async Task AssertSameShapeAsync(TargetSqlDialect dialect, string schema, string? catalog, Func<CompiledSql, Task<Result>> run)
    {
        var differences = new List<string>();
        foreach (var sql in new[] { Filled, Empty }.SelectMany(Statements).Where(sql => IsReadable(dialect, sql)))
        {
            try
            {
                var clear = await run(Compile(dialect, schema, catalog, restricted: false, sql));
                var compiled = Compile(dialect, schema, catalog, restricted: true, sql);
                var masked = await run(compiled);
                var flags = compiled.OutputColumnMasks;

                void Compare(string what, IEnumerable<string?> expected, IEnumerable<string?> actual)
                {
                    string left = string.Join(", ", expected.Select(v => v ?? "NULL"));
                    string right = string.Join(", ", actual.Select(v => v ?? "NULL"));
                    if (left != right) differences.Add($"{what}: [{left}] became [{right}] in {sql}");
                }

                Compare("flags", clear.Names.Select(n => IsMaskedOutput(n).ToString()), flags.Select(f => f.ToString()));
                Compare("names", clear.Names, masked.Names);
                Compare("types", clear.Types, masked.Types);
                Compare("rows", [clear.Rows.Count.ToString(CultureInfo.InvariantCulture)], [masked.Rows.Count.ToString(CultureInfo.InvariantCulture)]);
                foreach (var (expected, actual) in clear.Rows.Zip(masked.Rows))
                {
                    Compare("values", expected.Select((value, i) => flags[i] ? null : value), actual);
                }
            }
            catch (Exception ex)
            {
                differences.Add($"{ex.GetType().Name}: {ex.Message} in {sql}");
            }
        }

        differences.ShouldBeEmpty();
    }
}
