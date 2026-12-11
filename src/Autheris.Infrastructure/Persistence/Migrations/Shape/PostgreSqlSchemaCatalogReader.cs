using System.Data.Common;
using static Autheris.Infrastructure.Persistence.Migrations.Shape.SchemaCatalogReaderSupport;

namespace Autheris.Infrastructure.Persistence.Migrations.Shape;

/// <summary>
/// PostgreSQL catalog reader on <c>pg_catalog</c> (visible to every login, unlike <c>information_schema</c>). Tables resolve the way the
/// runtime resolves unqualified names, through the <c>search_path</c> (<c>to_regclass</c>); a table of the same name in another schema
/// neither satisfies nor hides the check (08d).
/// </summary>
internal sealed class PostgreSqlSchemaCatalogReader : IGovernanceSchemaCatalogReader
{
    // quote_ident keeps the catalog spelling exact; every name is a bound parameter.
    private const string Resolve = "to_regclass(quote_ident(@n))";

    public async Task<IReadOnlyList<string>> ListTablesAsync(DbConnection connection, CancellationToken ct, DbTransaction? transaction = null)
    {
        var session = new CatalogSession(connection, transaction);
        var rows = await RowsAsync(
            session,
            "SELECT c.relname::text FROM pg_class c WHERE c.relkind IN ('r', 'p') " +
            "AND c.relnamespace = (SELECT n.oid FROM pg_namespace n WHERE n.nspname = current_schema()) AND lower(c.relname::text) <> @migrations ORDER BY 1",
            1,
            ct,
            ("@migrations", MigrationTable)).ConfigureAwait(false);
        return rows.Select(r => Str(r[0])).ToArray();
    }

    public async Task<GovernanceSchemaShape> ReadAsync(DbConnection connection, IReadOnlyCollection<string> tableNames, CancellationToken ct, DbTransaction? transaction = null)
    {
        var session = new CatalogSession(connection, transaction);
        var tables = new List<SchemaTable>();
        foreach (var requested in tableNames)
        {
            var exists = await RowsAsync(
                session,
                $"SELECT c.relname::text FROM pg_class c WHERE c.oid = {Resolve} AND c.relkind IN ('r', 'p')",
                1,
                ct,
                ("@n", requested)).ConfigureAwait(false);
            if (exists.Count == 0)
            {
                continue;
            }

            var name = Str(exists[0][0]);
            var columnRows = await RowsAsync(
                session,
                $"SELECT a.attname::text, t.typname::text, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid " +
                $"WHERE a.attrelid = {Resolve} AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
                4,
                ct,
                ("@n", name)).ConfigureAwait(false);
            var columns = columnRows.Select(r => new SchemaColumn(Str(r[0]), Str(r[2]).ToUpperInvariant(), Family(Str(r[1])), Bool(r[3]))).ToArray();

            var keyRows = await RowsAsync(
                session,
                $"SELECT a.attname::text FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) " +
                $"JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum WHERE i.indrelid = {Resolve} AND i.indisprimary ORDER BY k.ord",
                1,
                ct,
                ("@n", name)).ConfigureAwait(false);

            // An invalid index (a failed CREATE INDEX CONCURRENTLY) is not usable, so it is reported as missing.
            var indexRows = await RowsAsync(
                session,
                $"SELECT ic.relname::text, i.indisunique, COALESCE(a.attname::text, '(expression)'), k.ord, pg_get_expr(i.indpred, i.indrelid) FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid " +
                $"CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum " +
                $"WHERE i.indrelid = {Resolve} AND NOT i.indisprimary AND i.indisvalid AND k.ord <= i.indnkeyatts " +
                $"AND NOT EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conindid = i.indexrelid AND con.contype IN ('p', 'u', 'x')) ORDER BY ic.relname, k.ord",
                5,
                ct,
                ("@n", name)).ConfigureAwait(false);
            var indexes = indexRows
                .GroupBy(r => Str(r[0]), StringComparer.Ordinal)
                .Select(g => new SchemaIndex(g.Key, Bool(g.First()[1]), g.Select(r => Str(r[2])).ToArray(), g.First()[4] is null ? null : Str(g.First()[4])))
                .ToArray();

            // A NOT VALID constraint (never validated against the existing rows) and an FK whose enforcement triggers are disabled are not
            // what the snapshot promises, so they are reported as missing (drift), like an invalid index.
            var foreignKeyRows = await RowsAsync(
                session,
                $"SELECT con.conname::text, a.attname::text, rc.relname::text, ra.attname::text, con.confdeltype::text, k.ord FROM pg_constraint con " +
                $"JOIN pg_class rc ON rc.oid = con.confrelid CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(attnum, refattnum, ord) " +
                $"JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum JOIN pg_attribute ra ON ra.attrelid = con.confrelid AND ra.attnum = k.refattnum " +
                $"WHERE con.conrelid = {Resolve} AND con.contype = 'f' AND con.convalidated " +
                $"AND NOT EXISTS (SELECT 1 FROM pg_trigger tg WHERE tg.tgconstraint = con.oid AND tg.tgenabled = 'D') ORDER BY con.conname, k.ord",
                6,
                ct,
                ("@n", name)).ConfigureAwait(false);
            var foreignKeys = foreignKeyRows
                .GroupBy(r => Str(r[0]), StringComparer.Ordinal)
                .Select(g => new SchemaForeignKey(g.Select(r => Str(r[1])).ToArray(), Str(g.First()[2]), g.Select(r => Str(r[3])).ToArray(), DeleteAction(Str(g.First()[4]))))
                .OrderBy(f => string.Join(",", f.Columns), StringComparer.Ordinal)
                .ThenBy(f => f.ReferencedTable, StringComparer.Ordinal)
                .ToArray();

            var checkRows = await RowsAsync(
                session,
                $"SELECT con.conname::text, pg_get_constraintdef(con.oid) FROM pg_constraint con WHERE con.conrelid = {Resolve} AND con.contype = 'c' AND con.convalidated ORDER BY con.conname",
                2,
                ct,
                ("@n", name)).ConfigureAwait(false);
            var checks = checkRows.Select(r => new SchemaCheck(Str(r[0]), Str(r[1]))).ToArray();

            tables.Add(new SchemaTable(name, columns, keyRows.Select(r => Str(r[0])).ToArray(), indexes, foreignKeys, checks));
        }

        return new GovernanceSchemaShape("postgresql", tables);
    }

    /// <summary><c>pg_constraint.confdeltype</c> to the engine-neutral delete action.</summary>
    internal static string DeleteAction(string code) => code switch
    {
        "c" => "CASCADE",
        "n" => "SET_NULL",
        "d" => "SET_DEFAULT",
        "r" => "RESTRICT",
        _ => "NO_ACTION"
    };

    internal static string Family(string typname) => typname switch
    {
        "text" or "varchar" or "bpchar" or "name" or "citext" or "uuid" => SchemaTypeFamily.String,
        "int2" or "int4" or "int8" => SchemaTypeFamily.Integer,
        "numeric" => SchemaTypeFamily.Decimal,
        "float4" or "float8" => SchemaTypeFamily.Float,
        "bool" => SchemaTypeFamily.Boolean,
        "timestamp" or "timestamptz" or "date" or "time" or "timetz" => SchemaTypeFamily.DateTime,
        "bytea" => SchemaTypeFamily.Binary,
        "json" or "jsonb" => SchemaTypeFamily.Json,
        _ => SchemaTypeFamily.Other
    };
}
