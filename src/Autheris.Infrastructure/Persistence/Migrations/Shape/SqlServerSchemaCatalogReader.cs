using System.Data.Common;
using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using static Autheris.Infrastructure.Persistence.Migrations.Shape.SchemaCatalogReaderSupport;

namespace Autheris.Infrastructure.Persistence.Migrations.Shape;

/// <summary>SQL Server catalog reader on <c>sys.tables</c>, <c>sys.columns</c> and <c>sys.indexes</c>; the schema is <c>dbo</c>. Names are bound parameters.</summary>
internal sealed class SqlServerSchemaCatalogReader(ILogger? logger = null) : IGovernanceSchemaCatalogReader
{
    private readonly ILogger _logger = logger ?? NullLogger.Instance;

    public async Task<IReadOnlyList<string>> ListTablesAsync(DbConnection connection, CancellationToken ct, DbTransaction? transaction = null)
    {
        var session = new CatalogSession(connection, transaction);
        var rows = await ReadWithRetryAsync(
            session,
            "SELECT t.name FROM sys.tables t WHERE t.schema_id = SCHEMA_ID(N'dbo') AND LOWER(t.name) <> @migrations ORDER BY t.name",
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
            var exists = await ReadWithRetryAsync(
                session,
                "SELECT t.name, t.object_id FROM sys.tables t WHERE t.schema_id = SCHEMA_ID(N'dbo') AND t.name = @n",
                2,
                ct,
                ("@n", requested)).ConfigureAwait(false);
            if (exists.Count == 0)
            {
                continue;
            }

            var name = Str(exists[0][0]);
            var objectId = Convert.ToInt32(exists[0][1], CultureInfo.InvariantCulture);

            var columnRows = await ReadWithRetryAsync(
                session,
                "SELECT c.name, TYPE_NAME(c.system_type_id), c.is_nullable FROM sys.columns c WHERE c.object_id = @o ORDER BY c.column_id",
                3,
                ct,
                ("@o", objectId)).ConfigureAwait(false);
            var columns = columnRows.Select(r => new SchemaColumn(Str(r[0]), Str(r[1]).ToUpperInvariant(), Family(Str(r[1])), Bool(r[2]))).ToArray();

            var keyRows = await ReadWithRetryAsync(
                session,
                "SELECT c.name FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id " +
                "JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id " +
                "WHERE i.object_id = @o AND i.is_primary_key = 1 AND i.is_disabled = 0 AND ic.is_included_column = 0 AND ic.key_ordinal > 0 ORDER BY ic.key_ordinal",
                1,
                ct,
                ("@o", objectId)).ConfigureAwait(false);

            // A disabled index, FK or CHECK, and an FK or CHECK re-enabled WITH NOCHECK (not trusted), is not enforced by the engine,
            // so it is reported as missing (drift), as PostgreSQL reports an invalid index or a NOT VALID constraint.
            var indexRows = await ReadWithRetryAsync(
                session,
                "SELECT i.name, i.is_unique, c.name, ic.key_ordinal, i.filter_definition, i.has_filter FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id " +
                "JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id " +
                "WHERE i.object_id = @o AND i.is_primary_key = 0 AND i.is_unique_constraint = 0 AND i.type > 0 AND i.name IS NOT NULL AND i.is_disabled = 0 " +
                "AND ic.is_included_column = 0 AND ic.key_ordinal > 0 ORDER BY i.name, ic.key_ordinal",
                6,
                ct,
                ("@o", objectId)).ConfigureAwait(false);
            var indexes = indexRows
                .GroupBy(r => Str(r[0]), StringComparer.Ordinal)
                .Select(g => new SchemaIndex(g.Key, Bool(g.First()[1]), g.Select(r => Str(r[2])).ToArray(), FilterOf(g.First()[4], Bool(g.First()[5]))))
                .ToArray();

            var foreignKeyRows = await ReadWithRetryAsync(
                session,
                "SELECT fk.name, pc.name, OBJECT_NAME(fk.referenced_object_id), rc.name, fk.delete_referential_action_desc, fkc.constraint_column_id " +
                "FROM sys.foreign_keys fk JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id " +
                "JOIN sys.columns pc ON pc.object_id = fkc.parent_object_id AND pc.column_id = fkc.parent_column_id " +
                "JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id AND rc.column_id = fkc.referenced_column_id " +
                "WHERE fk.parent_object_id = @o AND fk.is_disabled = 0 AND fk.is_not_trusted = 0 ORDER BY fk.name, fkc.constraint_column_id",
                6,
                ct,
                ("@o", objectId)).ConfigureAwait(false);
            var foreignKeys = foreignKeyRows
                .GroupBy(r => Str(r[0]), StringComparer.Ordinal)
                .Select(g => new SchemaForeignKey(g.Select(r => Str(r[1])).ToArray(), Str(g.First()[2]), g.Select(r => Str(r[3])).ToArray(), Str(g.First()[4]).ToUpperInvariant()))
                .OrderBy(f => string.Join(",", f.Columns), StringComparer.Ordinal)
                .ThenBy(f => f.ReferencedTable, StringComparer.Ordinal)
                .ToArray();

            // An engine-generated name (unnamed CHECK) is random per database, so such a check is identified by its definition only.
            var checkRows = await ReadWithRetryAsync(
                session,
                "SELECT cc.name, cc.definition, cc.is_system_named FROM sys.check_constraints cc WHERE cc.parent_object_id = @o AND cc.is_disabled = 0 AND cc.is_not_trusted = 0 ORDER BY cc.is_system_named, cc.name",
                3,
                ct,
                ("@o", objectId)).ConfigureAwait(false);
            var checks = checkRows
                .Select(r => new SchemaCheck(Bool(r[2]) ? null : Str(r[0]), r[1] is null ? SchemaDefinitionText.Unreadable : Str(r[1])))
                .OrderBy(c => c.Name is null ? 1 : 0)
                .ThenBy(c => c.Name ?? c.Definition, StringComparer.Ordinal)
                .ToArray();

            tables.Add(new SchemaTable(name, columns, keyRows.Select(r => Str(r[0])).ToArray(), indexes, foreignKeys, checks));
        }

        return new GovernanceSchemaShape("sqlserver", tables);
    }

    private Task<List<object?[]>> ReadWithRetryAsync(
        CatalogSession session,
        string sql,
        int columns,
        CancellationToken ct,
        params (string Name, object Value)[] parameters) =>
        ShapeReadRetryPolicy.RunAsync(
            token => RowsAsync(session, sql, columns, token, parameters),
            token => IsTransactionUsableAsync(session, token),
            _logger,
            sql,
            ct);

    private static async Task<bool> IsTransactionUsableAsync(CatalogSession session, CancellationToken ct)
    {
        if (session.Transaction is null)
        {
            return true;
        }

        try
        {
            await using var cmd = Command(session, "SELECT XACT_STATE()");
            var state = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            return state is not null and not DBNull && Convert.ToInt32(state, CultureInfo.InvariantCulture) == 1;
        }
        catch (Exception ex) when (ex is DbException or InvalidOperationException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>A filtered index whose predicate the login cannot read (no VIEW DEFINITION) is still reported as filtered.</summary>
    internal static string? FilterOf(object? definition, bool hasFilter) =>
        definition is not null ? Str(definition) : hasFilter ? SchemaDefinitionText.Unreadable : null;

    internal static string Family(string typeName) => typeName.ToLowerInvariant() switch
    {
        "nvarchar" or "varchar" or "char" or "nchar" or "ntext" or "text" or "uniqueidentifier" or "sysname" or "xml" => SchemaTypeFamily.String,
        "tinyint" or "smallint" or "int" or "bigint" => SchemaTypeFamily.Integer,
        "decimal" or "numeric" or "money" or "smallmoney" => SchemaTypeFamily.Decimal,
        "float" or "real" => SchemaTypeFamily.Float,
        "bit" => SchemaTypeFamily.Boolean,
        "datetime" or "datetime2" or "datetimeoffset" or "date" or "time" or "smalldatetime" => SchemaTypeFamily.DateTime,
        "varbinary" or "binary" or "image" or "timestamp" or "rowversion" => SchemaTypeFamily.Binary,
        _ => SchemaTypeFamily.Other
    };
}
