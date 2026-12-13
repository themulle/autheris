namespace Autheris.Tests.Integration;

using System.Collections.Immutable;
using System.Data.Common;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// The compile path of the integration tests that execute generated SQL directly on a container: a typed request with one row
/// policy (<c>filterColumn = filterValue</c>, the value bound) over a one-table catalog (the shape the governed pipeline produces),
/// compiled by <see cref="FastSqlEngine.Compile"/> and bound by the dialect binder. The legacy string path that these tests used
/// before the cutover no longer exists.
/// </summary>
internal static class SingleTableGovernedCompile
{
    private sealed class ColumnEqualsRowPolicy(string column, string value) : IPolicyPredicateProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => true;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier(column, true) })),
                BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_filter", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_filter"] = new(value, SqlParameterType.String) });
    }

    private sealed class NoMasks : IColumnMaskProvider
    {
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => throw new InvalidOperationException("No masks.");
    }

    public static CompiledSql Compile(
        TargetSqlDialect dialect, string schema, string table, (string Name, string Type)[] columns,
        string filterColumn, string filterValue, string sql)
    {
        var catalog = new InMemoryTableCatalog(
            [new TableCatalogEntry(new TableIdentity(schema, table), [.. columns.Select(c => new CatalogColumn(c.Name, c.Type))], 1)],
            schema);
        var request = new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.ForDialect(dialect),
            Policy = new GovernancePolicy
            {
                RowFilters = new ColumnEqualsRowPolicy(filterColumn, filterValue),
                Masks = new NoMasks(),
                Catalog = catalog
            }
        };
        return new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);
    }

    /// <summary>Creates the command of <paramref name="compiled"/> with every value bound through the dialect binder.</summary>
    public static DbCommand BoundCommand(DbConnection connection, CompiledSql compiled)
    {
        var command = connection.CreateCommand();
        CompiledSqlBinders.For(compiled.Dialect).Bind(command, compiled, new Dictionary<string, object?>());
        return command;
    }
}
