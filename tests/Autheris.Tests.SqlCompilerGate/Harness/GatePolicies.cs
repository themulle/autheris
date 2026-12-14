namespace Autheris.Tests.SqlCompilerGate.Harness;

using System.Collections.Frozen;
using System.Collections.Immutable;
using Autheris.Tests.SqlCompilerGate.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// Builds the AST compile request of one scenario from the fixture model: partition row filter, consent predicate, constant masks, the
/// catalog and the token guards of the dialect. (The legacy options that used to be built here were deleted with the legacy
/// rewriter; its outcomes are frozen in <c>golden-results</c>, see <see cref="FrozenLegacy"/>.)
/// </summary>
public sealed class GatePolicies(GateDialect dialect, string defaultSchema, PolicyScenario scenario)
{
    private GateDialect Dialect => dialect;

    private bool Consent => scenario == PolicyScenario.TenantConsentMask;

    private bool Masks => scenario == PolicyScenario.TenantConsentMask;

    private TargetSqlDialect Target => GateModel.ToTarget(dialect);

    private TableIdentity IdentityOf(TableDef table) => new(defaultSchema, GateModel.Canon(dialect, table.Name));

    public InMemoryTableCatalog Catalog() => new(
        GateModel.Tables.Select(t => new TableCatalogEntry(
            IdentityOf(t),
            [.. t.Columns.Select(c => new CatalogColumn(GateModel.Canon(dialect, c.Name), GateModel.TypeOf(dialect, c)))],
            1)),
        defaultSchema);

    private sealed class TypedPolicies(GatePolicies owner) : IPolicyPredicateProvider, IColumnMaskProvider
    {
        private static ColumnReference Col(string name) => new(new SqlQualifiedName([new SqlIdentifier(name, true)]));

        // Every fixture table carries a per-table row filter on its partition column (the principal sees partition A only); orders
        // additionally carries the consent filter under the consent scenario. Both are ordinary row policies of the compiler.
        public bool ShouldApplyPolicy(TableIdentity table) => true;

        public PolicyPredicate GetPredicate(TableIdentity table)
        {
            Expression partition = new BinaryExpression(
                Col(GateModel.Canon(owner.Dialect, GateModel.TenantColumn)), BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_partition", SqlParameterType.String));
            var parameters = new Dictionary<string, PolicyValue> { ["__pol_partition"] = new(GateModel.TenantA, SqlParameterType.String) };
            if (!(owner.Consent && IsOrders(table)))
            {
                return PolicyPredicate.Create(partition, parameters);
            }

            parameters["__pol_region"] = new(GateModel.ConsentValue, SqlParameterType.String);
            return PolicyPredicate.Create(
                new BinaryExpression(
                    partition, BinaryOperator.And,
                    new BinaryExpression(Col(GateModel.Canon(owner.Dialect, GateModel.ConsentColumn)), BinaryOperator.Equal,
                        new PolicyParameterExpression("__pol_region", SqlParameterType.String))),
                parameters);
        }

        private bool IsOrders(TableIdentity table) =>
            string.Equals(table.Table, GateModel.Canon(owner.Dialect, "orders"), StringComparison.Ordinal);

        public bool HasMask(TableIdentity table, string column) =>
            owner.Masks && GateModel.Tables.Any(t => string.Equals(GateModel.Canon(owner.Dialect, t.Name), table.Table, StringComparison.Ordinal)
                                                     && t.Columns.Any(c => c.Masked && string.Equals(GateModel.Canon(owner.Dialect, c.Name), column, StringComparison.OrdinalIgnoreCase)));

        public MaskSpec GetMask(TableIdentity table, string column) => new(
            MaskKind.Redact,
            new MaskArguments(Constant: new PolicyParameterExpression("__mask_const", SqlParameterType.String, ParameterOrigin.Mask)),
            new Dictionary<string, PolicyValue> { ["__mask_const"] = new(GateModel.MaskValue, SqlParameterType.String) }.ToFrozenDictionary());
    }

    /// <summary>
    /// The AST compile request. For a DML corpus statement (<paramref name="statementClass"/> and <paramref name="sql"/> given) the policy
    /// carries the test-only default write permit (<see cref="GateWritePermits"/>); without them the permit stays null (SELECT probes).
    /// </summary>
    public CompileRequest AstRequest(StatementPermissions permissions, string? statementClass = null, string? sql = null)
    {
        var typed = new TypedPolicies(this);
        var masked = new HashSet<string>(GateModel.Tables.Where(t => t.Columns.Any(c => c.Masked)).Select(t => t.Name), StringComparer.OrdinalIgnoreCase);
        var catalog = Catalog();
        var policy = new GovernancePolicy
        {
            RowFilters = typed,
            Masks = typed,
            Catalog = catalog,
            TablesWithConsentRowFilter = (Consent ? new HashSet<string>(["orders"], StringComparer.OrdinalIgnoreCase) : new HashSet<string>(StringComparer.OrdinalIgnoreCase)).ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            TablesWithMaskedColumns = (Masks ? masked : new HashSet<string>(StringComparer.OrdinalIgnoreCase)).ToFrozenSet(StringComparer.OrdinalIgnoreCase)
        };
        if (statementClass is not null && sql is not null)
        {
            policy = policy with { Write = GateWritePermits.For(statementClass, sql, policy) };
        }

        return new CompileRequest
        {
            TargetDialect = Target,
            // The token guards of the production request factory: dollar quoting is rejected on every dialect.
            TokenGuards = SqlTokenSecurityOptions.ForDialect(Target),
            Statements = permissions,
            AllowedFunctions = SqlFunctionAllowlists.Build(Target, null),
            Policy = policy
        };
    }

    public static StatementPermissions PermissionsOf(string statementClass) => statementClass switch
    {
        "select" => StatementPermissions.ReadOnly,
        "insert" => StatementPermissions.Insert,
        "update" => StatementPermissions.Update,
        "delete" => StatementPermissions.Delete,
        "merge" => StatementPermissions.Merge,
        _ => throw new ArgumentOutOfRangeException(nameof(statementClass))
    };
}
