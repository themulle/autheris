namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

/// <summary>What the validator needs to decide; every member is a function of the request (never of row data).</summary>
/// <param name="Supported">The capability flag of the compile dialect (<c>SupportsTimeZoneConversion</c>).</param>
/// <param name="Available">The application proved the conversion for the dialect (<c>CompileRequest.TimeZoneConversionAvailable</c>).</param>
/// <param name="Masks">Typed column masks: a masked column is never accepted as the timestamp (BC-130-1).</param>
/// <param name="TablesWithMaskedColumns">The mask guards' fallback for columns that do not resolve to a catalog table.</param>
/// <param name="ClientLists">Client list parameters of the statement; a list is never a zone (BC-130-5c).</param>
/// <param name="Federated">The federated DuckDB path: a bare column is not a timestamp and a parameter is not a zone (A-8).</param>
/// <param name="IsMaskedByName">Federated only: whether a (qualifier, column) pair names a masked column; no catalog exists there.</param>
internal sealed record TimeZoneValidationOptions(
    TargetSqlDialect Dialect,
    bool Supported,
    bool Available,
    IColumnMaskProvider Masks,
    IReadOnlySet<string> TablesWithMaskedColumns,
    ClientListShapes ClientLists,
    bool Federated,
    Func<string?, string, bool>? IsMaskedByName = null);

/// <summary>
/// 130 (A-3, BC-130-1/3/5c/8/12): checks every call of <c>convert_timezone</c> of the user tree, in this fixed order and with fixed messages:
/// dialect, availability, call and nesting caps, shape, zone arguments, timestamp argument. It selects the call by the simple name, compared
/// case-insensitively and independent of quoting; a qualified name ending in that name is the function too and fails validation. It is built on the
/// common traversal base, so every call in every clause, window, subquery, CTE, set operation and DML statement is reached, and it visits the calls
/// in the order of the statement text, so a refusal can name the call. The timestamp is judged by <see cref="TimestampOriginTracer"/>.
/// </summary>
internal sealed class TimeZoneCallValidator(ITableCatalog catalog, TimeZoneValidationOptions options) : SqlAstRewriter
{
    private readonly TimestampOriginTracer _origins = new(catalog, options.Dialect, options.Masks);

    /// <summary>BC-130-8, R-6: product limits as engine constants (no configuration).</summary>
    internal const int MaxCallsPerStatement = 8;

    internal const int MaxNestingDepth = 3;

    internal const string FunctionName = "convert_timezone";

    private int _calls;
    private int _depth;
    private int _currentCall;
    private CteScope? _ctes;
    private QueryBlockScope<TimestampOrigin>? _block;
    private QueryBlockScope<TimestampOrigin>? _lastBlock;

    /// <summary>
    /// The gateway runs DuckDB itself and pins the session to UTC, so a cast that drops the zone gives the UTC wall clock there. On a database
    /// server it follows the stored offset (SQL Server) or the zone of the session (PostgreSQL).
    /// </summary>
    private bool CastKeepsUtc => options.Dialect == TargetSqlDialect.DuckDb;

    /// <summary>True when the validated statement contains at least one call (informational; the guard flag is set either way).</summary>
    public bool SawCall => _calls > 0;

    public void Validate(SqlStatement statement)
    {
        ArgumentNullException.ThrowIfNull(statement);
        (_calls, _depth, _ctes, _block, _lastBlock) = (0, 0, null, null, null);
        Visit(statement);
    }

    /// <summary>BC-130-3: the single predicate that decides whether a call is the function. Also used by the generator interception.</summary>
    internal static bool IsTimeZoneFunction(SqlQualifiedName name) =>
        name.Parts.Count > 0 && string.Equals(name.Parts[^1].Value, FunctionName, StringComparison.OrdinalIgnoreCase);

    // ---- the block a call belongs to; nothing is rewritten ----

    /// <summary>A nested statement does not see the block around it: a correlated column is not traced.</summary>
    public override SqlNode VisitSelectStatement(SelectStatement node)
    {
        var (ctes, block) = (_ctes, _block);
        _block = null;
        foreach (var cte in node.With?.Ctes ?? [])
        {
            var defined = new CteScope(SqlIdentifierHelper.FoldIdentifierForScope(cte.Name), cte, node.With!.IsRecursive, _ctes);
            if (defined.IsRecursive) _ctes = defined;
            Visit(cte);
            _ctes = defined;
        }

        Visit(node.Body);

        // The ORDER BY of a select statement sees the columns of its query block.
        _block = node.Body is QuerySpecification ? _lastBlock : null;
        if (node.OrderBy is not null) Visit(node.OrderBy);
        if (node.Pagination is not null) Visit(node.Pagination);
        (_ctes, _block) = (ctes, block);
        return node;
    }

    public override SqlNode VisitQuerySpecification(QuerySpecification node)
    {
        var outer = _block;
        var own = _block = _origins.ScopeOf(node.From, _ctes);
        base.VisitQuerySpecification(node);
        (_block, _lastBlock) = (outer, own);
        return node;
    }

    public override SqlNode VisitUpdateStatement(UpdateStatement node)
    {
        _block = _origins.ScopeOf(node.TargetTable, _ctes);
        return base.VisitUpdateStatement(node);
    }

    public override SqlNode VisitDeleteStatement(DeleteStatement node)
    {
        _block = _origins.ScopeOf(node.TargetTable, _ctes);
        return base.VisitDeleteStatement(node);
    }

    // ---- the calls ----

    public override SqlNode VisitFunctionCallExpression(FunctionCallExpression node)
    {
        if (!IsTimeZoneFunction(node.Name))
        {
            VisitInTextOrder(node);
            return node;
        }

        if (!options.Supported) throw new SqlTimeZoneException(GovernedSqlErrorCodes.FunctionUnsupportedDialect);
        if (!options.Available) throw new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneUnavailable);
        _currentCall = ++_calls;
        if (_calls > MaxCallsPerStatement) throw Broken(SqlTimeZoneRule.TooManyCalls);
        if (_depth + 1 > MaxNestingDepth) throw Broken(SqlTimeZoneRule.NestedTooDeep);

        // A qualified spelling (schema.convert_timezone) is never the function: it fails validation instead of passing through.
        if (node.Name.Parts.Count != 1 || node.Arguments.Count is not (2 or 3) || node.Distinct || node.Filter is not null || node.Window is not null ||
            node.OrderWithin is not null || node.IsStar)
        {
            throw Broken(SqlTimeZoneRule.CallForm);
        }

        if (node.Arguments.Count == 2)
        {
            // Two literals are the zones of a three-argument call whose value is missing.
            var value = StripParentheses(node.Arguments[1]);
            if (value is LiteralExpression) throw Broken(SqlTimeZoneRule.CallForm);
            if (options.Federated || options.Dialect == TargetSqlDialect.DuckDb) throw new SqlTimeZoneException(GovernedSqlErrorCodes.FunctionUnsupportedDialect);

            CheckZone(node.Arguments[0]);
            CheckZonedValue(value);
        }
        else
        {
            CheckZone(node.Arguments[0]);
            CheckZone(node.Arguments[1]);
            CheckPlainValue(StripParentheses(node.Arguments[2]));
        }

        _depth++;
        try
        {
            return base.VisitFunctionCallExpression(node);
        }
        finally
        {
            _depth--;
        }
    }

    private void VisitInTextOrder(FunctionCallExpression node)
    {
        foreach (var argument in node.Arguments) Visit(argument);
        if (node.OrderWithin is not null) Visit(node.OrderWithin);
        if (node.Filter is not null) Visit(node.Filter);
        if (node.Window is not null) Visit(node.Window);
    }

    private SqlTimeZoneException Broken(SqlTimeZoneRule rule) => new(rule, _currentCall);

    private void CheckZone(Expression zone)
    {
        switch (zone)
        {
            case LiteralExpression { Type: LiteralType.String, Value: string text }:
                if (text.Length > TimeZoneRegistry.MaxLength || !TimeZoneRegistry.Contains(text))
                {
                    throw new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneInvalid);
                }

                return;
            case ParameterReference { IsSynthetic: true, ListIndex: null, ListCount: null } parameter:
                // A list parameter is never a zone (BC-130-5c); the federated path has no zone binder until #131 (A-8).
                if (options.Federated || options.ClientLists.TryGetCount(parameter.Name, out _)) throw Broken(SqlTimeZoneRule.ZoneArgument);
                return;
            default:
                throw Broken(SqlTimeZoneRule.ZoneArgument);
        }
    }

    private static Expression StripParentheses(Expression expression)
    {
        while (expression is ParenthesizedExpression parenthesized) expression = parenthesized.Expression;
        return expression;
    }

    /// <summary>The value of <c>convert_timezone(to_zone, value)</c>: any expression that is known to have a time zone.</summary>
    private void CheckZonedValue(Expression value)
    {
        var origin = Traced(value, SqlTimeZoneRule.UnknownZonedValue);
        switch (origin.Kind)
        {
            case TimestampKind.Zoned:
                return;
            case TimestampKind.Plain or TimestampKind.Other:
                // A cast that dropped the zone belongs back into this form without the cast.
                throw Broken(origin.ReadsZone ? SqlTimeZoneRule.ValueWithZone : SqlTimeZoneRule.ValueWithoutZone);
            default:
                throw Broken(SqlTimeZoneRule.UnknownZonedValue);
        }
    }

    /// <summary>The value of <c>convert_timezone(from_zone, to_zone, value)</c>: a plain column, a literal, a nested call or a cast to a plain timestamp, also shifted by <c>date_add</c>.</summary>
    private void CheckPlainValue(Expression value)
    {
        switch (value)
        {
            case FunctionCallExpression nested when IsTimeZoneFunction(nested.Name):
                return;   // its own validation runs when the traversal reaches it (the result of a call is a plain timestamp)
            case TypedLiteralExpression { Kind: TypedLiteralKind.Timestamp }:
                return;
            case DateFunctionExpression { Kind: DateFunctionKind.Add } shifted:
                CheckPlainValue(StripParentheses(shifted.Source));
                return;
            case CastExpression cast when PlainTimestampClassifier.IsPlainCastTarget(cast.TargetType):
                CheckCastOperand(cast.Operand);
                return;
            case ColumnReference when options.Federated:
                // Federated statements have no catalog types (they belong to the source dialects): the caller writes CAST(col AS timestamp) there.
                throw Broken(SqlTimeZoneRule.NotAPlainTimestamp);
        }

        // Only a column may stay without a cast, and it must be known to be a plain timestamp that is not masked (BC-130-1).
        var origin = Traced(value, value is ColumnReference ? SqlTimeZoneRule.UnknownPlainValue : SqlTimeZoneRule.NotAPlainTimestamp);
        if (origin.ReadsZone && !CastKeepsUtc) throw Broken(SqlTimeZoneRule.ValueWithZone);
        if (value is ColumnReference && origin.Kind == TimestampKind.Unknown) throw Broken(SqlTimeZoneRule.UnknownPlainValue);
        if (value is not ColumnReference || origin.Kind != TimestampKind.Plain) throw Broken(SqlTimeZoneRule.NotAPlainTimestamp);
    }

    /// <summary>The origin of a value whose columns are all known and readable; anything else breaks <paramref name="untraced"/>, a masked column its own rule.</summary>
    private TimestampOrigin Traced(Expression value, SqlTimeZoneRule untraced)
    {
        var origin = _origins.OriginOf(value, _block);
        if (origin.Protection == ColumnProtection.Masked) throw Broken(SqlTimeZoneRule.MaskedColumn);
        if (!origin.IsTraced) throw Broken(untraced);
        return origin;
    }

    private void CheckCastOperand(Expression operand)
    {
        var collector = new ColumnReferenceCollector();
        collector.Visit(operand);
        if (collector.HasSubquery) throw Broken(SqlTimeZoneRule.UnknownPlainValue);

        foreach (var column in collector.Columns)
        {
            var origin = _origins.OriginOf(column, _block);
            if (origin.Protection == ColumnProtection.Masked) throw Broken(SqlTimeZoneRule.MaskedColumn);
            if (origin.Protection == ColumnProtection.Hidden || ((options.Federated || !origin.IsTraced) && IsMaskedUnresolved(column)))
            {
                throw Broken(SqlTimeZoneRule.UnknownPlainValue);
            }
        }

        if (!CastKeepsUtc && _origins.OriginOf(operand, _block).ReadsZone) throw Broken(SqlTimeZoneRule.ValueWithZone);
    }

    /// <summary>A column that does not resolve to a catalog table: the guards' fallback over <c>TablesWithMaskedColumns</c> (and the federated name lookup).</summary>
    private bool IsMaskedUnresolved(ColumnReference column)
    {
        string name = column.Name.SimpleName;
        string? qualifier = column.Name.Parts.Count > 1 ? column.Name.Parts[^2].Value : null;
        try
        {
            if (options.IsMaskedByName?.Invoke(qualifier, name) == true) return true;
            foreach (string table in options.TablesWithMaskedColumns)
            {
                var entry = catalog.Resolve(new SqlQualifiedName(table.Split('.')));
                if (entry is not null && options.Masks.HasMask(entry.Identity, name)) return true;
            }

            return false;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return true;
        }
    }

    /// <summary>Collects the column references of a CAST operand and notes whether it contains a subquery (a nested scope the check does not resolve).</summary>
    private sealed class ColumnReferenceCollector : SqlAstRewriter
    {
        public List<ColumnReference> Columns { get; } = [];

        public bool HasSubquery { get; private set; }

        public override SqlNode VisitColumnReference(ColumnReference node)
        {
            Columns.Add(node);
            return node;
        }

        public override SqlNode VisitSelectStatement(SelectStatement node)
        {
            HasSubquery = true;
            return node;
        }
    }
}
