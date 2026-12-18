namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class AstSecurityVisitor : SqlAstRewriter
{
    public override SqlNode VisitSetOperationQuery(SetOperationQuery node)
    {
        var left = (QueryBody)WithScope(SecurityScope.SetOperationBranch, () => Visit(node.Left));
        var right = (QueryBody)WithScope(SecurityScope.SetOperationBranch, () => Visit(node.Right));
        return ReferenceEquals(left, node.Left) && ReferenceEquals(right, node.Right) ? node : node with { Left = left, Right = right };
    }

    public override SqlNode VisitLateralTableSource(LateralTableSource node) =>
        WithScope(SecurityScope.Lateral, () => base.VisitLateralTableSource(node));

    public override SqlNode VisitSubqueryTableSource(SubqueryTableSource node) =>
        WithScope(SecurityScope.Subquery, () => base.VisitSubqueryTableSource(node));

    public override SqlNode VisitSelectStatement(SelectStatement node) =>
        VisitSelectStatementCore(node, sqlServerRecursiveCteKey: null);

    private SelectStatement VisitSelectStatementCore(SelectStatement node, string? sqlServerRecursiveCteKey)
    {
        bool isRootRead = _subqueryDepth == 0;
        _subqueryDepth++;

        WithClause? with = null;
        if (node.With != null)
        {
            // Issue #277: the opt-in gate is the first check of a recursive WITH, before the ambiguity and catalog-name checks.
            if (node.With.IsRecursive && !_options.AllowRecursiveCte)
            {
                throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "WITH RECURSIVE", TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.WithRecursive);
            }

            _cteScopeStack.Push(new HashSet<string>(_cteScopeStack.Peek(), CteScopeComparer));
            _cteMaskedColumns.Push(new Dictionary<string, HashSet<string>>(_cteMaskedColumns.Peek(), CteScopeComparer));
            _cteMasksStack.Push(new Dictionary<string, ImmutableArray<bool>>(_cteMasksStack.Peek(), CteScopeComparer));
            _cteOutputShapes.Push(new Dictionary<string, OutputMaskShape>(_cteOutputShapes.Peek(), CteScopeComparer));
            var ctes = new List<CommonTableExpression>();
            foreach (var cte in node.With.Ctes)
            {
                string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(cte.Name);
                EnsureCteNameIsUnambiguous(cteKey);
                HashSet<string> cteMaskedCols;
                OutputMaskShape cteShape;
                if (node.With.IsRecursive)
                {
                    // CR-ADG-29: a recursive CTE sees its own name in its body (self-reference); the base tables of the anchor
                    // and recursive members are still secured. A name that is also a catalog table is ambiguous and rejected.
                    EnsureRecursiveCteIsNotACatalogTable(cte.Name);
                    _cteScopeStack.Peek().Add(cteKey);
                    // computed with the name in scope, over every member, by output position.
                    cteMaskedCols = CollectRecursiveCteMaskedColumns(cte, cteKey);
                    cteShape = BuildRecursiveCteOutputShape(cte, cteMaskedCols);
                    if (cteMaskedCols.Count > 0)
                        _cteMaskedColumns.Peek()[cteKey] = cteMaskedCols;
                    _cteOutputShapes.Peek()[cteKey] = cteShape;
                }
                else
                {
                    cteShape = ComputeOutputMaskShape(cte.Query, cte.ColumnAliases, isCte: true);
                    cteMaskedCols = ToMaskedColumnSet(cteShape);
                }

                // Non-recursive: visit the CTE body BEFORE adding the name to the scope (Exit-timing, & SEC C-02)
                if (!node.With.IsRecursive) _definingNonRecursiveCtes.Add(cteKey);
                SelectStatement cteQuery;
                try
                {
                    cteQuery = node.With.IsRecursive && _typed.Capabilities.Dialect == TargetSqlDialect.SqlServer
                        ? VisitSqlServerRecursiveCteQuery(cte.Query, cteKey)
                        : (SelectStatement)WithScope(SecurityScope.CteBody, () => Visit(cte.Query));
                }
                finally
                {
                    if (!node.With.IsRecursive) _definingNonRecursiveCtes.RemoveAt(_definingNonRecursiveCtes.Count - 1);
                }
                _cteScopeStack.Peek().Add(cteKey);
                if (cteMaskedCols.Count > 0)
                    _cteMaskedColumns.Peek()[cteKey] = cteMaskedCols;
                _cteOutputShapes.Peek()[cteKey] = cteShape;
                _cteMasksStack.Peek()[cteKey] = ComputeRootOutputColumnMasks(cteQuery.Body);

                // CR-ADG-01 / INV-11: on the typed path the definition is emitted as the delimited scope key, so the gateway's
                // CTE decision and the database's name binding cannot diverge (Oracle upper-cases unquoted names, SQL Server
                // keeps the user spelling and may be case-sensitive). References are rewritten to the same identifier.
                ctes.Add(cte with { Name = new SqlIdentifier(cteKey, IsQuoted: true), Query = cteQuery });
            }
            with = node.With with { Ctes = ctes.AsReadOnly() };
        }

        // Fail-Closed Predicate Guard: Check ORDER BY for masked columns
        if (node.OrderBy != null && _options.RejectMaskedColumnsInPredicates)
        {
            try
            {
                var tables = new List<(string TableName, string? Alias)>();
                CollectTableSources(node.Body, tables);
                foreach (var (tbl, alias) in tables)
                {
                    EnsureNoMaskedColumnReferencesInPredicate(tbl, alias, node.OrderBy, "ORDER BY");
                }
                var derived = new List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>();
                CollectDerivedMaskedSources(node.Body, derived);
                EnsureNoDerivedMaskedColumnReferencesInPredicate(derived, node.OrderBy, "ORDER BY", tables);
                CheckNoEnclosingMaskedColumnReferences(tables, derived, node.OrderBy, "ORDER BY");
                CheckNoMaskedSubqueryOutputReferences(node.OrderBy, tables, derived, "ORDER BY");
                CheckOrderByAgainstBodyOutputAliases(node.Body, node.OrderBy);
            }
            catch (MaskedColumnPredicateException ex)
            {
                ex.Data["FILTER_ON_MASKED_COLUMN"] = true;
                throw;
            }
        }

        bool prevAllowMetricView = _allowMetricViewRootQuery;
        _allowMetricViewRootQuery = isRootRead && node.With is null && node.Body is QuerySpecification;
        QueryBody body;
        try
        {
            body = sqlServerRecursiveCteKey is not null
                ? VisitSqlServerRecursiveBody(node.Body, sqlServerRecursiveCteKey)
                : (QueryBody)Visit(node.Body);
        }
        finally
        {
            _allowMetricViewRootQuery = prevAllowMetricView;
        }
        var orderBy = node.OrderBy != null ? (OrderByClause)Visit(node.OrderBy) : null;
        if (isRootRead &&
            body is QuerySpecification mvQs &&
            mvQs.From is NamedTableSource mvFrom &&
            !IsCte(mvFrom.Name) &&
            _typed.Catalog.Resolve(mvFrom.Name) is { IsMetricView: true } mvEntry)
        {
            EnsureNoMaskedColumnsInMetricViewOrderBy(mvEntry, mvQs.Projections, orderBy);
        }
        var pagination = node.Pagination != null ? (PaginationClause)Visit(node.Pagination) : null;

        if (isRootRead && _options.EnforcedMaxRows > 0 && !_rootLimitHandled)
        {
            _rootLimitHandled = true;
            if (_options.BindPageOffset)
            {
                pagination = new PaginationClause(
                    Offset: new PageOffsetParameterExpression(),
                    Limit: new LiteralExpression(_options.EnforcedMaxRows, LiteralType.Integer));
            }
            else if (pagination != null)
            {
                var clampedLimit = ClampLimit(pagination.Limit, _options.EnforcedMaxRows);
                // M-22: WITH TIES can return more rows than the limit, so it is downgraded to ONLY under an enforced cap.
                pagination = pagination with { Limit = clampedLimit, WithTies = false };
            }
            else
            {
                pagination = new PaginationClause(null, new LiteralExpression(_options.EnforcedMaxRows, LiteralType.Integer));
            }
        }

        if (isRootRead)
        {
            OutputColumnMasks = ComputeRootOutputColumnMasks(body);
            if (!KeysetKeyColumns.IsDefaultOrEmpty)
            {
                // Resolved on the user's projections (before masks rewrite them), so a masked key is told apart from an unprojected one.
                RootKeysetOrdinals = ComputeKeysetOrdinals(node.Body, KeysetKeyColumns);
            }
        }

        if (node.With != null)
        {
            _cteScopeStack.Pop();
            _cteMaskedColumns.Pop();
            _cteMasksStack.Pop();
            _cteOutputShapes.Pop();
        }

        _subqueryDepth--;

        if (with == node.With && body == node.Body && orderBy == node.OrderBy && pagination == node.Pagination)
            return node;

        return node with { With = with, Body = body, OrderBy = orderBy, Pagination = pagination };
    }

    public override SqlNode VisitQuerySpecification(QuerySpecification node)
    {
        bool allowMetricView = _allowMetricViewRootQuery;
        _allowMetricViewRootQuery = false;

        // The table and derived-source lists are computed once per visit and consumed by every guard below, before the recursion into
        // the children: nested specifications refill the same fields, so nothing may read them after base.VisitQuerySpecification.
        PrepareSpecSources(node);
        EnsureRequiredFilterColumnsSatisfied(node);

        // Fail-Closed Predicate Guard: Check WHERE, HAVING, and JOIN conditions for masked columns
        if (_options.RejectMaskedColumnsInPredicates &&
            (node.From != null || _enclosingScopes.Count > 0 || ContainsSubquery(node.Where) || ContainsSubquery(node.Having)))
        {
            try
            {
                var tables = _specTables;
                var derived = _specDerived;

                if (node.Where != null)
                {
                    foreach (var (tbl, alias) in tables)
                    {
                        EnsureNoMaskedColumnReferencesInPredicate(tbl, alias, node.Where, "WHERE");
                    }
                    EnsureNoDerivedMaskedColumnReferencesInPredicate(derived, node.Where, "WHERE", tables);
                    CheckNoEnclosingMaskedColumnReferences(tables, derived, node.Where, "WHERE");
                    CheckNoMaskedSubqueryOutputReferences(node.Where, tables, derived, "WHERE");
                }

                if (node.Having != null)
                {
                    foreach (var (tbl, alias) in tables)
                    {
                        EnsureNoMaskedColumnReferencesInPredicate(tbl, alias, node.Having, "HAVING");
                    }
                    EnsureNoDerivedMaskedColumnReferencesInPredicate(derived, node.Having, "HAVING", tables);
                    CheckNoEnclosingMaskedColumnReferences(tables, derived, node.Having, "HAVING");
                    CheckNoMaskedSubqueryOutputReferences(node.Having, tables, derived, "HAVING");
                }

                if (node.From != null)
                {
                    CheckJoinConditions(node.From, tables);
                    CheckDerivedJoinConditions(node.From, derived, tables);
                    CheckEnclosingAndSubqueryJoinConditions(node.From, tables, derived);
                }
            }
            catch (MaskedColumnPredicateException ex)
            {
                ex.Data["FILTER_ON_MASKED_COLUMN"] = true;
                throw;
            }
        }

        // The sources are not read after this call: base.VisitQuerySpecification re-enters this method for nested specifications.
        bool maskedScope = EnsureProjectionMaskGuards(node);

        // after the mask guards, so a masked or unknown column keeps its own answer and no type is disclosed.
        EnsureAggregateTypesValid(node);

        bool pushedEnclosing = _specTables.Count > 0 || _specDerived.Count > 0;
        if (pushedEnclosing)
        {
            _enclosingScopes.Push((
                new List<(string TableName, string? Alias)>(_specTables),
                new List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>(_specDerived)));
        }

        try
        {
            if (allowMetricView &&
                node.From is NamedTableSource mvSource &&
                !IsCte(mvSource.Name) &&
                _typed.Catalog.Resolve(mvSource.Name) is { IsMetricView: true } mvEntry)
            {
                return RewriteDirectMetricView(node, mvSource, mvEntry, maskedScope);
            }

            if (!maskedScope)
                return base.VisitQuerySpecification(node);

            _maskedScopeDepth++;
            try
            {
                return base.VisitQuerySpecification(node);
            }
            finally
            {
                _maskedScopeDepth--;
            }
        }
        finally
        {
            if (pushedEnclosing)
            {
                _enclosingScopes.Pop();
            }
        }
    }

    private static Expression ClampLimit(Expression? existingLimit, long maxRows)
    {
        if (existingLimit is LiteralExpression lit && lit.Value != null)
        {
            if (long.TryParse(lit.Value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long existingVal))
            {
                if (existingVal <= maxRows) return existingLimit;
            }
        }
        return new LiteralExpression(maxRows, LiteralType.Integer);
    }

    private ImmutableArray<bool> ComputeRootOutputColumnMasks(QueryBody? body)
    {
        if (body == null)
            return ImmutableArray<bool>.Empty;

        switch (body)
        {
            case SetOperationQuery so:
            {
                var left = ComputeRootOutputColumnMasks(so.Left);
                var right = ComputeRootOutputColumnMasks(so.Right);
                int len = Math.Max(left.Length, right.Length);
                var builder = ImmutableArray.CreateBuilder<bool>(len);
                for (int i = 0; i < len; i++)
                {
                    bool l = i < left.Length ? left[i] : true;
                    bool r = i < right.Length ? right[i] : true;
                    builder.Add(l || r);
                }
                return builder.MoveToImmutable();
            }
            case TableQueryBody tq:
            {
                if (IsCte(tq.TableName))
                {
                    string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(tq.TableName.Parts[0]);
                    if (_cteMasksStack.Count > 0 && _cteMasksStack.Peek().TryGetValue(cteKey, out var cteMasks))
                        return cteMasks;
                    return ImmutableArray.Create(true);
                }
                var cols = ColumnsOf(tq.TableName.NormalizedName);
                if (cols != null)
                {
                    var b = ImmutableArray.CreateBuilder<bool>(cols.Count);
                    foreach (var col in cols)
                        b.Add(_options.MaskedColumns.HasMask(tq.TableName.NormalizedName, col));
                    return b.MoveToImmutable();
                }
                return ImmutableArray.Create(true);
            }
            case QuerySpecification qs:
            {
                var builder = ImmutableArray.CreateBuilder<bool>();
                var tables = new List<(string TableName, string? Alias)>();
                CollectTableSources(qs.From, tables);
                var derived = new List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>();
                CollectDerivedMaskedSources(qs.From, derived);

                foreach (var proj in qs.Projections)
                {
                    if (proj is WildcardSelectItem wc)
                    {
                        ExpandWildcardMasks(qs.From, wc.Qualifier, builder);
                    }
                    else if (proj is ColumnSelectItem csi)
                    {
                        builder.Add(ExpressionReferencesMaskedColumn(csi.Expression, tables, derived));
                    }
                    else
                    {
                        builder.Add(true);
                    }
                }
                return builder.ToImmutable();
            }
            default:
                return ImmutableArray<bool>.Empty;
        }
    }

    private ImmutableArray<int> ComputeKeysetOrdinals(QueryBody body, ImmutableArray<string> keys)
    {
        var ordinals = new int[keys.Length];
        Array.Fill(ordinals, -1);

        // Issue #1294: unwrap 1-level structured-view wrapper (SELECT * FROM (<single-table-select>) AS v) to its inner projections.
        if (body is QuerySpecification
            {
                Projections: [WildcardSelectItem { Qualifier: null }],
                From: SubqueryTableSource { ColumnAliases: null, Subquery.Body: QuerySpecification innerBody }
            })
        {
            body = innerBody;
        }

        if (body is not QuerySpecification { From: NamedTableSource table } spec || IsCte(table.Name))
        {
            return ImmutableArray.Create(ordinals);
        }

        string tableName = table.Name.NormalizedName;
        int position = 0;
        foreach (var projection in spec.Projections)
        {
            if (projection is WildcardSelectItem wildcard)
            {
                if (!MatchesWildcardQualifier(wildcard.Qualifier, tableName, table.Alias?.Value) || ColumnsOf(tableName) is not { } columns)
                {
                    return ImmutableArray.Create(ordinals);   // the width of the row is unknown: no key is trusted
                }

                for (int c = 0; c < columns.Count; c++)
                {
                    int k = IndexOfKey(keys, columns[c]);
                    if (k >= 0 && ordinals[k] < 0) ordinals[k] = position + c;
                }

                position += columns.Count;
            }
            else
            {
                if (projection is ColumnSelectItem { Expression: ColumnReference reference })
                {
                    int k = IndexOfKey(keys, reference.Name.Parts[^1].Value);
                    if (k >= 0 && ordinals[k] < 0) ordinals[k] = position;
                }

                position++;
            }
        }

        return ImmutableArray.Create(ordinals);
    }

    private static int IndexOfKey(ImmutableArray<string> keys, string column)
    {
        for (int i = 0; i < keys.Length; i++)
        {
            if (string.Equals(keys[i], column, StringComparison.OrdinalIgnoreCase)) return i;
        }

        return -1;
    }

    private void ExpandWildcardMasks(TableSource? from, SqlQualifiedName? qualifier, ImmutableArray<bool>.Builder builder)
    {
        if (from == null) return;
        switch (from)
        {
            case JoinedTableSource joined:
                ExpandWildcardMasks(joined.Left, qualifier, builder);
                ExpandWildcardMasks(joined.Right, qualifier, builder);
                break;
            case NamedTableSource named:
                if (MatchesWildcardQualifier(qualifier, named.Name.NormalizedName, named.Alias?.Value))
                {
                    if (IsCte(named.Name))
                    {
                        string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(named.Name.Parts[0]);
                        if (_cteMasksStack.Count > 0 && _cteMasksStack.Peek().TryGetValue(cteKey, out var cteMasks))
                        {
                            builder.AddRange(cteMasks);
                        }
                        else
                        {
                            builder.Add(true);
                        }
                    }
                    else
                    {
                        var cols = ColumnsOf(named.Name.NormalizedName);
                        if (cols != null)
                        {
                            foreach (var col in cols)
                            {
                                builder.Add(_options.MaskedColumns.HasMask(named.Name.NormalizedName, col));
                            }
                        }
                        else
                        {
                            builder.Add(true);
                        }
                    }
                }
                break;
            case SubqueryTableSource subquery:
                string alias = subquery.Alias?.Value ?? "<subquery>";
                if (MatchesWildcardQualifier(qualifier, alias, subquery.Alias?.Value))
                {
                    var subMasks = ComputeSelectRootOutputColumnMasks(subquery.Subquery);
                    builder.AddRange(subMasks);
                }
                break;
            case LateralTableSource lateral:
                string latAlias = lateral.Alias?.Value ?? "<lateral>";
                if (MatchesWildcardQualifier(qualifier, latAlias, lateral.Alias?.Value))
                {
                    var latMasks = ComputeSelectRootOutputColumnMasks(lateral.Subquery);
                    builder.AddRange(latMasks);
                }
                break;
        }
    }

    private ImmutableArray<bool> ComputeSelectRootOutputColumnMasks(SelectStatement select)
    {
        if (select.With is null)
        {
            return ComputeRootOutputColumnMasks(select.Body);
        }

        _cteScopeStack.Push(new HashSet<string>(_cteScopeStack.Peek(), CteScopeComparer));
        _cteMasksStack.Push(new Dictionary<string, ImmutableArray<bool>>(_cteMasksStack.Peek(), CteScopeComparer));
        try
        {
            foreach (var cte in select.With.Ctes)
            {
                string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(cte.Name);
                _cteScopeStack.Peek().Add(cteKey);
                _cteMasksStack.Peek()[cteKey] = ComputeSelectRootOutputColumnMasks(cte.Query);
            }

            return ComputeRootOutputColumnMasks(select.Body);
        }
        finally
        {
            _cteMasksStack.Pop();
            _cteScopeStack.Pop();
        }
    }

    private void CheckOrderByAgainstBodyOutputAliases(QueryBody? body, OrderByClause orderBy)
    {
        var shape = ComputeBodyOutputMaskShape(body);
        if (!shape.AnyMasked) return;

        for (int i = 0; i < orderBy.Elements.Count; i++)
        {
            if (TryGetPositiveOrdinal(orderBy.Elements[i].Expression, out int ordinal))
            {
                bool isMaskedOrdinal = ordinal <= shape.Columns.Length
                    ? shape.Columns[ordinal - 1].IsMasked
                    : shape.HasUnknownWidth && shape.HasUnknownWidthMasked;
                if (isMaskedOrdinal)
                {
                    throw new MaskedColumnPredicateException($"Masked column at position {ordinal} must not be referenced in ORDER BY.");
                }
            }
        }

        var maskedAliases = ToMaskedColumnSet(shape);
        if (maskedAliases.Count == 0) return;

        var stack = _maskGuardStack ??= new Stack<SqlNode>(32);
        stack.Clear();
        for (int i = 0; i < orderBy.Elements.Count; i++)
        {
            stack.Push(orderBy.Elements[i].Expression);
        }

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is ColumnReference { Name.Parts.Count: 1 } colRef)
            {
                string colName = colRef.Name.SimpleName;
                if (maskedAliases.Contains(colName))
                {
                    throw new MaskedColumnPredicateException($"Masked column '{colName}' must not be referenced in ORDER BY.");
                }
            }

            PushChildren(current, stack);
        }
    }

    private static bool TryGetPositiveOrdinal(Expression expr, out int ordinal)
    {
        while (expr is ParenthesizedExpression paren)
        {
            expr = paren.Expression;
        }

        if (expr is LiteralExpression { Type: LiteralType.Integer, Value: { } value })
        {
            try
            {
                long raw = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                if (raw is >= 1 and <= int.MaxValue)
                {
                    ordinal = (int)raw;
                    return true;
                }
            }
            catch (OverflowException)
            {
            }
            catch (InvalidCastException)
            {
            }
        }

        ordinal = 0;
        return false;
    }
}
