namespace TrinoSqlEngine.Ast.Builder;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security;
using Antlr4.Runtime;
using Antlr4.Runtime.Tree;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Transforms an ANTLR4 ParseTree (from SqlBase.g4) into the strongly-typed immutable AST Intermediate Representation.
/// Applies fail-closed statement filtering, depth guards (Anti-DoS), and function/table policies.
/// </summary>
public sealed partial class SqlAstBuilder : SqlBaseBaseVisitor<SqlNode>
{
    private readonly AstBuilderOptions _options;
    private int _currentDepth;

    public SqlAstBuilder(AstBuilderOptions? options = null)
    {
        _options = options ?? new AstBuilderOptions();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ScopeGuard EnterScope()
    {
        if (++_currentDepth > _options.MaxAllowedAstDepth)
        {
            throw new SecurityException(
                $"SQL query exceeded the maximum allowable AST nesting depth of {_options.MaxAllowedAstDepth}.");
        }
        return new ScopeGuard(this);
    }

    private readonly ref struct ScopeGuard
    {
        private readonly SqlAstBuilder _builder;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ScopeGuard(SqlAstBuilder builder)
        {
            _builder = builder;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void Dispose()
        {
            _builder._currentDepth--;
        }
    }

    /// <summary>
    /// Builds a typed SqlStatement from a singleStatement ParseTree context.
    /// </summary>
    public SqlStatement BuildStatement(SqlBaseParser.SingleStatementContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        EnsureParseTreeDepthWithinLimit(context, 3_000);
        _currentDepth = 0;
        return (SqlStatement)Visit(context);
    }

    /// <summary>
    /// Builds a typed Expression from an expression ParseTree context.
    /// </summary>
    public Expression BuildExpression(SqlBaseParser.ExpressionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        _currentDepth = 0;
        return (Expression)Visit(context);
    }

    /// <summary>
    /// Builds a typed Expression from a standaloneExpression ParseTree context.
    /// </summary>
    public Expression BuildStandaloneExpression(SqlBaseParser.StandaloneExpressionContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        _currentDepth = 0;
        return (Expression)Visit(context.expression());
    }

    // The depth check walks the whole tree once per compile; the work stack is reused per thread instead of growing a new one each time.
    [ThreadStatic]
    private static Stack<(IParseTree Node, int Depth)>? _depthStack;

    private const int MaxRetainedDepthStack = 4096;

    private static void EnsureParseTreeDepthWithinLimit(IParseTree root, int maxDepth)
    {
        if (maxDepth <= 0) return;
        var stack = _depthStack ??= new Stack<(IParseTree Node, int Depth)>(256);
        stack.Clear();
        int peak = 0;
        try
        {
            stack.Push((root, 1));
            while (stack.Count > 0)
            {
                peak = Math.Max(peak, stack.Count);
                var (node, depth) = stack.Pop();
                if (depth > maxDepth)
                {
                    throw new SecurityException($"SQL parse tree depth exceeds the maximum allowed limit of {maxDepth}.");
                }

                for (int i = 0; i < node.ChildCount; i++)
                {
                    var child = node.GetChild(i);
                    if (child.ChildCount > 0)
                    {
                        stack.Push((child, depth + 1));
                    }
                }
            }
        }
        finally
        {
            stack.Clear();
            if (peak > MaxRetainedDepthStack)
            {
                _depthStack = null;
            }
        }
    }

    /// <summary>
    /// Wunsch 4: every grammar rule without an explicit visitor is rejected. The ANTLR default (visit all children and
    /// return the last result) silently dropped constructs such as ROLLUP, FILTER or window frames, or returned null.
    /// </summary>
    public override SqlNode VisitChildren(IRuleNode node)
    {
        string rule = node.RuleContext.GetType().Name;
        if (rule.EndsWith("Context", StringComparison.Ordinal))
        {
            rule = rule[..^"Context".Length];
        }

        throw Unsupported($"'{rule}'");
    }

    private static AstBuildException Unsupported(string construct) =>
        new($"SQL construct {construct} is not supported by the AST compiler.");


    public override SqlNode VisitSingleStatement(SqlBaseParser.SingleStatementContext context)
    {
        using var _ = EnterScope();
        var stmt = context.statement();
        if (stmt == null)
        {
            throw new AstBuildException("Statement context is empty.");
        }

        if (_options.EnforceReadOnlyQueries)
        {
            if (stmt is not SqlBaseParser.StatementDefaultContext)
            {
                throw new SecurityException($"RLS rewriter only allows read-only SELECT statements. Rejected: {stmt.GetType().Name}");
            }
        }
        else
        {
            if (stmt is not SqlBaseParser.StatementDefaultContext &&
                stmt is not SqlBaseParser.DeleteContext &&
                stmt is not SqlBaseParser.UpdateContext &&
                stmt is not SqlBaseParser.InsertIntoContext &&
                stmt is not SqlBaseParser.MergeContext)
            {
                throw new SecurityException($"Unsupported or unsafe statement type: {stmt.GetType().Name}");
            }
        }

        return Visit(stmt);
    }

    public override SqlNode VisitStatementDefault(SqlBaseParser.StatementDefaultContext context)
    {
        return Visit(context.rootQueryWithSession());
    }

    public override SqlNode VisitRootQueryWithSession(SqlBaseParser.RootQueryWithSessionContext context)
    {
        var properties = context.sessionProperty();
        if (properties != null && properties.Length > 0)
        {
            foreach (var property in properties)
            {
                string name = SqlIdentifierHelper.NormalizeQualifiedName(property.qualifiedName());
                if (_options.AllowedSessionProperties == null ||
                    !SqlFunctionPolicy.ContainsIgnoreCase(_options.AllowedSessionProperties, name))
                {
                    throw new SecurityException($"WITH SESSION property '{name}' is not permitted.");
                }
            }
        }

        return Visit(context.rootQuery());
    }

    public override SqlNode VisitRootQuery(SqlBaseParser.RootQueryContext context)
    {
        var functions = context.functionSpecification();
        if (functions != null && functions.Length > 0 && !_options.AllowInlineFunctionDefinitions)
        {
            throw new SecurityException("Inline function definitions (WITH FUNCTION) are not permitted.");
        }

        return Visit(context.query());
    }

    public override SqlNode VisitQuery(SqlBaseParser.QueryContext context)
    {
        using var _ = EnterScope();
        WithClause? withClause = null;
        if (context.with() != null)
        {
            bool isRecursive = context.with().RECURSIVE() != null;
            var ctes = new List<CommonTableExpression>();
            foreach (var namedQuery in context.with().namedQuery())
            {
                var name = ToSqlIdentifier(namedQuery.name);
                IReadOnlyList<SqlIdentifier>? colAliases = null;
                if (namedQuery.columnAliases()?.identifier() != null)
                {
                    colAliases = namedQuery.columnAliases().identifier().Select(ToSqlIdentifier).ToList();
                }

                var cteQuery = (SelectStatement)Visit(namedQuery.query());
                ctes.Add(new CommonTableExpression(name, colAliases, cteQuery));
            }
            withClause = new WithClause(isRecursive, ctes);
        }

        return BuildQueryNoWith(context.queryNoWith(), withClause);
    }

    /// <summary>ORDER BY of a query, a window (Wunsch 4: was dropped) or inside an aggregate.</summary>
    private OrderByClause BuildOrderBy(SqlBaseParser.OrderByContext context)
    {
        var sortItems = context.sortItem();
        var elements = new List<OrderByElement>(sortItems.Length);
        foreach (var item in sortItems)
        {
            var expr = (Expression)Visit(item.expression());
            var dir = item.ordering?.Type == SqlBaseLexer.DESC ? SortDirection.Descending : SortDirection.Ascending;
            var nullOrder = NullOrdering.Default;
            if (item.nullOrdering?.Type == SqlBaseLexer.FIRST) nullOrder = NullOrdering.First;
            else if (item.nullOrdering?.Type == SqlBaseLexer.LAST) nullOrder = NullOrdering.Last;

            elements.Add(new OrderByElement(expr, dir, nullOrder));
        }

        return new OrderByClause(elements);
    }

    /// <summary>
    /// Wunsch 4: ROWS/RANGE frames with UNBOUNDED, CURRENT ROW or a non-negative integer literal offset. GROUPS (no SQL
    /// Server/Oracle support) and row pattern recognition are rejected.
    /// </summary>
    private WindowFrame BuildWindowFrame(SqlBaseParser.WindowFrameContext frame)
    {
        if (frame.measureDefinition().Length > 0 || frame.frameExclusion() != null || frame.skipTo() != null ||
            frame.INITIAL() != null || frame.SEEK() != null || frame.rowPattern() != null ||
            frame.subsetDefinition().Length > 0 || frame.variableDefinition().Length > 0)
        {
            throw Unsupported("row pattern recognition / frame exclusion in windows");
        }

        var extent = frame.frameExtent();
        var type = extent.frameType.Type switch
        {
            SqlBaseLexer.ROWS => WindowFrameType.Rows,
            SqlBaseLexer.RANGE => WindowFrameType.Range,
            _ => throw Unsupported("GROUPS window frames", SqlConstructCatalog.GroupsWindowFrame, frame.Start)
        };

        return new WindowFrame(type, BuildFrameBound(extent.start), extent.end != null ? BuildFrameBound(extent.end) : null);
    }

    private FrameBound BuildFrameBound(SqlBaseParser.FrameBoundContext bound)
    {
        switch (bound)
        {
            case SqlBaseParser.UnboundedFrameContext u:
                return new FrameBound(u.boundType.Type == SqlBaseLexer.PRECEDING ? FrameBoundKind.UnboundedPreceding : FrameBoundKind.UnboundedFollowing);
            case SqlBaseParser.CurrentRowBoundContext:
                return new FrameBound(FrameBoundKind.CurrentRow);
            case SqlBaseParser.BoundedFrameContext b:
                if (Visit(b.expression()) is not LiteralExpression { Type: LiteralType.Integer, Value: long offset } || offset < 0)
                {
                    throw Unsupported("window frame offsets other than non-negative integer literals");
                }

                return new FrameBound(b.boundType.Type == SqlBaseLexer.PRECEDING ? FrameBoundKind.Preceding : FrameBoundKind.Following, offset);
            default:
                throw Unsupported("window frame bound");
        }
    }

    private SelectStatement BuildQueryNoWith(SqlBaseParser.QueryNoWithContext context, WithClause? withClause)
    {
        var body = (QueryBody)Visit(context.queryTerm());

        OrderByClause? orderBy = context.orderBy() != null ? BuildOrderBy(context.orderBy()) : null;

        PaginationClause? pagination = null;
        Expression? offset = null;
        Expression? limit = null;
        bool withTies = false;

        if (context.offset != null)
        {
            offset = ParseRowCount(context.offset);
        }

        if (context.limit != null)
        {
            if (context.limit.rowCount() != null)
            {
                limit = ParseRowCount(context.limit.rowCount());
            }
        }
        else if (context.FETCH() != null)
        {
            withTies = context.TIES() != null;
            if (context.fetchFirst != null)
            {
                limit = ParseRowCount(context.fetchFirst);
            }
            else
            {
                limit = new LiteralExpression(1L, LiteralType.Integer);
            }
        }

        if (offset != null || limit != null)
        {
            pagination = new PaginationClause(offset, limit, withTies);
        }

        return new SelectStatement(withClause, body, orderBy, pagination);
    }

    private static Expression ParseRowCount(SqlBaseParser.RowCountContext context)
    {
        if (context.INTEGER_VALUE() != null)
        {
            return new LiteralExpression(ParseIntegerLiteral(context.INTEGER_VALUE().GetText()), LiteralType.Integer);
        }
        return new ParameterReference("?");
    }

    /// <summary>
    /// Parses a Trino INTEGER_VALUE token: decimal, 0x hexadecimal, 0o octal or 0b binary digits with optional '_' separators
    /// and an optional leading minus. A malformed value or one outside the BIGINT range is a typed rejection, never a
    /// FormatException or OverflowException.
    /// </summary>
    internal static long ParseIntegerLiteral(string text) =>
        TryParseIntegerLiteral(text, out long value)
            ? value
            : throw new AstBuildException("Integer literal is malformed or outside the BIGINT range.");

    private static bool TryParseIntegerLiteral(string text, out long value)
    {
        value = 0;
        ReadOnlySpan<char> digits = text.AsSpan();
        bool negative = digits.Length > 0 && digits[0] == '-';
        if (negative)
        {
            digits = digits[1..];
        }

        int radix = 10;
        if (digits.Length > 2 && digits[0] == '0')
        {
            radix = char.ToUpperInvariant(digits[1]) switch { 'X' => 16, 'O' => 8, 'B' => 2, _ => 10 };
            if (radix != 10)
            {
                digits = digits[2..];
            }
        }

        ulong limit = negative ? (ulong)long.MaxValue + 1 : long.MaxValue;
        ulong magnitude = 0;
        bool any = false;
        foreach (char c in digits)
        {
            if (c == '_')
            {
                continue;
            }

            char u = char.ToUpperInvariant(c);
            int digit = u is >= '0' and <= '9' ? u - '0' : u is >= 'A' and <= 'F' ? u - 'A' + 10 : radix;
            if (digit >= radix || magnitude > (limit - (ulong)digit) / (ulong)radix)
            {
                return false;
            }

            magnitude = magnitude * (ulong)radix + (ulong)digit;
            any = true;
        }

        if (!any)
        {
            return false;
        }

        value = negative ? (long)(0UL - magnitude) : (long)magnitude;
        return true;
    }

    public override SqlNode VisitQueryTermDefault(SqlBaseParser.QueryTermDefaultContext context)
    {
        return Visit(context.queryPrimary());
    }

    public override SqlNode VisitSetOperation(SqlBaseParser.SetOperationContext context)
    {
        using var _ = EnterScope();
        // SQLE-02: CORRESPONDING changes the column matching; it is rejected instead of silently dropped.
        if (context.corresponding() != null) throw Unsupported("CORRESPONDING", SqlConstructCatalog.Corresponding, context.corresponding().Start);
        var left = (QueryBody)Visit(context.left);
        var right = (QueryBody)Visit(context.right);

        // #321: operands whose degree the AST knows must agree (a '*' is never expanded here; the provider error is classified instead).
        if (TryGetDegree(left, out int leftDegree) && TryGetDegree(right, out int rightDegree) && leftDegree != rightDegree)
        {
            throw new SetOperationDegreeMismatchException();
        }

        var op = SetOperator.Union;
        if (context.@operator.Type == SqlBaseLexer.INTERSECT) op = SetOperator.Intersect;
        else if (context.@operator.Type == SqlBaseLexer.EXCEPT) op = SetOperator.Except;

        bool distinct = context.setQuantifier()?.ALL() == null;
        return new SetOperationQuery(left, op, distinct, right);
    }

    private static bool TryGetDegree(QueryBody body, out int degree)
    {
        degree = 0;
        while (body is SetOperationQuery set)
        {
            body = set.Left;
        }

        if (body is not QuerySpecification spec)
        {
            return false;
        }

        foreach (var item in spec.Projections)
        {
            if (item is WildcardSelectItem)
            {
                return false;
            }
        }

        degree = spec.Projections.Count;
        return true;
    }

    public override SqlNode VisitQueryPrimaryDefault(SqlBaseParser.QueryPrimaryDefaultContext context)
    {
        return Visit(context.querySpecification());
    }

    public override SqlNode VisitTable(SqlBaseParser.TableContext context)
    {
        using var _ = EnterScope();
        return new TableQueryBody(ToSqlQualifiedName(context.qualifiedName()));
    }

    public override SqlNode VisitInlineTable(SqlBaseParser.InlineTableContext context)
    {
        using var _ = EnterScope();
        var exprs = context.expression();
        var rows = new List<RowValueExpression>(exprs.Length);
        foreach (var expr in exprs)
        {
            var visited = (Expression)Visit(expr);
            if (visited is RowValueExpression row)
            {
                rows.Add(row);
            }
            else
            {
                rows.Add(new RowValueExpression(new[] { visited }));
            }
        }
        return new ValuesQueryBody(rows);
    }

    /// <summary>
    /// A parenthesized query primary (KD-1). The AST has no query body that wraps a <see cref="SelectStatement"/> (with its own
    /// ORDER BY / LIMIT), and the generators do not parenthesize set-operation operands, so unwrapping it could change the
    /// precedence of the emitted statement. It is rejected with a typed exception instead of an unhandled cast failure.
    /// </summary>
    public override SqlNode VisitSubquery(SqlBaseParser.SubqueryContext context) =>
        throw Unsupported("parenthesized query primary", SqlConstructCatalog.ParenthesizedQuery, context.Start);

    public override SqlNode VisitQuerySpecification(SqlBaseParser.QuerySpecificationContext context)
    {
        using var _ = EnterScope();
        bool distinct = context.setQuantifier()?.DISTINCT() != null;

        var selectItems = context.selectItem();
        var projections = new List<SelectItem>(selectItems.Length);
        foreach (var item in selectItems)
        {
            projections.Add((SelectItem)Visit(item));
        }

        TableSource? fromSource = null;
        var relations = context.relation();
        if (relations != null && relations.Length > 0)
        {
            fromSource = (TableSource)Visit(relations[0]);
            for (int i = 1; i < relations.Length; i++)
            {
                var nextRel = (TableSource)Visit(relations[i]);
                fromSource = new JoinedTableSource(fromSource, JoinType.Cross, nextRel, null);
            }
        }

        Expression? where = context.where != null ? (Expression)Visit(context.where) : null;

        if (context.windowDefinition() is { Length: > 0 })
        {
            throw Unsupported("WINDOW (named window definitions)", SqlConstructCatalog.WindowClause, context.WINDOW()?.Symbol);
        }

        GroupByClause? groupBy = null;
        if (context.groupBy() is SqlBaseParser.GroupByAllContext)
        {
            groupBy = new GroupByClause([], IsAll: true);
        }
        else if (context.groupBy() is SqlBaseParser.GroupByElementsContext groupByElements)
        {
            bool groupByDistinct = groupByElements.setQuantifier()?.DISTINCT() != null;
            var groupingElements = groupByElements.groupingElement();
            var groupingExpressions = new List<Expression>();
            List<GroupingElement>? advanced = null;
            foreach (var ge in groupingElements)
            {
                // Wunsch 4: ROLLUP/CUBE/GROUPING SETS used to fall through and remove the whole GROUP BY.
                switch (ge)
                {
                    case SqlBaseParser.SingleGroupingSetContext sgs:
                        groupingExpressions.AddRange(BuildGroupingSet(sgs.groupingSet()));
                        break;
                    case SqlBaseParser.RollupContext rollup:
                        (advanced ??= []).Add(new GroupingElement(GroupingElementKind.Rollup, rollup.groupingSet().Select(BuildGroupingSet).ToList()));
                        break;
                    case SqlBaseParser.CubeContext cube:
                        (advanced ??= []).Add(new GroupingElement(GroupingElementKind.Cube, cube.groupingSet().Select(BuildGroupingSet).ToList()));
                        break;
                    case SqlBaseParser.MultipleGroupingSetsContext sets:
                        (advanced ??= []).Add(new GroupingElement(GroupingElementKind.GroupingSets, sets.groupingSet().Select(BuildGroupingSet).ToList()));
                        break;
                    default:
                        throw Unsupported($"GROUP BY {ge.GetChild(0).GetText().ToUpperInvariant()}");
                }
            }
            groupBy = new GroupByClause(groupingExpressions, advanced, groupByDistinct);
        }

        Expression? having = context.having != null ? (Expression)Visit(context.having) : null;

        return new QuerySpecification(distinct, projections, fromSource, where, groupBy, having);
    }

    public override SqlNode VisitSelectSingle(SqlBaseParser.SelectSingleContext context)
    {
        using var _ = EnterScope();
        var expr = (Expression)Visit(context.expression());
        SqlIdentifier? alias = context.identifier() != null ? ToSqlIdentifier(context.identifier()) : null;
        return new ColumnSelectItem(expr, alias);
    }

    public override SqlNode VisitSelectAll(SqlBaseParser.SelectAllContext context)
    {
        using var _ = EnterScope();
        SqlQualifiedName? qualifier = null;
        if (context.primaryExpression() != null)
        {
            // SQLE-14: a base that is not a column reference, and an AS (aliases) list, would be dropped silently: rejected.
            if (context.columnAliases() != null) throw Unsupported("expression.* AS (aliases)");
            var expr = (Expression)Visit(context.primaryExpression());
            qualifier = expr is ColumnReference colRef ? colRef.Name : throw Unsupported("expression.* with a base that is not a column reference");
        }
        return new WildcardSelectItem(qualifier);
    }

    public override SqlNode VisitRelationDefault(SqlBaseParser.RelationDefaultContext context)
    {
        return Visit(context.sampledRelation());
    }

    public override SqlNode VisitSampledRelation(SqlBaseParser.SampledRelationContext context)
    {
        using var _ = EnterScope();

        if (context.TABLESAMPLE() != null)
        {
            throw Unsupported("TABLESAMPLE", SqlConstructCatalog.TableSample, context.TABLESAMPLE().Symbol);
        }

        var pivotCtx = context.pivot();
        if (pivotCtx != null)
        {
            if (pivotCtx.PIVOT() != null)
            {
                throw Unsupported("PIVOT", SqlConstructCatalog.Pivot, pivotCtx.PIVOT().Symbol);
            }

            var patternCtx = pivotCtx.patternRecognition();
            if (patternCtx != null)
            {
                if (patternCtx.MATCH_RECOGNIZE() != null)
                {
                    throw Unsupported("MATCH_RECOGNIZE", SqlConstructCatalog.MatchRecognize, patternCtx.MATCH_RECOGNIZE().Symbol);
                }

                return Visit(patternCtx.aliasedRelation());
            }
        }

        return VisitChildren(context);
    }

    public override SqlNode VisitAliasedRelation(SqlBaseParser.AliasedRelationContext context)
    {
        using var _ = EnterScope();
        var primary = context.relationPrimary();
        var source = (TableSource)Visit(primary);

        SqlIdentifier? alias = context.identifier() != null ? ToSqlIdentifier(context.identifier()) : null;
        IReadOnlyList<SqlIdentifier>? colAliases = null;
        if (context.columnAliases()?.identifier() != null)
        {
            colAliases = context.columnAliases().identifier().Select(ToSqlIdentifier).ToList();
        }

        // SQLE-04: a column alias list on a plain table reference would rename columns; it is rejected instead of dropped.
        if (source is NamedTableSource && colAliases is not null) throw Unsupported("column aliases on a table reference");

        if (alias != null)
        {
            source = source switch
            {
                NamedTableSource n => n with { Alias = alias },
                SubqueryTableSource s => s with { Alias = alias, ColumnAliases = colAliases ?? s.ColumnAliases },
                LateralTableSource l => l with { Alias = alias, ColumnAliases = colAliases ?? l.ColumnAliases },
                _ => source
            };
        }

        return source;
    }

    public override SqlNode VisitTableName(SqlBaseParser.TableNameContext context)
    {
        using var _ = EnterScope();
        if (context.queryPeriod() != null && _options.RejectTimeTravelQueries)
        {
            throw new SecurityException("Time-travel queries (FOR TIMESTAMP/VERSION AS OF) are not permitted.");
        }

        var qualifiedName = ToSqlQualifiedName(context.qualifiedName());
        return new NamedTableSource(qualifiedName, null);
    }

    public override SqlNode VisitSubqueryRelation(SqlBaseParser.SubqueryRelationContext context)
    {
        using var _ = EnterScope();
        var subquery = (SelectStatement)Visit(context.query());
        return new SubqueryTableSource(subquery, new SqlIdentifier("subquery"), null);
    }

    public override SqlNode VisitLateral(SqlBaseParser.LateralContext context)
    {
        using var _ = EnterScope();
        var subquery = (SelectStatement)Visit(context.query());
        return new LateralTableSource(subquery, new SqlIdentifier("lateral_table"), null);
    }

    public override SqlNode VisitParenthesizedRelation(SqlBaseParser.ParenthesizedRelationContext context)
    {
        return Visit(context.relation());
    }

    public override SqlNode VisitTableFunctionInvocation(SqlBaseParser.TableFunctionInvocationContext context)
    {
        using var _ = EnterScope();
        string name = SqlIdentifierHelper.NormalizeQualifiedName(context.tableFunctionCall().qualifiedName());
        if (_options.AllowedTableFunctions == null ||
            !SqlFunctionPolicy.ContainsIgnoreCase(_options.AllowedTableFunctions, name))
        {
            throw new SecurityException($"Table function '{name}' is not permitted.");
        }
        throw new NotSupportedException($"Table function '{name}' is allowed by policy but direct AST representation is restricted.");
    }

    public override SqlNode VisitJoinRelation(SqlBaseParser.JoinRelationContext context)
    {
        using var _ = EnterScope();
        var left = (TableSource)Visit(context.left);
        var right = (TableSource)Visit((IParseTree?)context.rightRelation ?? context.right);

        JoinType type;
        if (context.CROSS() != null)
        {
            type = JoinType.Cross;
        }
        else if (context.NATURAL() != null)
        {
            type = JoinType.Natural;
        }
        else if (context.joinType()?.LEFT() != null)
        {
            type = JoinType.LeftOuter;
        }
        else if (context.joinType()?.RIGHT() != null)
        {
            type = JoinType.RightOuter;
        }
        else if (context.joinType()?.FULL() != null)
        {
            type = JoinType.FullOuter;
        }
        else
        {
            type = JoinType.Inner;
        }

        JoinCondition? condition = null;
        if (context.joinCriteria() != null)
        {
            if (context.joinCriteria().ON() != null)
            {
                var pred = (Expression)Visit(context.joinCriteria().booleanExpression());
                condition = new OnJoinCondition(pred);
            }
            else if (context.joinCriteria().USING() != null)
            {
                var cols = context.joinCriteria().identifier().Select(ToSqlIdentifier).ToList();
                condition = new UsingJoinCondition(cols);
            }
        }

        return new JoinedTableSource(left, type, right, condition);
    }

    public override SqlNode VisitDelete(SqlBaseParser.DeleteContext context)
    {
        using var _ = EnterScope();
        RejectBranch(context.branch);
        var target = new NamedTableSource(ToSqlQualifiedName(context.qualifiedName()), null);
        Expression? where = context.booleanExpression() != null ? (Expression)Visit(context.booleanExpression()) : null;
        return new DeleteStatement(target, where);
    }

    /// <summary>The table branch suffix (<c>t@branch</c>) has no governed meaning: it is rejected, never silently dropped.</summary>
    private void RejectBranch(SqlBaseParser.IdentifierContext? branch)
    {
        if (branch != null)
        {
            throw Unsupported("a table branch (table@branch)", SqlConstructCatalog.TableBranch, branch.Start);
        }
    }

    public override SqlNode VisitMerge(SqlBaseParser.MergeContext context)
    {
        using var _ = EnterScope();
        RejectBranch(context.branch);
        var alias = context.alias != null ? ToSqlIdentifier(context.alias) : null;
        var target = new NamedTableSource(ToSqlQualifiedName(context.qualifiedName()), alias);
        var source = (TableSource)Visit(context.relation());
        var on = (Expression)Visit(context.expression());
        var clauses = new List<MergeClause>();
        foreach (var mergeCase in context.mergeCase())
        {
            clauses.Add((MergeClause)Visit(mergeCase));
        }

        return new MergeStatement(target, source, on, clauses);
    }

    public override SqlNode VisitMergeUpdate(SqlBaseParser.MergeUpdateContext context)
    {
        using var _ = EnterScope();
        var condition = context.condition != null ? (Expression)Visit(context.condition) : null;
        var assignments = new List<UpdateAssignment>();
        for (int i = 0; i < context._targets.Count; i++)
        {
            assignments.Add(new UpdateAssignment(ToSqlIdentifier(context._targets[i]), (Expression)Visit(context._values[i])));
        }

        return new MergeUpdateClause(condition, assignments);
    }

    public override SqlNode VisitMergeDelete(SqlBaseParser.MergeDeleteContext context)
    {
        using var _ = EnterScope();
        var condition = context.condition != null ? (Expression)Visit(context.condition) : null;
        return new MergeDeleteClause(condition);
    }

    public override SqlNode VisitMergeInsert(SqlBaseParser.MergeInsertContext context)
    {
        using var _ = EnterScope();
        var condition = context.condition != null ? (Expression)Visit(context.condition) : null;
        IReadOnlyList<SqlIdentifier>? columns = context._targets.Count > 0 ? context._targets.Select(ToSqlIdentifier).ToList() : null;
        var values = context._values.Select(v => (Expression)Visit(v)).ToList();
        return new MergeInsertClause(condition, columns, values);
    }

    public override SqlNode VisitUpdate(SqlBaseParser.UpdateContext context)
    {
        using var _ = EnterScope();
        RejectBranch(context.branch);
        var target = new NamedTableSource(ToSqlQualifiedName(context.qualifiedName()), null);
        var assignments = new List<UpdateAssignment>();
        foreach (var ua in context.updateAssignment())
        {
            var col = ToSqlIdentifier(ua.identifier());
            var val = (Expression)Visit(ua.expression());
            assignments.Add(new UpdateAssignment(col, val));
        }
        Expression? where = context.where != null ? (Expression)Visit(context.where) : null;
        return new UpdateStatement(target, assignments, where);
    }

    public override SqlNode VisitInsertInto(SqlBaseParser.InsertIntoContext context)
    {
        using var _ = EnterScope();
        RejectBranch(context.branch);
        var target = new NamedTableSource(ToSqlQualifiedName(context.qualifiedName()), null);
        IReadOnlyList<SqlIdentifier>? cols = null;
        if (context.columnAliases()?.identifier() != null)
        {
            cols = context.columnAliases().identifier().Select(ToSqlIdentifier).ToList();
        }

        var rootSelect = (SelectStatement)Visit(context.rootQuery());
        if (rootSelect.With != null || rootSelect.OrderBy != null || rootSelect.Pagination != null)
        {
            // Dropping WITH, ORDER BY or LIMIT of the source would silently change which rows are written.
            throw Unsupported("WITH, ORDER BY or LIMIT on an INSERT source");
        }

        return new InsertStatement(target, cols, rootSelect.Body);
    }

    // Expressions
    public override SqlNode VisitExpression(SqlBaseParser.ExpressionContext context) => Visit(context.booleanExpression());

    public override SqlNode VisitLogicalNot(SqlBaseParser.LogicalNotContext context)
    {
        using var _ = EnterScope();
        var operand = (Expression)Visit(context.booleanExpression());
        return new UnaryExpression(UnaryOperator.Not, operand);
    }

    public override SqlNode VisitAnd(SqlBaseParser.AndContext context) => VisitAndChain(context);

    public override SqlNode VisitOr(SqlBaseParser.OrContext context) => VisitOrChain(context);

    public override SqlNode VisitPredicated(SqlBaseParser.PredicatedContext context)
    {
        var left = (Expression)Visit(context.valueExpression());
        var predicate = context.predicate();
        if (predicate == null) return left;

        switch (predicate)
        {
            case SqlBaseParser.ComparisonContext comp:
                {
                    var right = (Expression)Visit(comp.right);
                    var op = MapComparisonOperator(comp.comparisonOperator());
                    return new BinaryExpression(left, op, right);
                }
            case SqlBaseParser.QuantifiedComparisonContext qc:
                {
                    var subquery = (SelectStatement)Visit(qc.query());
                    var op = MapComparisonOperator(qc.comparisonOperator());
                    var quant = ComparisonQuantifier.Any;
                    if (qc.comparisonQuantifier().ALL() != null) quant = ComparisonQuantifier.All;
                    else if (qc.comparisonQuantifier().SOME() != null) quant = ComparisonQuantifier.Some;
                    return new QuantifiedComparisonExpression(left, op, quant, subquery);
                }
            case SqlBaseParser.BetweenContext bet:
                {
                    var lower = (Expression)Visit(bet.lower);
                    var upper = (Expression)Visit(bet.upper);
                    bool isNot = bet.NOT() != null;
                    return new BetweenExpression(left, lower, upper, isNot);
                }
            case SqlBaseParser.InListContext inList:
                {
                    var items = inList.expression().Select(e => (Expression)Visit(e)).ToList();
                    bool isNot = inList.NOT() != null;
                    if (items.Count == 0)
                    {
                        // x IN is FALSE and x NOT IN is TRUE. The operand stays in the tree, so the security visitor still checks it:
                        // "x IS NULL AND x IS NOT NULL" is exactly FALSE and "x IS NULL OR x IS NOT NULL" exactly TRUE (never unknown). A constant
                        // such as "x IS NULL AND FALSE" would be folded by the simplifier before the visitor ran and drop the operand.
                        return new BinaryExpression(
                            new UnaryExpression(UnaryOperator.IsNull, left),
                            isNot ? BinaryOperator.Or : BinaryOperator.And,
                            new UnaryExpression(UnaryOperator.IsNotNull, left));
                    }

                    return new InListExpression(left, items, isNot);
                }
            case SqlBaseParser.InSubqueryContext inSub:
                {
                    var subquery = (SelectStatement)Visit(inSub.query());
                    bool isNot = inSub.NOT() != null;
                    return new InSubqueryExpression(left, subquery, isNot);
                }
            case SqlBaseParser.LikeContext like:
                {
                    var pattern = (Expression)Visit(like.pattern);
                    Expression? escape = like.escape != null ? (Expression)Visit(like.escape) : null;
                    bool isNot = like.NOT() != null;
                    return new LikeExpression(left, pattern, escape, isNot);
                }
            case SqlBaseParser.NullPredicateContext nullPred:
                {
                    bool isNot = nullPred.NOT() != null;
                    return new UnaryExpression(isNot ? UnaryOperator.IsNotNull : UnaryOperator.IsNull, left);
                }
            case SqlBaseParser.DistinctFromContext dist:
                {
                    var right = (Expression)Visit(dist.right);
                    bool isNot = dist.NOT() != null;
                    return new IsDistinctFromExpression(left, right, isNot);
                }
            case SqlBaseParser.BooleanTestContext bt:
                {
                    // SQLE-12: IS [NOT] TRUE|FALSE is a total (never NULL) test. CASE WHEN treats NULL as not matched, which gives the
                    // three-valued semantics on every dialect without comparing a predicate with a boolean literal.
                    bool truth = bt.truthValue.Type == SqlBaseLexer.TRUE;
                    bool isNot = bt.NOT() != null;
                    Expression condition = truth ? left : new UnaryExpression(UnaryOperator.Not, left);
                    var whenTrue = new LiteralExpression(isNot ? 0L : 1L, LiteralType.Integer);
                    var whenOther = new LiteralExpression(isNot ? 1L : 0L, LiteralType.Integer);
                    return new BinaryExpression(
                        new CaseExpression(null, new[] { new WhenClause(condition, whenTrue) }, whenOther),
                        BinaryOperator.Equal,
                        new LiteralExpression(1L, LiteralType.Integer));
                }
            default:
                throw new AstBuildException($"Unsupported predicate type: {predicate.GetType().Name}");
        }
    }

    private static BinaryOperator MapComparisonOperator(SqlBaseParser.ComparisonOperatorContext comp)
    {
        if (comp.EQ() != null) return BinaryOperator.Equal;
        if (comp.NEQ() != null) return BinaryOperator.NotEqual;
        if (comp.LT() != null) return BinaryOperator.LessThan;
        if (comp.LTE() != null) return BinaryOperator.LessThanOrEqual;
        if (comp.GT() != null) return BinaryOperator.GreaterThan;
        if (comp.GTE() != null) return BinaryOperator.GreaterThanOrEqual;
        throw new AstBuildException($"Unknown comparison operator: {comp.GetText()}");
    }

    public override SqlNode VisitValueExpressionDefault(SqlBaseParser.ValueExpressionDefaultContext context)
    {
        return Visit(context.primaryExpression());
    }

    public override SqlNode VisitArithmeticUnary(SqlBaseParser.ArithmeticUnaryContext context)
    {
        using var _ = EnterScope();
        var operand = (Expression)Visit(context.valueExpression());
        // SQLE-01: unary plus is the identity; an unknown operator never maps to another semantics (it used to become NOT).
        return context.@operator.Type switch
        {
            SqlBaseLexer.MINUS => new UnaryExpression(UnaryOperator.Negate, operand),
            SqlBaseLexer.PLUS => operand,
            _ => throw Unsupported("arithmetic unary operator")
        };
    }

    public override SqlNode VisitArithmeticBinary(SqlBaseParser.ArithmeticBinaryContext context) => VisitArithmeticChain(context);

    /// <summary>Virtual filters (phase 7b): <c>x ± INTERVAL 'n' unit</c> and <c>INTERVAL 'n' unit + x</c> become date_add.</summary>
    private static DateFunctionExpression BuildIntervalArithmetic(Expression left, BinaryOperator op, Expression right)
    {
        if (op == BinaryOperator.Add && left is IntervalLiteralExpression leading && right is not IntervalLiteralExpression)
        {
            return new DateFunctionExpression(DateFunctionKind.Add, ParseDateUnit(leading.Field, "INTERVAL"), ParseIntervalAmount(leading), right);
        }

        if (op is BinaryOperator.Add or BinaryOperator.Subtract && right is IntervalLiteralExpression interval && left is not IntervalLiteralExpression)
        {
            long amount = ParseIntervalAmount(interval);
            return new DateFunctionExpression(DateFunctionKind.Add, ParseDateUnit(interval.Field, "INTERVAL"), op == BinaryOperator.Subtract ? -amount : amount, left);
        }

        throw Unsupported("INTERVAL arithmetic other than 'x + INTERVAL', 'x - INTERVAL' or 'INTERVAL + x'");
    }

    private static long ParseIntervalAmount(IntervalLiteralExpression interval) =>
        BoundDateAmount(long.TryParse(interval.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) ? parsed : long.MaxValue, "INTERVAL");

    /// <summary>
    /// SQLE-06: the amount of a date addition is later multiplied (year*12, week*7) by the generators; it is bounded here so that no
    /// multiplication can wrap to a small, valid amount (Trino raises an overflow error instead).
    /// </summary>
    private const long MaxDateAmount = int.MaxValue;

    private static long BoundDateAmount(long amount, string function) =>
        amount is >= -MaxDateAmount and <= MaxDateAmount
            ? amount
            : throw Unsupported($"{function} amount outside +/-{MaxDateAmount}");

    private static DateUnit ParseDateUnit(string unit, string function) => unit.ToLowerInvariant() switch
    {
        "second" => DateUnit.Second,
        "minute" => DateUnit.Minute,
        "hour" => DateUnit.Hour,
        "day" => DateUnit.Day,
        "week" => DateUnit.Week,
        "month" => DateUnit.Month,
        "year" => DateUnit.Year,
        // #333: quarter is accepted for date_trunc and date_add (each dialect emits it as three months or a native quarter unit); INTERVAL keeps rejecting it.
        "quarter" when function is "date_trunc" or "date_add" => DateUnit.Quarter,
        _ => throw Unsupported($"{function} unit '{unit}' (expected second, minute, hour, day, week, month or year)")
    };

    /// <summary>
    /// Virtual filters (phase 7b): Trino date functions as dialect-neutral nodes. The unit must be a string literal and the
    /// amount of date_add an integer literal, so the translation never depends on data. date_diff is not translated
    /// (SQL Server's DATEDIFF counts boundaries, Trino counts whole units) and is rejected.
    /// </summary>
    private Expression? TryBuildDateFunction(string name, SqlBaseParser.FunctionCallContext context, IReadOnlyList<Expression> args)
    {
        string function = name.ToLowerInvariant();
        if (function is not ("date_add" or "date_trunc" or "now" or "date_diff" or "date_part"
            or "year" or "quarter" or "month" or "day" or "hour" or "minute" or "second"))
        {
            return null;
        }

        if (context.setQuantifier() != null || context.over() != null || context.filter() != null || context.orderBy() != null ||
            context.ASTERISK() != null || context.argument().Any(a => a is SqlBaseParser.NamedArgumentContext))
        {
            throw Unsupported($"{function} with DISTINCT, OVER, FILTER, ORDER BY or named arguments");
        }

        switch (function)
        {
            case "year" or "quarter" or "month" or "day" or "hour" or "minute" or "second":
                // GAP-013: the part function is EXTRACT(<function> FROM x); the field is the closed function name, never client text.
                if (args.Count != 1) throw Unsupported($"{function} without exactly one argument");
                return new ExtractExpression(TrinoSqlEngine.Ast.SqlSafeTokens.EnsureExtractField(function), args[0]);
            case "date_part":
                if (args.Count != 2) throw Unsupported("date_part without exactly (field, value)");
                if (args[0] is not LiteralExpression { Type: LiteralType.String, Value: string field })
                {
                    throw Unsupported("date_part field that is not a string literal");
                }

                return new ExtractExpression(TrinoSqlEngine.Ast.SqlSafeTokens.EnsureExtractField(field), args[1]);
            case "date_diff":
                throw Unsupported("date_diff (its meaning differs between Trino and SQL Server)");
            case "now":
                if (args.Count != 0) throw Unsupported("now with arguments");
                return new CurrentDateTimeExpression(CurrentDateTimeKind.CurrentTimestamp);
            case "date_trunc":
                if (args.Count != 2) throw Unsupported("date_trunc without exactly (unit, value)");
                return new DateFunctionExpression(DateFunctionKind.Trunc, DateUnitArgument(args[0], function), 0, args[1]);
            default:
                if (args.Count != 3) throw Unsupported("date_add without exactly (unit, amount, value)");
                return new DateFunctionExpression(DateFunctionKind.Add, DateUnitArgument(args[0], function), IntegerArgument(args[1], function), args[2]);
        }
    }

    private static DateUnit DateUnitArgument(Expression argument, string function) =>
        argument is LiteralExpression { Type: LiteralType.String, Value: string unit }
            ? ParseDateUnit(unit, function)
            : throw Unsupported($"{function} unit that is not a string literal");

    private static long IntegerArgument(Expression argument, string function) => argument switch
    {
        LiteralExpression { Type: LiteralType.Integer, Value: long value } => BoundDateAmount(value, function),
        UnaryExpression { Operator: UnaryOperator.Negate, Operand: LiteralExpression { Type: LiteralType.Integer, Value: long value } } => -BoundDateAmount(value, function),
        _ => throw Unsupported($"{function} amount that is not an integer literal")
    };

    public override SqlNode VisitConcatenation(SqlBaseParser.ConcatenationContext context) => VisitConcatenationChain(context);

    public override SqlNode VisitColumnReference(SqlBaseParser.ColumnReferenceContext context)
    {
        var id = ToSqlIdentifier(context.identifier());
        if (!id.IsQuoted && id.Value.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
        {
            string paramName = id.Value["__param_".Length..];
            return new ParameterReference(paramName, PositionalIndex: null, IsSynthetic: true);
        }
        return new ColumnReference(new SqlQualifiedName(new[] { id }));
    }

    public override SqlNode VisitDereference(SqlBaseParser.DereferenceContext context)
    {
        using var _ = EnterScope();

        // Fast path for the common "alias.column": build the two-part name directly instead of a one-part ColumnReference that is
        // immediately copied into a longer list (same node as the generic path below).
        if (context.baseExpression is SqlBaseParser.ColumnReferenceContext columnBase)
        {
            var baseId = ToSqlIdentifier(columnBase.identifier());
            if (baseId.IsQuoted || !baseId.Value.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
            {
                return new ColumnReference(new SqlQualifiedName(new[] { baseId, ToSqlIdentifier(context.fieldName) }));
            }
        }

        var baseExpr = (Expression)Visit(context.baseExpression);
        var field = ToSqlIdentifier(context.fieldName);

        if (baseExpr is ColumnReference colRef)
        {
            var parts = new List<SqlIdentifier>(colRef.Name.Parts.Count + 1);
            parts.AddRange(colRef.Name.Parts);
            parts.Add(field);
            return new ColumnReference(new SqlQualifiedName(parts));
        }

        // Field access on a non-column expression (literal, function call, row value) has no AST node. Fail closed: turning the
        // base node into an identifier would carry its text (for example a string literal) into the emitted SQL.
        throw new AstBuildException("Field access is supported on column references only.");
    }

    public override SqlNode VisitParameter(SqlBaseParser.ParameterContext context)
    {
        return new ParameterReference("?");
    }

    public override SqlNode VisitLiterals(SqlBaseParser.LiteralsContext context)
    {
        var lit = context.literal();
        switch (lit)
        {
            case SqlBaseParser.NumericLiteralContext num:
                {
                    string text = SingleTokenText(num);
                    if (num.number() is SqlBaseParser.IntegerLiteralContext)
                    {
                        if (TryParseIntegerLiteral(text, out long intVal))
                        {
                            return new LiteralExpression(intVal, LiteralType.Integer);
                        }

                        // A decimal digit string beyond BIGINT stays a decimal literal; a radix-prefixed one has no decimal form.
                        if (text.TrimStart('-').Length > 1 && char.IsAsciiLetter(text.TrimStart('-')[1]))
                        {
                            throw new AstBuildException("Integer literal is malformed or outside the BIGINT range.");
                        }
                    }

                    text = text.Replace("_", string.Empty, StringComparison.Ordinal);
                    if (decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out decimal decVal))
                    {
                        return new LiteralExpression(decVal, LiteralType.Decimal);
                    }
                    // #343: no bound decimal can represent the value (out of range, infinity). Fail closed with a fixed message;
                    // the literal text is never echoed and never reaches the generator, where the conversion would overflow.
                    throw new AstBuildException("Numeric literal is outside the supported decimal range.");
                }
            case SqlBaseParser.StringLiteralContext str:
                {
                    string unquoted = SqlIdentifierHelper.UnquoteStringLiteral(SingleTokenText(str));
                    return new LiteralExpression(unquoted, LiteralType.String);
                }
            case SqlBaseParser.BooleanLiteralContext boolLit:
                {
                    bool val = boolLit.booleanValue().TRUE() != null;
                    return new LiteralExpression(val, LiteralType.Boolean);
                }
            case SqlBaseParser.NullLiteralContext:
                return new LiteralExpression(null, LiteralType.Null);
            case SqlBaseParser.TypeConstructorContext typed:
                return BuildTypedLiteral(typed);
            case SqlBaseParser.IntervalLiteralContext interval:
                return BuildIntervalLiteral(interval.interval());
            default:
                // Wunsch 4: typed literals (DATE '…', INTERVAL …), binary and unicode literals are not plain strings.
                throw Unsupported($"literal '{lit.GetType().Name.Replace("Context", string.Empty, StringComparison.Ordinal)}'");
        }
    }

    private void EnsureFunctionAllowed(string name, ParserRuleContext at)
    {
        if (_options.EnforceFunctionPolicy &&
            (_options.AllowedFunctions is null ||
             !SqlFunctionPolicy.IsFunctionAllowed(name, _options.AllowedFunctions, _options.AdditionalDeniedFunctions)))
        {
            if (_options.ExposeRejectionDetails)
            {
                throw new Security.FunctionNotPermittedException(name.ToLowerInvariant(), at.Start?.Line, at.Start is null ? null : at.Start.Column + 1);
            }

            throw new SecurityException($"Function '{name}' is not permitted by the SQL function policy.");
        }
    }

    // Wunsch 4: SQL special forms (no visitor before: ArgumentNullException → 500). They follow the function policy
    // under their usual function names.

    public override SqlNode VisitCurrentDate(SqlBaseParser.CurrentDateContext context) => CurrentDateTime(context, "current_date", null, CurrentDateTimeKind.CurrentDate);

    public override SqlNode VisitCurrentTime(SqlBaseParser.CurrentTimeContext context) => CurrentDateTime(context, "current_time", context.precision, CurrentDateTimeKind.CurrentTime);

    public override SqlNode VisitCurrentTimestamp(SqlBaseParser.CurrentTimestampContext context) => CurrentDateTime(context, "current_timestamp", context.precision, CurrentDateTimeKind.CurrentTimestamp);

    public override SqlNode VisitLocalTime(SqlBaseParser.LocalTimeContext context) => CurrentDateTime(context, "localtime", context.precision, CurrentDateTimeKind.LocalTime);

    public override SqlNode VisitLocalTimestamp(SqlBaseParser.LocalTimestampContext context) => CurrentDateTime(context, "localtimestamp", context.precision, CurrentDateTimeKind.LocalTimestamp);

    private CurrentDateTimeExpression CurrentDateTime(ParserRuleContext context, string name, IToken? precision, CurrentDateTimeKind kind)
    {
        EnsureFunctionAllowed(name, context);
        if (precision != null)
        {
            throw Unsupported($"{name}(precision)");
        }

        return new CurrentDateTimeExpression(kind);
    }

    public override SqlNode VisitSubstring(SqlBaseParser.SubstringContext context)
    {
        using var _ = EnterScope();
        EnsureFunctionAllowed("substring", context);
        var parts = context.valueExpression();
        return new SubstringExpression(
            (Expression)Visit(parts[0]),
            (Expression)Visit(parts[1]),
            parts.Length > 2 ? (Expression)Visit(parts[2]) : null);
    }

    public override SqlNode VisitTrim(SqlBaseParser.TrimContext context)
    {
        using var _ = EnterScope();
        EnsureFunctionAllowed("trim", context);
        var spec = context.trimsSpecification() switch
        {
            null => TrimSpecification.Both,
            var s when s.LEADING() != null => TrimSpecification.Leading,
            var s when s.TRAILING() != null => TrimSpecification.Trailing,
            _ => TrimSpecification.Both
        };
        var chars = context.trimChar != null ? (Expression)Visit(context.trimChar) : null;
        return new TrimExpression(spec, (Expression)Visit(context.trimSource), chars);
    }

    public override SqlNode VisitPosition(SqlBaseParser.PositionContext context)
    {
        using var _ = EnterScope();
        EnsureFunctionAllowed("position", context);
        var parts = context.valueExpression();
        return new PositionExpression((Expression)Visit(parts[0]), (Expression)Visit(parts[1]));
    }

    private IReadOnlyList<Expression> BuildGroupingSet(SqlBaseParser.GroupingSetContext set) =>
        set.expression().Select(e => (Expression)Visit(e)).ToList();

    /// <summary>Wunsch 4: <c>GROUPING(col, …)</c> (was: no visitor, ArgumentNullException → 500).</summary>
    public override SqlNode VisitGroupingOperation(SqlBaseParser.GroupingOperationContext context)
    {
        var columns = context.qualifiedName().Select(q => new ColumnReference(ToSqlQualifiedName(q))).ToList();
        if (columns.Count == 0)
        {
            throw Unsupported("GROUPING() without columns");
        }

        return new GroupingOperationExpression(columns);
    }

    private static readonly System.Text.RegularExpressions.Regex DateValue = new(@"^\d{4}-\d{2}-\d{2}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    private static readonly System.Text.RegularExpressions.Regex TimeValue = new(@"^\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    private static readonly System.Text.RegularExpressions.Regex TimestampValue = new(@"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Wunsch 4: DATE/TIME/TIMESTAMP literals (was: turned into a string literal containing the keyword).</summary>
    private static TypedLiteralExpression BuildTypedLiteral(SqlBaseParser.TypeConstructorContext typed)
    {
        if (typed.@string() is not SqlBaseParser.BasicStringLiteralContext str || typed.identifier() == null)
        {
            throw Unsupported("typed literal");
        }

        string type = typed.identifier().GetText().ToUpperInvariant();
        string value = SqlIdentifierHelper.UnquoteStringLiteral(str.GetText());
        var (kind, pattern) = type switch
        {
            "DATE" => (TypedLiteralKind.Date, DateValue),
            "TIME" => (TypedLiteralKind.Time, TimeValue),
            "TIMESTAMP" => (TypedLiteralKind.Timestamp, TimestampValue),
            _ => throw Unsupported($"{type} literal")
        };

        if (!pattern.IsMatch(value) || !IsValidTypedLiteralValue(kind, value))
        {
            // the submitted text is not echoed.
            throw Unsupported($"{type} literal (expected ISO format without time zone)");
        }

        return new TypedLiteralExpression(kind, value);
    }

    /// <summary>The value names a real date and time (a month 13 or hour 25 would raise in the database, on whatever row evaluates it).</summary>
    private static bool IsValidTypedLiteralValue(TypedLiteralKind kind, string value)
    {
        var invariant = System.Globalization.CultureInfo.InvariantCulture;
        string datePart = kind == TypedLiteralKind.Time ? string.Empty : value[..10];
        string timePart = kind switch
        {
            TypedLiteralKind.Date => string.Empty,
            TypedLiteralKind.Time => value,
            _ => value[11..]
        };

        if (datePart.Length > 0 && !DateTime.TryParseExact(datePart, "yyyy-MM-dd", invariant, System.Globalization.DateTimeStyles.None, out _))
        {
            return false;
        }

        if (timePart.Length == 0) return true;

        // the engine types keep up to 7 fractional digits; longer fractions are cut before the check.
        int dot = timePart.IndexOf('.', StringComparison.Ordinal);
        if (dot >= 0 && timePart.Length - dot - 1 > 7) timePart = timePart[..(dot + 8)];
        return TimeOnly.TryParseExact(timePart, ["HH:mm", "HH:mm:ss", "HH:mm:ss.F", "HH:mm:ss.FF", "HH:mm:ss.FFF", "HH:mm:ss.FFFF", "HH:mm:ss.FFFFF", "HH:mm:ss.FFFFFF", "HH:mm:ss.FFFFFFF"], invariant, System.Globalization.DateTimeStyles.None, out _);
    }

    /// <summary>Wunsch 4: <c>INTERVAL 'n' FIELD</c> with one unsigned field and an integer value.</summary>
    private static IntervalLiteralExpression BuildIntervalLiteral(SqlBaseParser.IntervalContext interval)
    {
        if (interval.sign != null || interval.@string() is not SqlBaseParser.BasicStringLiteralContext str)
        {
            throw Unsupported("signed or unicode INTERVAL literal");
        }

        string field = interval.intervalQualifier() switch
        {
            SqlBaseParser.SimpleYearMonthIntervalContext ym when ym.precision == null => ym.field.Text,
            SqlBaseParser.SimpleDayTimeIntervalContext dt when dt.precision == null => dt.field.Text,
            SqlBaseParser.SecondsDayTimeIntervalContext s when s.leadingPrecision == null => "SECOND",
            _ => throw Unsupported("INTERVAL with a composite or precision qualifier")
        };

        string value = SqlIdentifierHelper.UnquoteStringLiteral(str.GetText());
        if (!System.Text.RegularExpressions.Regex.IsMatch(value, @"^\d{1,9}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant))
        {
            throw Unsupported($"INTERVAL value '{value}' (expected a non-negative integer)");
        }

        return new IntervalLiteralExpression(value, field.ToUpperInvariant());
    }

    public override SqlNode VisitFunctionCall(SqlBaseParser.FunctionCallContext context)
    {
        using var _ = EnterScope();
        string name = SqlIdentifierHelper.NormalizeQualifiedName(context.qualifiedName());
        EnsureFunctionAllowed(name, context);

        // Wunsch 4: modifiers the AST cannot represent yet are rejected instead of being dropped.
        if (context.processingMode() != null) throw Unsupported("RUNNING/FINAL", SqlConstructCatalog.RunningOrFinal, context.processingMode().Start);
        if (context.label != null) throw Unsupported("label.* in function calls");
        if (context.nullTreatment() != null) throw Unsupported("IGNORE/RESPECT NULLS", SqlConstructCatalog.NullTreatment, context.nullTreatment().Start);

        var qName = ToSqlQualifiedName(context.qualifiedName());
        if (qName.Parts.Any(part => part.IsQuoted))
        {
            // CR-ADG-26: a delimited name is case-exact and may resolve to a user function instead of the built-in.
            throw new SecurityException($"Function '{name}' is delimited; delimited function names are not permitted.");
        }

        var args = new List<Expression>();
        // Wunsch 4: argument() is an empty array (never null) for COUNT(*), so the star must be checked first.
        bool isStar = context.ASTERISK() != null;
        if (!isStar)
        {
            foreach (var arg in context.argument())
            {
                // SQLE-14: a named argument would lose its name and be passed positionally: rejected.
                if (arg is SqlBaseParser.NamedArgumentContext) throw Unsupported("named function arguments", SqlConstructCatalog.NamedFunctionArguments, arg.Start);
                var exprCtx = arg is SqlBaseParser.PositionalArgumentContext pos ? pos.expression() : null;
                if (exprCtx != null)
                {
                    args.Add((Expression)Visit(exprCtx));
                }
            }
        }

        EnsureBoundedRepeatLength(name, args);

        WindowSpecification? window = null;
        var overCtx = context.over();
        if (overCtx != null && overCtx.windowSpecification() == null)
        {
            throw Unsupported("OVER <window name>", SqlConstructCatalog.NamedWindowReference, overCtx.Start);
        }

        if (overCtx?.windowSpecification() != null)
        {
            var winSpec = overCtx.windowSpecification();
            if (winSpec.existingWindowName != null) throw Unsupported("window inheritance", SqlConstructCatalog.WindowInheritance, winSpec.existingWindowName.Start);

            var partitionExprs = winSpec._partition != null && winSpec._partition.Count > 0
                ? winSpec._partition.Select(p => (Expression)Visit(p)).ToList().AsReadOnly()
                : null;
            var orderBy = winSpec.orderBy() != null ? BuildOrderBy(winSpec.orderBy()) : null;
            var frame = winSpec.windowFrame() != null ? BuildWindowFrame(winSpec.windowFrame()) : null;
            window = new WindowSpecification(partitionExprs, orderBy, frame);
        }

        var filter = context.filter() != null ? (Expression)Visit(context.filter().booleanExpression()) : null;
        var orderWithin = context.orderBy() != null ? BuildOrderBy(context.orderBy()) : null;

        if (_options.TranslateTrinoDateFunctions && qName.IsSimple && !qName.Parts[0].IsQuoted &&
            TryBuildDateFunction(name, context, args) is { } dateFunction)
        {
            return dateFunction;
        }

        bool distinct = context.setQuantifier()?.DISTINCT() != null;
        return new FunctionCallExpression(qName, args, distinct, window, isStar, filter, orderWithin);
    }

    /// <summary>SQLE-13: the length of lpad/rpad/replicate must be an integer literal up to <see cref="MaxRepeatLength"/> (database memory DoS).</summary>
    private const long MaxRepeatLength = 4000;

    private static void EnsureBoundedRepeatLength(string name, IReadOnlyList<Expression> args)
    {
        if (!name.Equals("lpad", StringComparison.OrdinalIgnoreCase) && !name.Equals("rpad", StringComparison.OrdinalIgnoreCase)
            && !name.Equals("replicate", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (args.Count < 2 || args[1] is not LiteralExpression { Type: LiteralType.Integer, Value: long length } || length is < 0 or > MaxRepeatLength)
        {
            throw Unsupported($"{name.ToLowerInvariant()} with a length that is not an integer literal between 0 and {MaxRepeatLength}");
        }
    }

    public override SqlNode VisitMethodCall(SqlBaseParser.MethodCallContext context)
    {
        throw new SecurityException("Method call syntax (expression.method(...)) is not permitted.");
    }

    public override SqlNode VisitStaticMethodCall(SqlBaseParser.StaticMethodCallContext context)
    {
        throw new SecurityException("Static method call syntax (Type::method(...)) is not permitted.");
    }

    public override SqlNode VisitSubqueryExpression(SqlBaseParser.SubqueryExpressionContext context)
    {
        using var _ = EnterScope();
        var subquery = (SelectStatement)Visit(context.query());
        return new ScalarSubqueryExpression(subquery);
    }

    public override SqlNode VisitExists(SqlBaseParser.ExistsContext context)
    {
        using var _ = EnterScope();
        var subquery = (SelectStatement)Visit(context.query());
        return new ExistsExpression(subquery);
    }

    public override SqlNode VisitSimpleCase(SqlBaseParser.SimpleCaseContext context)
    {
        using var _ = EnterScope();
        var operand = (Expression)Visit(context.operand);
        var whens = new List<WhenClause>();
        foreach (var sw in context.simpleWhenClause())
        {
            var cond = sw.condition != null 
                ? (Expression)Visit(sw.condition) 
                : new LiteralExpression(null, LiteralType.Null);
            var res = (Expression)Visit(sw.result);
            whens.Add(new WhenClause(cond, res));
        }
        Expression? elseRes = context.elseExpression != null ? (Expression)Visit(context.elseExpression) : null;
        return new CaseExpression(operand, whens, elseRes);
    }

    public override SqlNode VisitSearchedCase(SqlBaseParser.SearchedCaseContext context)
    {
        using var _ = EnterScope();
        var whens = new List<WhenClause>();
        foreach (var sw in context.searchedWhenClause())
        {
            var cond = (Expression)Visit(sw.condition);
            var res = (Expression)Visit(sw.result);
            whens.Add(new WhenClause(cond, res));
        }
        Expression? elseRes = context.elseExpression != null ? (Expression)Visit(context.elseExpression) : null;
        return new CaseExpression(null, whens, elseRes);
    }

    public override SqlNode VisitCast(SqlBaseParser.CastContext context)
    {
        using var _ = EnterScope();
        var operand = (Expression)Visit(context.expression());
        // SQL-3: GetText() drops whitespace and keeps quoted identifiers; rebuild from tokens and allow plain type names only.
        var tokens = new List<string>();
        CollectTerminalTexts(context.type(), tokens);
        string targetType = TrinoSqlEngine.Ast.SqlSafeTokens.EnsureTypeName(string.Join(' ', tokens));
        bool isTryCast = context.TRY_CAST() != null;
        return new CastExpression(operand, targetType, isTryCast);
    }

    private static void CollectTerminalTexts(Antlr4.Runtime.Tree.IParseTree node, List<string> tokens)
    {
        if (node is Antlr4.Runtime.Tree.ITerminalNode terminal)
        {
            tokens.Add(terminal.GetText());
            return;
        }

        for (var i = 0; i < node.ChildCount; i++)
        {
            CollectTerminalTexts(node.GetChild(i), tokens);
        }
    }

    public override SqlNode VisitArrayConstructor(SqlBaseParser.ArrayConstructorContext context)
    {
        using var _ = EnterScope();
        var exprs = context.expression()?.Select(e => (Expression)Visit(e)).ToList() ?? new List<Expression>();
        return new ArrayConstructorExpression(exprs);
    }

    public override SqlNode VisitSubscript(SqlBaseParser.SubscriptContext context)
    {
        using var _ = EnterScope();
        var target = (Expression)Visit(context.value);
        var index = (Expression)Visit(context.index);
        return new SubscriptExpression(target, index);
    }

    public override SqlNode VisitRowConstructor(SqlBaseParser.RowConstructorContext context)
    {
        using var _ = EnterScope();
        var list = new List<Expression>();
        // The two alternatives share this label: the accessors return empty arrays (never null) for the other one.
        if (context.expression().Length > 0)
        {
            foreach (var e in context.expression())
            {
                list.Add((Expression)Visit(e));
            }
        }
        else if (context.fieldConstructor().Length > 0)
        {
            foreach (var f in context.fieldConstructor())
            {
                if (f.identifier() != null) throw Unsupported("ROW field names", SqlConstructCatalog.RowFieldNames, f.identifier().Start);   // SQLE-14: the names would be dropped
                list.Add((Expression)Visit(f.expression()));
            }
        }
        return new RowValueExpression(list);
    }

    public override SqlNode VisitParenthesizedExpression(SqlBaseParser.ParenthesizedExpressionContext context)
    {
        using var _ = EnterScope();
        return Visit(context.expression());
    }

    public override SqlNode VisitExtract(SqlBaseParser.ExtractContext context)
    {
        using var _ = EnterScope();
        string field = TrinoSqlEngine.Ast.SqlSafeTokens.EnsureExtractField(context.identifier().GetText());
        var source = (Expression)Visit(context.valueExpression());
        return new ExtractExpression(field, source);
    }

    /// <summary>
    /// The text of a rule that is a single token (every <c>identifier</c> alternative): the token text itself, without the
    /// <c>StringBuilder</c> walk of <c>RuleContext.GetText()</c>. Anything else falls back to <c>GetText()</c>.
    /// </summary>
    private static string SingleTokenText(ParserRuleContext context) =>
        context.Start is { } start && ReferenceEquals(start, context.Stop) ? start.Text : context.GetText();

    private static SqlIdentifier ToSqlIdentifier(SqlBaseParser.IdentifierContext context)
    {
        string text = SingleTokenText(context);
        bool isQuoted = IsQuotedIdentifier(text);
        string normalized = UnquoteIdentifier(text, isQuoted);
        return new SqlIdentifier(normalized, isQuoted);
    }

    private static SqlQualifiedName ToSqlQualifiedName(SqlBaseParser.QualifiedNameContext context)
    {
        // The identifier children are read straight from the parse tree: the generated identifier() accessor copies them into a list
        // and an array first.
        var children = context.children;
        int count = 0;
        if (children != null)
        {
            for (int i = 0; i < children.Count; i++)
            {
                if (children[i] is SqlBaseParser.IdentifierContext) count++;
            }
        }

        if (count == 0)
        {
            string t = context.GetText();
            bool isQ = IsQuotedIdentifier(t);
            return new SqlQualifiedName(new[] { new SqlIdentifier(UnquoteIdentifier(t, isQ), isQ) });
        }

        var parts = new SqlIdentifier[count];
        int next = 0;
        for (int i = 0; i < children!.Count; i++)
        {
            if (children[i] is SqlBaseParser.IdentifierContext identifier)
            {
                parts[next++] = ToSqlIdentifier(identifier);
            }
        }

        return new SqlQualifiedName(parts);
    }

    private static string UnquoteIdentifier(string text, bool isQuoted)
    {
        if (string.IsNullOrWhiteSpace(text)) return string.Empty;
        text = text.Trim();
        if (isQuoted && text.Length >= 2)
        {
            char first = text[0];
            char last = text[^1];
            if (first == '"' && last == '"') return text[1..^1].Replace("\"\"", "\"", StringComparison.Ordinal);
            if (first == '`' && last == '`') return text[1..^1].Replace("``", "`", StringComparison.Ordinal);
            if (first == '[' && last == ']') return text[1..^1].Replace("]]", "]", StringComparison.Ordinal);
        }
        return text;
    }

    private static bool IsQuotedIdentifier(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        text = text.Trim();
        if (text.Length >= 2)
        {
            return (text[0] == '"' && text[^1] == '"') ||
                   (text[0] == '`' && text[^1] == '`') ||
                   (text[0] == '[' && text[^1] == ']');
        }
        return false;
    }
}
