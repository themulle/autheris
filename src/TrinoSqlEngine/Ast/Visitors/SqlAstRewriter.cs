namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Base AST rewriter providing functional immutable node transformations.
/// Returns the identical node instance if no children were modified.
/// </summary>
public class SqlAstRewriter : ISqlAstVisitor<SqlNode>
{
    private int _visits;

    /// <summary>
    /// Cooperative cancellation (compile budget): observed every 256 visited nodes. Defaults to none.
    /// </summary>
    public CancellationToken CancellationToken { get; set; }

    protected void TickVisit()
    {
        // a StackOverflowException cannot be caught and would end the process for every caller. Deep trees raise
        // InsufficientExecutionStackException here, which the compiler maps to a typed limit error.
        ExecutionStackGuard.Ensure();
        if ((++_visits & 255) == 0)
        {
            CancellationToken.ThrowIfCancellationRequested();
        }
    }

    public virtual SqlNode Visit(SqlNode node)
    {
        ArgumentNullException.ThrowIfNull(node);

        TickVisit();

        return node switch
        {
            SelectStatement s => VisitSelectStatement(s),
            InsertStatement i => VisitInsertStatement(i),
            UpdateStatement u => VisitUpdateStatement(u),
            DeleteStatement d => VisitDeleteStatement(d),
            MergeStatement m => VisitMergeStatement(m),
            MergeUpdateClause mu => VisitMergeUpdateClause(mu),
            MergeDeleteClause md => VisitMergeDeleteClause(md),
            MergeInsertClause mi => VisitMergeInsertClause(mi),
            QuerySpecification qs => VisitQuerySpecification(qs),
            SetOperationQuery so => VisitSetOperationQuery(so),
            ValuesQueryBody v => VisitValuesQueryBody(v),
            TableQueryBody t => VisitTableQueryBody(t),
            ColumnSelectItem c => VisitColumnSelectItem(c),
            WildcardSelectItem w => VisitWildcardSelectItem(w),
            WithClause with => VisitWithClause(with),
            CommonTableExpression cte => VisitCommonTableExpression(cte),
            NamedTableSource n => VisitNamedTableSource(n),
            SubqueryTableSource sq => VisitSubqueryTableSource(sq),
            JoinedTableSource j => VisitJoinedTableSource(j),
            LateralTableSource l => VisitLateralTableSource(l),
            OnJoinCondition on => VisitOnJoinCondition(on),
            UsingJoinCondition using_ => VisitUsingJoinCondition(using_),
            ColumnReference cr => VisitColumnReference(cr),
            ParameterReference p => VisitParameterReference(p),
            PolicyParameterExpression policyParameter => policyParameter,
            KeysetSeekParameterExpression keysetSeek => keysetSeek,
            // INV-3: injected security predicates are opaque; a rewriter never descends into them.
            SecurityPredicateExpression securityPredicate => securityPredicate,
            MaskExpression mask => mask,
            MaskedAggregateNullExpression maskedAggregate => maskedAggregate,
            LiteralExpression lit => VisitLiteralExpression(lit),
            BinaryExpression b => VisitBinaryExpression(b),
            UnaryExpression un => VisitUnaryExpression(un),
            LikeExpression lk => VisitLikeExpression(lk),
            InListExpression inL => VisitInListExpression(inL),
            InSubqueryExpression inSq => VisitInSubqueryExpression(inSq),
            ExistsExpression ex => VisitExistsExpression(ex),
            ScalarSubqueryExpression sc => VisitScalarSubqueryExpression(sc),
            QuantifiedComparisonExpression qc => VisitQuantifiedComparisonExpression(qc),
            IsDistinctFromExpression df => VisitIsDistinctFromExpression(df),
            BetweenExpression bt => VisitBetweenExpression(bt),
            CaseExpression cs => VisitCaseExpression(cs),
            WhenClause wh => VisitWhenClause(wh),
            FunctionCallExpression fn => VisitFunctionCallExpression(fn),
            WindowSpecification win => VisitWindowSpecification(win),
            CastExpression cast => VisitCastExpression(cast),
            RowValueExpression row => VisitRowValueExpression(row),
            ArrayConstructorExpression arr => VisitArrayConstructorExpression(arr),
            JsonObjectExpression jsonObj => VisitJsonObject(jsonObj),
            JsonArrayAggExpression jsonArr => VisitJsonArrayAgg(jsonArr),
            SubscriptExpression sub => VisitSubscriptExpression(sub),
            ExtractExpression ext => VisitExtractExpression(ext),
            ParenthesizedExpression paren => VisitParenthesizedExpression(paren),
            NamedBindMarkerExpression marker => marker,
            TypedLiteralExpression typed => typed,
            CurrentDateTimeExpression current => current,
            SubstringExpression substring => VisitSubstring(substring),
            TrimExpression trim => VisitTrim(trim),
            PositionExpression position => VisitPosition(position),
            JsonValueExpression jsonValue => VisitJsonValue(jsonValue),
            JsonExistsExpression jsonExists => VisitJsonExists(jsonExists),
            GroupingOperationExpression grouping => VisitGroupingOperation(grouping),
            IntervalLiteralExpression interval => interval,
            DateFunctionExpression date => VisitDateFunction(date),
            OrderByClause ord => VisitOrderByClause(ord),
            OrderByElement el => VisitOrderByElement(el),
            PaginationClause pag => VisitPaginationClause(pag),
            GroupByClause grp => VisitGroupByClause(grp),
            UpdateAssignment ua => VisitUpdateAssignment(ua),
            SqlIdentifier id => VisitSqlIdentifier(id),
            SqlQualifiedName qn => VisitSqlQualifiedName(qn),
            _ => throw new NotSupportedException($"Unsupported AST node type: {node.GetType().Name}")
        };
    }

    public virtual SqlNode VisitSelectStatement(SelectStatement node)
    {
        var with = node.With != null ? (WithClause)Visit(node.With) : null;
        var body = (QueryBody)Visit(node.Body);
        var orderBy = node.OrderBy != null ? (OrderByClause)Visit(node.OrderBy) : null;
        var pagination = node.Pagination != null ? (PaginationClause)Visit(node.Pagination) : null;

        if (with == node.With && body == node.Body && orderBy == node.OrderBy && pagination == node.Pagination)
            return node;

        return node with { With = with, Body = body, OrderBy = orderBy, Pagination = pagination };
    }

    public virtual SqlNode VisitInsertStatement(InsertStatement node)
    {
        var target = (NamedTableSource)Visit(node.TargetTable);
        var cols = node.Columns != null ? RewriteNodes(node.Columns) : null;
        var source = (QueryBody)Visit(node.Source);

        if (target == node.TargetTable && cols == node.Columns && source == node.Source)
            return node;

        return node with { TargetTable = target, Columns = cols, Source = source };
    }

    public virtual SqlNode VisitUpdateStatement(UpdateStatement node)
    {
        var target = (NamedTableSource)Visit(node.TargetTable);
        var assignments = RewriteNodes(node.Assignments);
        var where = node.Where != null ? (Expression)Visit(node.Where) : null;

        if (target == node.TargetTable && assignments == node.Assignments && where == node.Where)
            return node;

        return node with { TargetTable = target, Assignments = assignments, Where = where };
    }

    public virtual SqlNode VisitDeleteStatement(DeleteStatement node)
    {
        var target = (NamedTableSource)Visit(node.TargetTable);
        var where = node.Where != null ? (Expression)Visit(node.Where) : null;

        if (target == node.TargetTable && where == node.Where)
            return node;

        return node with { TargetTable = target, Where = where };
    }

    public virtual SqlNode VisitMergeStatement(MergeStatement node)
    {
        var target = (NamedTableSource)Visit(node.Target);
        var source = (TableSource)Visit(node.Source);
        var on = (Expression)Visit(node.On);
        var clauses = RewriteNodes(node.Clauses);

        if (target == node.Target && source == node.Source && on == node.On && clauses == node.Clauses)
            return node;

        return node with { Target = target, Source = source, On = on, Clauses = clauses };
    }

    public virtual SqlNode VisitMergeUpdateClause(MergeUpdateClause node)
    {
        var condition = node.Condition != null ? (Expression)Visit(node.Condition) : null;
        var assignments = RewriteNodes(node.Assignments);
        if (condition == node.Condition && assignments == node.Assignments) return node;
        return node with { Condition = condition, Assignments = assignments };
    }

    public virtual SqlNode VisitMergeDeleteClause(MergeDeleteClause node)
    {
        var condition = node.Condition != null ? (Expression)Visit(node.Condition) : null;
        return condition == node.Condition ? node : node with { Condition = condition };
    }

    public virtual SqlNode VisitMergeInsertClause(MergeInsertClause node)
    {
        var condition = node.Condition != null ? (Expression)Visit(node.Condition) : null;
        var values = RewriteNodes(node.Values);
        if (condition == node.Condition && values == node.Values) return node;
        return node with { Condition = condition, Values = values };
    }

    public virtual SqlNode VisitQuerySpecification(QuerySpecification node)
    {
        var projections = RewriteNodes(node.Projections);
        var from = node.From != null ? (TableSource)Visit(node.From) : null;
        var where = node.Where != null ? (Expression)Visit(node.Where) : null;
        var groupBy = node.GroupBy != null ? (GroupByClause)Visit(node.GroupBy) : null;
        var having = node.Having != null ? (Expression)Visit(node.Having) : null;

        if (projections == node.Projections && from == node.From && where == node.Where && groupBy == node.GroupBy && having == node.Having)
            return node;

        return node with { Projections = projections, From = from, Where = where, GroupBy = groupBy, Having = having };
    }

    public virtual SqlNode VisitSetOperationQuery(SetOperationQuery node)
    {
        var left = (QueryBody)Visit(node.Left);
        var right = (QueryBody)Visit(node.Right);

        if (left == node.Left && right == node.Right)
            return node;

        return node with { Left = left, Right = right };
    }

    public virtual SqlNode VisitValuesQueryBody(ValuesQueryBody node)
    {
        var rows = RewriteNodes(node.Rows);
        if (rows == node.Rows) return node;
        return node with { Rows = rows };
    }

    public virtual SqlNode VisitTableQueryBody(TableQueryBody node)
    {
        var name = (SqlQualifiedName)Visit(node.TableName);
        if (name == node.TableName) return node;
        return node with { TableName = name };
    }

    public virtual SqlNode VisitColumnSelectItem(ColumnSelectItem node)
    {
        var expr = (Expression)Visit(node.Expression);
        var alias = node.Alias != null ? (SqlIdentifier)Visit(node.Alias) : null;

        if (expr == node.Expression && alias == node.Alias)
            return node;

        return node with { Expression = expr, Alias = alias };
    }

    public virtual SqlNode VisitWildcardSelectItem(WildcardSelectItem node)
    {
        var qual = node.Qualifier != null ? (SqlQualifiedName)Visit(node.Qualifier) : null;
        if (qual == node.Qualifier) return node;
        return node with { Qualifier = qual };
    }

    public virtual SqlNode VisitWithClause(WithClause node)
    {
        var ctes = RewriteNodes(node.Ctes);
        if (ctes == node.Ctes) return node;
        return node with { Ctes = ctes };
    }

    public virtual SqlNode VisitCommonTableExpression(CommonTableExpression node)
    {
        var name = (SqlIdentifier)Visit(node.Name);
        var aliases = node.ColumnAliases != null ? RewriteNodes(node.ColumnAliases) : null;
        var query = (SelectStatement)Visit(node.Query);

        if (name == node.Name && aliases == node.ColumnAliases && query == node.Query)
            return node;

        return node with { Name = name, ColumnAliases = aliases, Query = query };
    }

    public virtual SqlNode VisitNamedTableSource(NamedTableSource node)
    {
        var name = (SqlQualifiedName)Visit(node.Name);
        var alias = node.Alias != null ? (SqlIdentifier)Visit(node.Alias) : null;

        if (name == node.Name && alias == node.Alias)
            return node;

        return node with { Name = name, Alias = alias };
    }

    public virtual SqlNode VisitSubqueryTableSource(SubqueryTableSource node)
    {
        var subquery = (SelectStatement)Visit(node.Subquery);
        var alias = (SqlIdentifier)Visit(node.Alias);
        var colAliases = node.ColumnAliases != null ? RewriteNodes(node.ColumnAliases) : null;

        if (subquery == node.Subquery && alias == node.Alias && colAliases == node.ColumnAliases)
            return node;

        return node with { Subquery = subquery, Alias = alias, ColumnAliases = colAliases };
    }

    public virtual SqlNode VisitJoinedTableSource(JoinedTableSource node)
    {
        var left = (TableSource)Visit(node.Left);
        var right = (TableSource)Visit(node.Right);
        var cond = node.Condition != null ? (JoinCondition)Visit(node.Condition) : null;

        if (left == node.Left && right == node.Right && cond == node.Condition)
            return node;

        return node with { Left = left, Right = right, Condition = cond };
    }

    public virtual SqlNode VisitLateralTableSource(LateralTableSource node)
    {
        var subquery = (SelectStatement)Visit(node.Subquery);
        var alias = (SqlIdentifier)Visit(node.Alias);
        var colAliases = node.ColumnAliases != null ? RewriteNodes(node.ColumnAliases) : null;

        if (subquery == node.Subquery && alias == node.Alias && colAliases == node.ColumnAliases)
            return node;

        return node with { Subquery = subquery, Alias = alias, ColumnAliases = colAliases };
    }

    public virtual SqlNode VisitOnJoinCondition(OnJoinCondition node)
    {
        var pred = (Expression)Visit(node.Predicate);
        if (pred == node.Predicate) return node;
        return node with { Predicate = pred };
    }

    public virtual SqlNode VisitUsingJoinCondition(UsingJoinCondition node)
    {
        var cols = RewriteNodes(node.Columns);
        if (cols == node.Columns) return node;
        return node with { Columns = cols };
    }

    public virtual SqlNode VisitColumnReference(ColumnReference node)
    {
        var name = (SqlQualifiedName)Visit(node.Name);
        if (name == node.Name) return node;
        return node with { Name = name };
    }

    public virtual SqlNode VisitParameterReference(ParameterReference node) => node;

    public virtual SqlNode VisitLiteralExpression(LiteralExpression node) => node;

    public virtual SqlNode VisitParenthesizedExpression(ParenthesizedExpression node)
    {
        var expr = (Expression)Visit(node.Expression);
        if (expr == node.Expression) return node;
        return node with { Expression = expr };
    }

    public virtual SqlNode VisitBinaryExpression(BinaryExpression node)
    {
        if (!Builder.SqlAstBuilder.CanUnrollLeftSpine(node.Operator)
            || node.Left is not BinaryExpression lb
            || !Builder.SqlAstBuilder.SameChainFamily(node.Operator, lb.Operator))
        {
            var left = (Expression)Visit(node.Left);
            var right = (Expression)Visit(node.Right);

            if (left == node.Left && right == node.Right)
                return node;

            return node with { Left = left, Right = right };
        }

        var spine = new List<BinaryExpression>();
        Expression cur = node;
        while (cur is BinaryExpression cb && Builder.SqlAstBuilder.SameChainFamily(node.Operator, cb.Operator))
        {
            if (spine.Count > 0)
            {
                TickVisit();
            }

            spine.Add(cb);
            cur = cb.Left;
        }

        var acc = (Expression)Visit(cur);
        for (int i = spine.Count - 1; i >= 0; i--)
        {
            var original = spine[i];
            var right = (Expression)Visit(original.Right);
            acc = acc == original.Left && right == original.Right
                ? original
                : original with { Left = acc, Right = right };
        }

        return acc;
    }

    public virtual SqlNode VisitUnaryExpression(UnaryExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        if (operand == node.Operand) return node;
        return node with { Operand = operand };
    }

    public virtual SqlNode VisitLikeExpression(LikeExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        var pattern = (Expression)Visit(node.Pattern);
        var escape = node.Escape != null ? (Expression)Visit(node.Escape) : null;

        if (operand == node.Operand && pattern == node.Pattern && escape == node.Escape)
            return node;

        return node with { Operand = operand, Pattern = pattern, Escape = escape };
    }

    public virtual SqlNode VisitInListExpression(InListExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        var items = RewriteNodes(node.Items);

        if (operand == node.Operand && items == node.Items)
            return node;

        return node with { Operand = operand, Items = items };
    }

    public virtual SqlNode VisitInSubqueryExpression(InSubqueryExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        var subquery = (SelectStatement)Visit(node.Subquery);

        if (operand == node.Operand && subquery == node.Subquery)
            return node;

        return node with { Operand = operand, Subquery = subquery };
    }

    public virtual SqlNode VisitExistsExpression(ExistsExpression node)
    {
        var subquery = (SelectStatement)Visit(node.Subquery);
        if (subquery == node.Subquery) return node;
        return node with { Subquery = subquery };
    }

    public virtual SqlNode VisitScalarSubqueryExpression(ScalarSubqueryExpression node)
    {
        var subquery = (SelectStatement)Visit(node.Subquery);
        if (subquery == node.Subquery) return node;
        return node with { Subquery = subquery };
    }

    public virtual SqlNode VisitQuantifiedComparisonExpression(QuantifiedComparisonExpression node)
    {
        var left = (Expression)Visit(node.Left);
        var subquery = (SelectStatement)Visit(node.Subquery);

        if (left == node.Left && subquery == node.Subquery)
            return node;

        return node with { Left = left, Subquery = subquery };
    }

    public virtual SqlNode VisitIsDistinctFromExpression(IsDistinctFromExpression node)
    {
        var left = (Expression)Visit(node.Left);
        var right = (Expression)Visit(node.Right);

        if (left == node.Left && right == node.Right)
            return node;

        return node with { Left = left, Right = right };
    }

    public virtual SqlNode VisitBetweenExpression(BetweenExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        var lower = (Expression)Visit(node.Lower);
        var upper = (Expression)Visit(node.Upper);

        if (operand == node.Operand && lower == node.Lower && upper == node.Upper)
            return node;

        return node with { Operand = operand, Lower = lower, Upper = upper };
    }

    public virtual SqlNode VisitCaseExpression(CaseExpression node)
    {
        var operand = node.Operand != null ? (Expression)Visit(node.Operand) : null;
        var whens = RewriteNodes(node.WhenClauses);
        var elseResult = node.ElseResult != null ? (Expression)Visit(node.ElseResult) : null;

        if (operand == node.Operand && whens == node.WhenClauses && elseResult == node.ElseResult)
            return node;

        return node with { Operand = operand, WhenClauses = whens, ElseResult = elseResult };
    }

    public virtual SqlNode VisitWhenClause(WhenClause node)
    {
        var cond = (Expression)Visit(node.Condition);
        var res = (Expression)Visit(node.Result);

        if (cond == node.Condition && res == node.Result)
            return node;

        return node with { Condition = cond, Result = res };
    }

    public virtual SqlNode VisitFunctionCallExpression(FunctionCallExpression node)
    {
        var name = (SqlQualifiedName)Visit(node.Name);
        var args = RewriteNodes(node.Arguments);
        var win = node.Window != null ? (WindowSpecification)Visit(node.Window) : null;
        var filter = node.Filter != null ? (Expression)Visit(node.Filter) : null;
        var orderWithin = node.OrderWithin != null ? (OrderByClause)Visit(node.OrderWithin) : null;

        if (name == node.Name && args == node.Arguments && win == node.Window && filter == node.Filter && orderWithin == node.OrderWithin)
            return node;

        return node with { Name = name, Arguments = args, Window = win, Filter = filter, OrderWithin = orderWithin };
    }

    public virtual SqlNode VisitWindowSpecification(WindowSpecification node)
    {
        var partBy = node.PartitionBy != null ? RewriteNodes(node.PartitionBy) : null;
        var ord = node.OrderBy != null ? (OrderByClause)Visit(node.OrderBy) : null;

        if (partBy == node.PartitionBy && ord == node.OrderBy)
            return node;

        return node with { PartitionBy = partBy, OrderBy = ord };
    }

    public virtual SqlNode VisitCastExpression(CastExpression node)
    {
        var operand = (Expression)Visit(node.Operand);
        if (operand == node.Operand) return node;
        return node with { Operand = operand };
    }

    public virtual SqlNode VisitRowValueExpression(RowValueExpression node)
    {
        var elements = RewriteNodes(node.Elements);
        if (elements == node.Elements) return node;
        return node with { Elements = elements };
    }

    public virtual SqlNode VisitArrayConstructorExpression(ArrayConstructorExpression node)
    {
        var elements = RewriteNodes(node.Elements);
        if (elements == node.Elements) return node;
        return node with { Elements = elements };
    }

    public virtual SqlNode VisitSubscriptExpression(SubscriptExpression node)
    {
        var target = (Expression)Visit(node.Target);
        var index = (Expression)Visit(node.Index);

        if (target == node.Target && index == node.Index)
            return node;

        return node with { Target = target, Index = index };
    }

    public virtual SqlNode VisitExtractExpression(ExtractExpression node)
    {
        var source = (Expression)Visit(node.Source);
        if (source == node.Source) return node;
        return node with { Source = source };
    }

    public virtual SqlNode VisitOrderByClause(OrderByClause node)
    {
        var elements = RewriteNodes(node.Elements);
        if (elements == node.Elements) return node;
        return node with { Elements = elements };
    }

    public virtual SqlNode VisitOrderByElement(OrderByElement node)
    {
        var expr = (Expression)Visit(node.Expression);
        if (expr == node.Expression) return node;
        return node with { Expression = expr };
    }

    public virtual SqlNode VisitPaginationClause(PaginationClause node)
    {
        var offset = node.Offset != null ? (Expression)Visit(node.Offset) : null;
        var limit = node.Limit != null ? (Expression)Visit(node.Limit) : null;

        if (offset == node.Offset && limit == node.Limit)
            return node;

        return node with { Offset = offset, Limit = limit };
    }

    public virtual SqlNode VisitGroupByClause(GroupByClause node)
    {
        var exprs = RewriteNodes(node.GroupingExpressions);
        var advanced = node.AdvancedElements != null
            ? RewriteList(node.AdvancedElements, el => el with { Sets = RewriteList(el.Sets, set => RewriteNodes(set)) })
            : null;
        if (exprs == node.GroupingExpressions && advanced == node.AdvancedElements) return node;
        return node with { GroupingExpressions = exprs, AdvancedElements = advanced };
    }

    public virtual SqlNode VisitSubstring(SubstringExpression node)
    {
        var source = (Expression)Visit(node.Source);
        var start = (Expression)Visit(node.Start);
        var length = node.Length != null ? (Expression)Visit(node.Length) : null;
        return source == node.Source && start == node.Start && length == node.Length
            ? node
            : node with { Source = source, Start = start, Length = length };
    }

    public virtual SqlNode VisitTrim(TrimExpression node)
    {
        var source = (Expression)Visit(node.Source);
        var chars = node.Characters != null ? (Expression)Visit(node.Characters) : null;
        return source == node.Source && chars == node.Characters ? node : node with { Source = source, Characters = chars };
    }

    public virtual SqlNode VisitPosition(PositionExpression node)
    {
        var needle = (Expression)Visit(node.Needle);
        var haystack = (Expression)Visit(node.Haystack);
        return needle == node.Needle && haystack == node.Haystack ? node : node with { Needle = needle, Haystack = haystack };
    }

    /// <summary>#1966: only the input is rewritten; the validated path and returning type are kept.</summary>
    public virtual SqlNode VisitJsonValue(JsonValueExpression node)
    {
        var input = (Expression)Visit(node.Input);
        return ReferenceEquals(input, node.Input) ? node : node with { Input = input };
    }

    public virtual SqlNode VisitJsonExists(JsonExistsExpression node)
    {
        var input = (Expression)Visit(node.Input);
        return ReferenceEquals(input, node.Input) ? node : node with { Input = input };
    }

    public virtual SqlNode VisitDateFunction(DateFunctionExpression node)
    {
        var source = (Expression)Visit(node.Source);
        return source == node.Source ? node : node with { Source = source };
    }

    public virtual SqlNode VisitGroupingOperation(GroupingOperationExpression node)
    {
        var columns = RewriteNodes(node.Columns);
        return columns == node.Columns ? node : node with { Columns = columns };
    }

    public virtual SqlNode VisitUpdateAssignment(UpdateAssignment node)
    {
        var col = (SqlIdentifier)Visit(node.Column);
        var val = (Expression)Visit(node.Value);

        if (col == node.Column && val == node.Value)
            return node;

        return node with { Column = col, Value = val };
    }

    public virtual SqlNode VisitSqlIdentifier(SqlIdentifier node) => node;

    public virtual SqlNode VisitSqlQualifiedName(SqlQualifiedName node)
    {
        var parts = RewriteNodes(node.Parts);
        if (parts == node.Parts) return node;
        return new SqlQualifiedName(parts);
    }

    public virtual SqlNode VisitJsonObject(JsonObjectExpression node)
    {
        var fields = RewriteList(node.Fields, field =>
        {
            var value = (Expression)Visit(field.Value);
            return ReferenceEquals(value, field.Value) ? field : field with { Value = value };
        });

        return ReferenceEquals(fields, node.Fields) ? node : node with { Fields = fields };
    }

    public virtual SqlNode VisitJsonArrayAgg(JsonArrayAggExpression node)
    {
        var element = (Expression)Visit(node.Element);
        var orderBy = RewriteNodes(node.OrderBy);

        if (ReferenceEquals(element, node.Element) && ReferenceEquals(orderBy, node.OrderBy))
            return node;

        return node with { Element = element, OrderBy = orderBy };
    }

    /// <summary>Visits every item with <see cref="Visit"/> (no delegate per call); returns the same list when nothing changed.</summary>
    protected IReadOnlyList<T> RewriteNodes<T>(IReadOnlyList<T> list)
        where T : SqlNode
    {
        List<T>? newList = null;
        for (int i = 0; i < list.Count; i++)
        {
            var item = list[i];
            var transformed = (T)Visit(item);
            if (newList == null && !ReferenceEquals(item, transformed) && !EqualityComparer<T>.Default.Equals(item, transformed))
            {
                newList = new List<T>(list.Count);
                for (int j = 0; j < i; j++)
                {
                    newList.Add(list[j]);
                }
            }

            newList?.Add(transformed);
        }

        return newList != null ? newList.AsReadOnly() : list;
    }

    protected static IReadOnlyList<T> RewriteList<T>(IReadOnlyList<T> list, Func<T, T> visitItem)
    {
        List<T>? newList = null;
        for (int i = 0; i < list.Count; i++)
        {
            var item = list[i];
            var transformed = visitItem(item);
            if (!EqualityComparer<T>.Default.Equals(item, transformed) && newList == null)
            {
                newList = new List<T>(list.Count);
                for (int j = 0; j < i; j++)
                {
                    newList.Add(list[j]);
                }
            }
            newList?.Add(transformed);
        }
        return newList != null ? newList.AsReadOnly() : list;
    }
}
