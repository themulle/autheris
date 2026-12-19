namespace TrinoSqlEngine.Tests.Ast;

using System;
using System.Collections.Generic;
using P = TrinoSqlEngine.SqlBaseParser;

public sealed partial class SqlAstBuilderChildCoverageTests
{
    private const Use V = Use.Visited;
    private const Use R = Use.Read;
    private const Use T = Use.Text;
    private const Use X = Use.Rejected;
    private const Use S = Use.Syntax;

    /// <summary>Contexts the builder rejects as a whole (an override that always throws, or the rejecting default of an inline switch).</summary>
    private static readonly HashSet<Type> RejectedContexts =
    [
        typeof(P.AtLocalContext),
        typeof(P.JsonQueryContext),
        typeof(P.JsonObjectContext),
        typeof(P.JsonArrayContext),
        typeof(P.JsonTableContext),
        typeof(P.MethodCallContext),
        typeof(P.StaticMethodCallContext),
        typeof(P.SubqueryContext),
        typeof(P.TableFunctionInvocationContext),
        typeof(P.NamedArgumentContext),
        typeof(P.MatchContext),
        typeof(P.OverlapsContext),
        typeof(P.BinaryLiteralContext),
        typeof(P.UnicodeStringLiteralContext),
        typeof(P.CompositeYearToMonthIntervalContext),
        typeof(P.CompositeDayTimeIntervalContext),
        typeof(P.AutoContext),
    ];

    /// <summary>Per handled context: how the builder treats each generated child.</summary>
    private static readonly Dictionary<Type, Dictionary<string, Use>> Manifest = new()
    {
        // statements
        [typeof(P.SingleStatementContext)] = new() { ["statement()"] = V, ["Eof()"] = S },
        [typeof(P.StatementDefaultContext)] = new() { ["rootQueryWithSession()"] = V },
        [typeof(P.RootQueryWithSessionContext)] = new() { ["rootQuery()"] = V, ["WITH()"] = X, ["SESSION()"] = X, ["sessionProperty()"] = X },
        [typeof(P.RootQueryContext)] = new() { ["query()"] = V, ["WITH()"] = X, ["functionSpecification()"] = X },
        [typeof(P.DeleteContext)] = new()
        {
            ["DELETE()"] = S, ["FROM()"] = S, ["qualifiedName()"] = T, ["WHERE()"] = S, ["booleanExpression()"] = V, ["identifier()"] = X, ["branch"] = X,
        },
        [typeof(P.UpdateContext)] = new()
        {
            ["UPDATE()"] = S, ["qualifiedName()"] = T, ["SET()"] = S, ["updateAssignment()"] = R, ["WHERE()"] = S, ["identifier()"] = X,
            ["booleanExpression()"] = V, ["branch"] = X, ["where"] = V,
        },
        [typeof(P.UpdateAssignmentContext)] = new() { ["identifier()"] = T, ["EQ()"] = S, ["expression()"] = V },
        [typeof(P.InsertIntoContext)] = new()
        {
            ["INSERT()"] = S, ["INTO()"] = S, ["qualifiedName()"] = T, ["rootQuery()"] = V, ["columnAliases()"] = R, ["identifier()"] = X, ["branch"] = X,
        },
        [typeof(P.MergeContext)] = new()
        {
            ["MERGE()"] = S, ["INTO()"] = S, ["qualifiedName()"] = T, ["USING()"] = S, ["relation()"] = V, ["ON()"] = S, ["expression()"] = V,
            ["mergeCase()"] = V, ["identifier()"] = T, ["AS()"] = S, ["branch"] = X, ["alias"] = T,
        },
        [typeof(P.MergeUpdateContext)] = new()
        {
            ["WHEN()"] = S, ["MATCHED()"] = S, ["THEN()"] = S, ["UPDATE()"] = S, ["SET()"] = S, ["EQ()"] = S, ["identifier()"] = T, ["expression()"] = V,
            ["AND()"] = S, ["condition"] = V, ["_identifier"] = S, ["_targets"] = T, ["_expression"] = S, ["_values"] = V,
        },
        [typeof(P.MergeDeleteContext)] = new()
        {
            ["WHEN()"] = S, ["MATCHED()"] = S, ["THEN()"] = S, ["DELETE()"] = S, ["AND()"] = S, ["expression()"] = V, ["condition"] = V,
        },
        [typeof(P.MergeInsertContext)] = new()
        {
            ["WHEN()"] = S, ["NOT()"] = S, ["MATCHED()"] = S, ["THEN()"] = S, ["INSERT()"] = S, ["VALUES()"] = S, ["expression()"] = V, ["AND()"] = S,
            ["identifier()"] = T, ["condition"] = V, ["_identifier"] = S, ["_targets"] = T, ["_expression"] = S, ["_values"] = V,
        },

        // queries
        [typeof(P.QueryContext)] = new() { ["queryNoWith()"] = R, ["with()"] = R },
        [typeof(P.WithContext)] = new() { ["WITH()"] = S, ["RECURSIVE()"] = R, ["namedQuery()"] = R },
        [typeof(P.NamedQueryContext)] = new() { ["identifier()"] = T, ["name"] = T, ["columnAliases()"] = R, ["AS()"] = S, ["query()"] = V },
        [typeof(P.ColumnAliasesContext)] = new() { ["identifier()"] = T },
        [typeof(P.QueryNoWithContext)] = new()
        {
            ["queryTerm()"] = V, ["orderBy()"] = R, ["OFFSET()"] = S, ["rowCount()"] = R, ["LIMIT()"] = S, ["FETCH()"] = R, ["limitRowCount()"] = R,
            ["FIRST()"] = S, ["NEXT()"] = S, ["ROW()"] = S, ["ROWS()"] = S, ["ONLY()"] = S, ["WITH()"] = S, ["TIES()"] = R,
            ["offset"] = R, ["limit"] = R, ["fetchFirst"] = R,
        },
        [typeof(P.LimitRowCountContext)] = new() { ["ALL()"] = S, ["rowCount()"] = R },
        [typeof(P.RowCountContext)] = new() { ["INTEGER_VALUE()"] = R, ["QUESTION_MARK()"] = R },
        [typeof(P.OrderByContext)] = new() { ["ORDER()"] = S, ["BY()"] = S, ["sortItem()"] = R },
        [typeof(P.SortItemContext)] = new()
        {
            ["expression()"] = V, ["NULLS()"] = S, ["ASC()"] = R, ["DESC()"] = R, ["FIRST()"] = R, ["LAST()"] = R, ["ordering"] = R, ["nullOrdering"] = R,
        },
        [typeof(P.QueryTermDefaultContext)] = new() { ["queryPrimary()"] = V },
        [typeof(P.SetOperationContext)] = new()
        {
            ["queryTerm()"] = V, ["INTERSECT()"] = R, ["setQuantifier()"] = R, ["corresponding()"] = X, ["UNION()"] = R, ["EXCEPT()"] = R,
            ["left"] = V, ["operator"] = R, ["right"] = V,
        },
        [typeof(P.SetQuantifierContext)] = new() { ["DISTINCT()"] = R, ["ALL()"] = R },
        [typeof(P.QueryPrimaryDefaultContext)] = new() { ["querySpecification()"] = V },
        [typeof(P.TableContext)] = new() { ["TABLE()"] = S, ["qualifiedName()"] = T },
        [typeof(P.InlineTableContext)] = new() { ["VALUES()"] = S, ["expression()"] = V },
        [typeof(P.QuerySpecificationContext)] = new()
        {
            ["SELECT()"] = S, ["selectItem()"] = V, ["setQuantifier()"] = R, ["FROM()"] = S, ["relation()"] = V, ["WHERE()"] = S, ["GROUP()"] = S,
            ["BY()"] = S, ["groupBy()"] = R, ["HAVING()"] = S, ["WINDOW()"] = X, ["windowDefinition()"] = X, ["booleanExpression()"] = V,
            ["where"] = V, ["having"] = V,
        },
        [typeof(P.GroupByAllContext)] = new() { ["ALL()"] = S },
        [typeof(P.GroupByElementsContext)] = new() { ["groupingElement()"] = R, ["setQuantifier()"] = R },
        [typeof(P.SingleGroupingSetContext)] = new() { ["groupingSet()"] = R },
        [typeof(P.RollupContext)] = new() { ["ROLLUP()"] = S, ["groupingSet()"] = R },
        [typeof(P.CubeContext)] = new() { ["CUBE()"] = S, ["groupingSet()"] = R },
        [typeof(P.MultipleGroupingSetsContext)] = new() { ["GROUPING()"] = S, ["SETS()"] = S, ["groupingSet()"] = R },
        [typeof(P.GroupingSetContext)] = new() { ["expression()"] = V },
        [typeof(P.SelectSingleContext)] = new() { ["expression()"] = V, ["identifier()"] = T, ["AS()"] = S },
        [typeof(P.SelectAllContext)] = new() { ["primaryExpression()"] = V, ["ASTERISK()"] = S, ["AS()"] = X, ["columnAliases()"] = X },

        // relations
        [typeof(P.RelationDefaultContext)] = new() { ["sampledRelation()"] = V },
        [typeof(P.SampledRelationContext)] = new()
        {
            ["pivot()"] = R, ["TABLESAMPLE()"] = X, ["sampleType()"] = X, ["expression()"] = X, ["percentage"] = X,
        },
        // Every child other than the relation belongs to the PIVOT or MATCH_RECOGNIZE clause, which is rejected as a whole.
        [typeof(P.PivotContext)] = new()
        {
            ["patternRecognition()"] = R, ["PIVOT()"] = X, ["AS()"] = X, ["BY()"] = X, ["FOR()"] = X, ["GROUP()"] = X, ["IN()"] = X,
            ["columnAliases()"] = X, ["groupBy()"] = X, ["identifier()"] = X, ["pivotAggregation()"] = X, ["pivotColumns()"] = X,
            ["pivotValueGroup()"] = X,
        },
        [typeof(P.PatternRecognitionContext)] = new()
        {
            ["aliasedRelation()"] = V, ["MATCH_RECOGNIZE()"] = X, ["AFTER()"] = X, ["AS()"] = X, ["BY()"] = X, ["DEFINE()"] = X, ["INITIAL()"] = X,
            ["MATCH()"] = X, ["MEASURES()"] = X, ["PARTITION()"] = X, ["PATTERN()"] = X, ["SEEK()"] = X, ["SUBSET()"] = X, ["_expression"] = X,
            ["_partition"] = X, ["columnAliases()"] = X, ["expression()"] = X, ["identifier()"] = X, ["measureDefinition()"] = X, ["orderBy()"] = X,
            ["rowPattern()"] = X, ["rowsPerMatch()"] = X, ["skipTo()"] = X, ["subsetDefinition()"] = X, ["variableDefinition()"] = X,
        },
        [typeof(P.AliasedRelationContext)] = new() { ["relationPrimary()"] = V, ["identifier()"] = T, ["AS()"] = S, ["columnAliases()"] = R },
        [typeof(P.TableNameContext)] = new() { ["qualifiedName()"] = T, ["queryPeriod()"] = X },
        [typeof(P.SubqueryRelationContext)] = new() { ["query()"] = V },
        [typeof(P.LateralContext)] = new() { ["LATERAL()"] = S, ["query()"] = V },
        [typeof(P.ParenthesizedRelationContext)] = new() { ["relation()"] = V },
        [typeof(P.JoinRelationContext)] = new()
        {
            ["relation()"] = V, ["CROSS()"] = R, ["JOIN()"] = S, ["joinType()"] = R, ["joinCriteria()"] = R, ["NATURAL()"] = R, ["sampledRelation()"] = V,
            ["left"] = V, ["right"] = V, ["rightRelation"] = V,
        },
        [typeof(P.JoinTypeContext)] = new() { ["INNER()"] = S, ["LEFT()"] = R, ["OUTER()"] = S, ["RIGHT()"] = R, ["FULL()"] = R },
        [typeof(P.JoinCriteriaContext)] = new() { ["ON()"] = R, ["booleanExpression()"] = V, ["USING()"] = R, ["identifier()"] = T },

        // boolean and value expressions
        [typeof(P.ExpressionContext)] = new() { ["booleanExpression()"] = V },
        [typeof(P.LogicalNotContext)] = new() { ["NOT()"] = S, ["booleanExpression()"] = V },
        [typeof(P.AndContext)] = new() { ["booleanExpression()"] = V, ["AND()"] = S },
        [typeof(P.OrContext)] = new() { ["booleanExpression()"] = V, ["OR()"] = S },
        [typeof(P.PredicatedContext)] = new() { ["valueExpression()"] = V, ["predicate()"] = R, ["_valueExpression"] = S },
        [typeof(P.ComparisonContext)] = new() { ["comparisonOperator()"] = R, ["valueExpression()"] = V, ["right"] = V, ["value"] = S },
        [typeof(P.ComparisonOperatorContext)] = new()
        {
            ["EQ()"] = R, ["NEQ()"] = R, ["LT()"] = R, ["LTE()"] = R, ["GT()"] = R, ["GTE()"] = R,
        },
        [typeof(P.QuantifiedComparisonContext)] = new()
        {
            ["comparisonOperator()"] = R, ["comparisonQuantifier()"] = R, ["query()"] = V, ["value"] = S,
        },
        [typeof(P.ComparisonQuantifierContext)] = new() { ["ALL()"] = R, ["SOME()"] = R, ["ANY()"] = R },
        [typeof(P.BetweenContext)] = new()
        {
            ["BETWEEN()"] = S, ["AND()"] = S, ["valueExpression()"] = V, ["NOT()"] = R, ["ASYMMETRIC()"] = X, ["SYMMETRIC()"] = X,
            ["lower"] = V, ["upper"] = V, ["value"] = S,
        },
        [typeof(P.InListContext)] = new() { ["IN()"] = S, ["NOT()"] = R, ["expression()"] = V, ["value"] = S },
        [typeof(P.InSubqueryContext)] = new() { ["IN()"] = S, ["query()"] = V, ["NOT()"] = R, ["value"] = S },
        [typeof(P.LikeContext)] = new()
        {
            ["LIKE()"] = S, ["valueExpression()"] = V, ["NOT()"] = R, ["ESCAPE()"] = S, ["pattern"] = V, ["escape"] = V, ["value"] = S,
        },
        [typeof(P.NullPredicateContext)] = new() { ["IS()"] = S, ["NULL()"] = S, ["NOT()"] = R, ["value"] = S },
        [typeof(P.BooleanTestContext)] = new()
        {
            ["IS()"] = S, ["TRUE()"] = R, ["FALSE()"] = R, ["UNKNOWN()"] = X, ["NOT()"] = R, ["truthValue"] = R, ["value"] = S,
        },
        [typeof(P.DistinctFromContext)] = new()
        {
            ["IS()"] = S, ["DISTINCT()"] = S, ["FROM()"] = S, ["valueExpression()"] = V, ["NOT()"] = R, ["right"] = V, ["value"] = S,
        },
        [typeof(P.ValueExpressionDefaultContext)] = new() { ["primaryExpression()"] = V },
        [typeof(P.ArithmeticUnaryContext)] = new() { ["valueExpression()"] = V, ["MINUS()"] = R, ["PLUS()"] = R, ["operator"] = R },
        [typeof(P.ArithmeticBinaryContext)] = new()
        {
            ["valueExpression()"] = V, ["ASTERISK()"] = R, ["SLASH()"] = R, ["PERCENT()"] = R, ["PLUS()"] = R, ["MINUS()"] = R,
            ["left"] = V, ["operator"] = R, ["right"] = V,
        },
        [typeof(P.ConcatenationContext)] = new() { ["CONCAT()"] = S, ["valueExpression()"] = V, ["left"] = V, ["right"] = V },

        // primary expressions
        [typeof(P.LiteralsContext)] = new() { ["literal()"] = R },
        [typeof(P.NullLiteralContext)] = new() { ["NULL()"] = S },
        [typeof(P.NumericLiteralContext)] = new() { ["number()"] = T },
        [typeof(P.BooleanLiteralContext)] = new() { ["booleanValue()"] = R },
        [typeof(P.BooleanValueContext)] = new() { ["TRUE()"] = R, ["FALSE()"] = R },
        [typeof(P.StringLiteralContext)] = new() { ["string()"] = R },
        [typeof(P.BasicStringLiteralContext)] = new() { ["STRING()"] = T },
        [typeof(P.TypeConstructorContext)] = new() { ["identifier()"] = T, ["string()"] = R, ["DOUBLE()"] = X, ["PRECISION()"] = X },
        [typeof(P.IntervalLiteralContext)] = new() { ["interval()"] = R },
        [typeof(P.IntervalContext)] = new()
        {
            ["INTERVAL()"] = S, ["string()"] = R, ["intervalQualifier()"] = R, ["PLUS()"] = X, ["MINUS()"] = X, ["sign"] = X,
        },
        [typeof(P.SimpleYearMonthIntervalContext)] = new()
        {
            ["YEAR()"] = T, ["MONTH()"] = T, ["INTEGER_VALUE()"] = X, ["field"] = T, ["precision"] = X,
        },
        [typeof(P.SimpleDayTimeIntervalContext)] = new()
        {
            ["DAY()"] = T, ["HOUR()"] = T, ["MINUTE()"] = T, ["INTEGER_VALUE()"] = X, ["field"] = T, ["precision"] = X,
        },
        [typeof(P.SecondsDayTimeIntervalContext)] = new()
        {
            ["SECOND()"] = T, ["INTEGER_VALUE()"] = X, ["leadingPrecision"] = X, ["fractionalPrecision"] = X,
        },
        [typeof(P.ParameterContext)] = new() { ["QUESTION_MARK()"] = S },
        [typeof(P.ColumnReferenceContext)] = new() { ["identifier()"] = T },
        [typeof(P.DereferenceContext)] = new() { ["primaryExpression()"] = V, ["identifier()"] = T, ["baseExpression"] = V, ["fieldName"] = T },
        [typeof(P.ParenthesizedExpressionContext)] = new() { ["expression()"] = V },
        [typeof(P.SubqueryExpressionContext)] = new() { ["query()"] = V },
        [typeof(P.ExistsContext)] = new() { ["EXISTS()"] = S, ["query()"] = V },
        [typeof(P.SubscriptContext)] = new() { ["primaryExpression()"] = V, ["valueExpression()"] = V, ["value"] = V, ["index"] = V },
        [typeof(P.ArrayConstructorContext)] = new() { ["ARRAY()"] = S, ["expression()"] = V },
        [typeof(P.RowConstructorContext)] = new() { ["expression()"] = V, ["ROW()"] = S, ["fieldConstructor()"] = R },
        [typeof(P.FieldConstructorContext)] = new() { ["expression()"] = V, ["identifier()"] = X, ["AS()"] = X },
        [typeof(P.CastContext)] = new() { ["CAST()"] = S, ["expression()"] = V, ["AS()"] = S, ["type()"] = T, ["TRY_CAST()"] = R },
        [typeof(P.ExtractContext)] = new() { ["EXTRACT()"] = S, ["identifier()"] = T, ["FROM()"] = S, ["valueExpression()"] = V },
        [typeof(P.SimpleCaseContext)] = new()
        {
            ["CASE()"] = S, ["END()"] = S, ["expression()"] = V, ["simpleWhenClause()"] = R, ["ELSE()"] = S, ["operand"] = V, ["elseExpression"] = V,
        },
        [typeof(P.SimpleWhenClauseContext)] = new()
        {
            ["WHEN()"] = S, ["THEN()"] = S, ["predicate()"] = X, ["partial"] = X, ["expression()"] = V, ["condition"] = V, ["result"] = V,
        },
        [typeof(P.SearchedCaseContext)] = new()
        {
            ["CASE()"] = S, ["END()"] = S, ["searchedWhenClause()"] = R, ["ELSE()"] = S, ["expression()"] = V, ["elseExpression"] = V,
        },
        [typeof(P.SearchedWhenClauseContext)] = new() { ["WHEN()"] = S, ["THEN()"] = S, ["expression()"] = V, ["condition"] = V, ["result"] = V },
        [typeof(P.CurrentDateContext)] = new() { ["CURRENT_DATE()"] = S, ["name"] = S },
        [typeof(P.CurrentTimeContext)] = new() { ["CURRENT_TIME()"] = S, ["INTEGER_VALUE()"] = X, ["name"] = S, ["precision"] = X },
        [typeof(P.CurrentTimestampContext)] = new() { ["CURRENT_TIMESTAMP()"] = S, ["INTEGER_VALUE()"] = X, ["name"] = S, ["precision"] = X },
        [typeof(P.LocalTimeContext)] = new() { ["LOCALTIME()"] = S, ["INTEGER_VALUE()"] = X, ["name"] = S, ["precision"] = X },
        [typeof(P.LocalTimestampContext)] = new() { ["LOCALTIMESTAMP()"] = S, ["INTEGER_VALUE()"] = X, ["name"] = S, ["precision"] = X },
        [typeof(P.SubstringContext)] = new() { ["SUBSTRING()"] = S, ["valueExpression()"] = V, ["FROM()"] = S, ["FOR()"] = S },
        [typeof(P.TrimContext)] = new()
        {
            ["TRIM()"] = S, ["valueExpression()"] = V, ["FROM()"] = S, ["trimsSpecification()"] = R, ["trimChar"] = V, ["trimSource"] = V,
        },
        [typeof(P.TrimsSpecificationContext)] = new() { ["LEADING()"] = R, ["TRAILING()"] = R, ["BOTH()"] = R },
        [typeof(P.PositionContext)] = new() { ["POSITION()"] = S, ["valueExpression()"] = V, ["IN()"] = S },
        [typeof(P.GroupingOperationContext)] = new() { ["GROUPING()"] = S, ["qualifiedName()"] = T },

        // function calls and windows
        [typeof(P.FunctionCallContext)] = new()
        {
            ["qualifiedName()"] = T, ["ASTERISK()"] = R, ["processingMode()"] = X, ["filter()"] = R, ["over()"] = R, ["identifier()"] = X,
            ["argument()"] = R, ["orderBy()"] = R, ["setQuantifier()"] = R, ["nullTreatment()"] = X, ["label"] = X,
        },
        [typeof(P.PositionalArgumentContext)] = new() { ["expression()"] = V },
        [typeof(P.FilterContext)] = new() { ["FILTER()"] = S, ["WHERE()"] = S, ["booleanExpression()"] = V },
        [typeof(P.OverContext)] = new() { ["OVER()"] = S, ["identifier()"] = X, ["windowSpecification()"] = R, ["windowName"] = X },
        [typeof(P.WindowSpecificationContext)] = new()
        {
            ["identifier()"] = X, ["existingWindowName"] = X, ["PARTITION()"] = S, ["BY()"] = S, ["expression()"] = V, ["orderBy()"] = R,
            ["windowFrame()"] = R, ["_expression"] = S, ["_partition"] = V,
        },
        [typeof(P.WindowFrameContext)] = new()
        {
            ["frameExtent()"] = R, ["MEASURES()"] = X, ["measureDefinition()"] = X, ["frameExclusion()"] = X, ["AFTER()"] = X, ["MATCH()"] = X,
            ["skipTo()"] = X, ["PATTERN()"] = X, ["rowPattern()"] = X, ["SUBSET()"] = X, ["subsetDefinition()"] = X, ["DEFINE()"] = X,
            ["variableDefinition()"] = X, ["INITIAL()"] = X, ["SEEK()"] = X,
        },
        [typeof(P.FrameExtentContext)] = new()
        {
            ["RANGE()"] = R, ["ROWS()"] = R, ["GROUPS()"] = X, ["BETWEEN()"] = S, ["AND()"] = S, ["frameBound()"] = R,
            ["frameType"] = R, ["start"] = R, ["end"] = R,
        },
        [typeof(P.UnboundedFrameContext)] = new() { ["UNBOUNDED()"] = S, ["PRECEDING()"] = R, ["FOLLOWING()"] = R, ["boundType"] = R },
        [typeof(P.CurrentRowBoundContext)] = new() { ["CURRENT()"] = S, ["ROW()"] = S },
        [typeof(P.BoundedFrameContext)] = new() { ["expression()"] = V, ["PRECEDING()"] = R, ["FOLLOWING()"] = R, ["boundType"] = R },

        // #1966: the governed JSON_VALUE / JSON_EXISTS subset (SqlJsonFunctionBuilder)
        [typeof(P.JsonValueContext)] = new()
        {
            ["JSON_VALUE()"] = S, ["jsonPathInvocation()"] = R, ["RETURNING()"] = S, ["type()"] = T, ["ON()"] = S, ["EMPTY()"] = S, ["ERROR()"] = S,
            ["jsonValueBehavior()"] = R, ["emptyBehavior"] = R, ["errorBehavior"] = R,
        },
        [typeof(P.JsonExistsContext)] = new()
        {
            ["JSON_EXISTS()"] = S, ["jsonPathInvocation()"] = R, ["jsonExistsErrorBehavior()"] = R, ["ON()"] = S, ["ERROR()"] = S,
        },
        [typeof(P.JsonPathInvocationContext)] = new()
        {
            ["jsonValueExpression()"] = R, ["string()"] = R, ["path"] = R, ["AS()"] = X, ["identifier()"] = X, ["pathName"] = X, ["PASSING()"] = X,
            ["jsonArgument()"] = X,
        },
        [typeof(P.JsonValueExpressionContext)] = new() { ["expression()"] = V, ["FORMAT()"] = X, ["jsonRepresentation()"] = X },
        [typeof(P.JsonValueBehaviorContext)] = new() { ["NULL()"] = R, ["ERROR()"] = X, ["DEFAULT()"] = X, ["expression()"] = X },
        [typeof(P.JsonExistsErrorBehaviorContext)] = new() { ["FALSE()"] = R, ["TRUE()"] = X, ["UNKNOWN()"] = X, ["ERROR()"] = X },
    };
}
