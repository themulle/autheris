namespace TrinoSqlEngine.Ast.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Globalization;
using System.Security;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// Fail-closed allowlist for user expressions on statements that involve a row policy: only operators and functions
/// that cannot raise a data-dependent error (or run for a data-dependent time) are accepted, every other expression kind is refused.
/// Runs on the user tree only (annotated with column types, without any injected predicate); details: private advisory.
/// </summary>
public static class RowPolicyErrorGuard
{
    public const string Message = "The statement uses an expression that is not permitted on a table with a row policy.";

    /// <summary>
    /// Refuses the statement or returns the family each client bind must conform to (empty when none).
    /// When <paramref name="evaluationFenced"/> is true, every policy-protected table scan in the read statement sits behind a
    /// proven optimizer evaluation fence, so column expressions evaluate only over visible rows while cross-family implicit coercions,
    /// <c>ClientBindFamily</c> checks, and constant-folding hazards remain strictly enforced.
    /// A refusal carries <paramref name="dialect"/> (when given) and the fence mode, so the gateway can answer a dialect-correct hint.
    /// The dialect-specific non-raising forms (<c>TRY_CAST</c>, <c>try_divide</c> and its siblings) are accepted only when
    /// <paramref name="capabilities"/> (or, when absent, the default capability entry of <paramref name="dialect"/>) declares them;
    /// without a dialect they are refused.
    /// </summary>
    public static IReadOnlyDictionary<string, BindFamily> Enforce(
        SqlNode userTree,
        ITableCatalog catalog,
        bool evaluationFenced = false,
        TargetSqlDialect? dialect = null,
        DialectCapabilities? capabilities = null,
        IReadOnlySet<string>? gatewayLikePatternParameters = null)
    {
        ArgumentNullException.ThrowIfNull(userTree);
        ArgumentNullException.ThrowIfNull(catalog);

        var caps = capabilities ?? (dialect is { } d && DialectCapabilityTable.Default.TryGet(d, out var known) ? known : null);
        try
        {
            AstReflection.Walk(userTree, node =>
            {
                if (node is Expression expression && !IsAllowed(expression, evaluationFenced, caps, gatewayLikePatternParameters))
                {
                    throw new RowPolicyExpressionRejectedException();
                }

                return true;
            });

            var coercion = new RowPolicyCoercionGuard(catalog, evaluationFenced, dialect);
            coercion.Visit(userTree);
            return coercion.Requirements;
        }
        catch (RowPolicyExpressionRejectedException) when (dialect is { } target)
        {
            throw new RowPolicyExpressionRejectedException(target, evaluationFenced);
        }
    }

    /// <summary>
    /// Verifies structurally that <paramref name="secured"/> is a read <see cref="SelectStatement"/> and that every
    /// <see cref="QuerySpecification"/> carrying an injected <see cref="SecurityPredicateExpression"/> in its <c>WHERE</c>
    /// or <c>SELECT</c> list is the immediate body of a fenced <see cref="SubqueryTableSource"/>.
    /// </summary>
    internal static bool AreAllPolicyTablesFenced(SqlStatement secured) =>
        secured is SelectStatement select && CheckSelect(select, isSubqueryFenced: false);

    private static bool CheckNodeFenced(SqlNode node, bool enclosingSubqueryFenced)
    {
        while (true)
        {
            switch (node)
            {
                case SecurityPredicateExpression:
                    // Gateway-injected policy predicate (including PolicySubquery); caller expressions cannot sit inside it.
                    return true;
                case ColumnReference
                    or LiteralExpression
                    or ParameterReference
                    or PolicyParameterExpression
                    or NamedBindMarkerExpression
                    or PageOffsetParameterExpression
                    or KeysetSeekParameterExpression
                    or CurrentDateTimeExpression
                    or TypedLiteralExpression
                    or IntervalLiteralExpression
                    or SqlIdentifier
                    or SqlQualifiedName
                    or WildcardSelectItem
                    or NamedTableSource
                    or UsingJoinCondition:
                    return true;
                case ColumnSelectItem col:
                    node = col.Expression;
                    continue;
                case ParenthesizedExpression paren:
                    node = paren.Expression;
                    continue;
                case BinaryExpression binary:
                    if (!CheckNodeFenced(binary.Right, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    node = binary.Left;
                    continue;
                case InListExpression inList:
                    if (!CheckNodeFenced(inList.Operand, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    var items = inList.Items;
                    for (int i = 0; i < items.Count; i++)
                    {
                        if (!CheckNodeFenced(items[i], enclosingSubqueryFenced: false))
                        {
                            return false;
                        }
                    }

                    return true;
                case JoinedTableSource join:
                    if (!CheckNodeFenced(join.Left, enclosingSubqueryFenced: false) ||
                        !CheckNodeFenced(join.Right, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    if (join.Condition is OnJoinCondition on)
                    {
                        node = on.Predicate;
                        continue;
                    }

                    if (join.Condition is null)
                    {
                        return true;
                    }

                    node = join.Condition;
                    continue;
                case SelectStatement select:
                    return CheckSelect(select, isSubqueryFenced: false);
                case SubqueryTableSource sub:
                    return CheckSelect(sub.Subquery, sub.EvaluationFence);
                case QuerySpecification spec:
                    if (!enclosingSubqueryFenced && HasDirectSecurityPredicate(spec))
                    {
                        return false;
                    }

                    if (spec.From is not null && !CheckNodeFenced(spec.From, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    if (spec.Where is not null && !CheckNodeFenced(spec.Where, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    if (spec.GroupBy is not null && !CheckNodeFenced(spec.GroupBy, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    if (spec.Having is not null && !CheckNodeFenced(spec.Having, enclosingSubqueryFenced: false))
                    {
                        return false;
                    }

                    var projections = spec.Projections;
                    for (int i = 0; i < projections.Count; i++)
                    {
                        if (!CheckNodeFenced(projections[i], enclosingSubqueryFenced: false))
                        {
                            return false;
                        }
                    }

                    return true;
                default:
                    foreach (var child in node.EnumerateChildren())
                    {
                        if (!CheckNodeFenced(child, enclosingSubqueryFenced: false))
                        {
                            return false;
                        }
                    }

                    return true;
            }
        }
    }

    private static bool CheckSelect(SelectStatement select, bool isSubqueryFenced)
    {
        if (select.With is not null && !CheckNodeFenced(select.With, enclosingSubqueryFenced: false))
        {
            return false;
        }

        if (select.Body is QuerySpecification spec)
        {
            if (!CheckNodeFenced(spec, enclosingSubqueryFenced: isSubqueryFenced))
            {
                return false;
            }
        }
        else if (!CheckNodeFenced(select.Body, enclosingSubqueryFenced: false))
        {
            return false;
        }

        if (select.OrderBy is not null && !CheckNodeFenced(select.OrderBy, enclosingSubqueryFenced: false))
        {
            return false;
        }

        if (select.Pagination is not null && !CheckNodeFenced(select.Pagination, enclosingSubqueryFenced: false))
        {
            return false;
        }

        return true;
    }

    private static bool HasDirectSecurityPredicate(QuerySpecification spec)
    {
        if (spec.Where is not null && ContainsSecurityPredicateOutsideSubqueries(spec.Where))
        {
            return true;
        }

        var projections = spec.Projections;
        for (int i = 0; i < projections.Count; i++)
        {
            if (ContainsSecurityPredicateOutsideSubqueries(projections[i]))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsSecurityPredicateOutsideSubqueries(SqlNode node)
    {
        while (true)
        {
            switch (node)
            {
                case SecurityPredicateExpression:
                    return true;
                case ColumnReference
                    or LiteralExpression
                    or ParameterReference
                    or PolicyParameterExpression
                    or NamedBindMarkerExpression
                    or PageOffsetParameterExpression
                    or KeysetSeekParameterExpression
                    or CurrentDateTimeExpression
                    or TypedLiteralExpression
                    or IntervalLiteralExpression
                    or SqlIdentifier
                    or SqlQualifiedName
                    or WildcardSelectItem
                    or SelectStatement:
                    return false;
                case ColumnSelectItem col:
                    node = col.Expression;
                    continue;
                case ParenthesizedExpression paren:
                    node = paren.Expression;
                    continue;
                case BinaryExpression binary:
                    if (ContainsSecurityPredicateOutsideSubqueries(binary.Right))
                    {
                        return true;
                    }

                    node = binary.Left;
                    continue;
                case InListExpression inList:
                    if (ContainsSecurityPredicateOutsideSubqueries(inList.Operand))
                    {
                        return true;
                    }

                    var items = inList.Items;
                    for (int i = 0; i < items.Count; i++)
                    {
                        if (ContainsSecurityPredicateOutsideSubqueries(items[i]))
                        {
                            return true;
                        }
                    }

                    return false;
                default:
                    foreach (var child in node.EnumerateChildren())
                    {
                        if (ContainsSecurityPredicateOutsideSubqueries(child))
                        {
                            return true;
                        }
                    }

                    return false;
            }
        }
    }

    private static bool IsAllowed(Expression expression, bool evaluationFenced, DialectCapabilities? caps, IReadOnlySet<string>? gatewayLikePatterns)
    {
        if (!evaluationFenced && RaisesOnRowDataWithoutFence(expression, gatewayLikePatterns))
        {
            return false;
        }

        if (IsAllowedStrict(expression, caps))
        {
            return true;
        }

        return evaluationFenced && (HasColumn(expression) || IsAllowedConstantUnderFence(expression));
    }

    /// <summary>
    /// Forms that the dialects judge only when a row reaches them, so without an evaluation fence the error would depend on hidden rows:
    /// a LIKE pattern that ends in an unpaired escape character or has an escape character before an ordinary character, a LIKE pattern
    /// that is not a literal together with an ESCAPE clause (a bind pattern without ESCAPE is checked when the value is bound), and a
    /// text literal that does not parse as the type of the uuid, json, xml, spatial or interval column it is compared with.
    /// </summary>
    private static bool RaisesOnRowDataWithoutFence(Expression expression, IReadOnlySet<string>? gatewayLikePatterns) => expression switch
    {
        // A pattern the gateway owns is escaped with the clause's escape character by the gateway and cannot be malformed.
        LikeExpression { Escape: not null, Pattern: var owned } when Unwrap(owned) is ParameterReference { Name: var ownedName } && gatewayLikePatterns?.Contains(ownedName) == true => false,
        LikeExpression { Escape: { } escape } like => !(Unwrap(escape) is LiteralExpression { Type: LiteralType.String, Value: string { Length: 1 } e }
            && Unwrap(like.Pattern) is LiteralExpression { Type: LiteralType.String, Value: string text } && LikePatternEscaper.IsWellFormed(text, e[0])),
        LiteralExpression { Type: LiteralType.String, Value: string text, ColumnType: { } columnType } => !ParsesAsColumnType(text, columnType),
        _ => false
    };

    private static bool ParsesAsColumnType(string text, string columnType)
    {
        if (AggregateTypeClasses.Classify(columnType) != AggregateTypeClass.Text || IsPlainTextType(columnType))
        {
            return true;
        }

        var lower = columnType.Trim().ToLowerInvariant();
        return (lower.Contains("uuid", StringComparison.Ordinal) || lower.Contains("guid", StringComparison.Ordinal))
            && Guid.TryParseExact(text, "D", out _);
    }

    private static bool IsPlainTextType(string columnType) =>
        columnType.Trim().ToLowerInvariant().Split('(', '[', ' ')[0].Trim() is "char" or "nchar" or "varchar" or "nvarchar" or "character" or "text"
            or "ntext" or "string" or "clob" or "nclob" or "citext" or "varchar2" or "nvarchar2" or "bpchar" or "name" or "tinytext" or "mediumtext" or "longtext";

    private static bool IsAllowedConstantUnderFence(Expression expression) => expression switch
    {
        ScalarSubqueryExpression or ArrayConstructorExpression => true,
        BinaryExpression b when b.Operator is BinaryOperator.Add or BinaryOperator.Subtract && IsTemporalIntervalBinary(b) => true,
        FunctionCallExpression call when call.Name.Parts.Count == 1
            && call.Name.Parts[0].Value.ToLowerInvariant() is "row_number" or "rank" or "dense_rank" or "ntile" => true,
        _ => false
    };

    private static bool IsTemporalIntervalBinary(BinaryExpression binary) =>
        (binary.Right is IntervalLiteralExpression && IsConstantTemporal(binary.Left)) ||
        (binary.Left is IntervalLiteralExpression && binary.Operator == BinaryOperator.Add && IsConstantTemporal(binary.Right));

    private static bool IsConstantTemporal(Expression expr) => Unwrap(expr) switch
    {
        CurrentDateTimeExpression or TypedLiteralExpression or DateFunctionExpression => true,
        BinaryExpression b when b.Operator is BinaryOperator.Add or BinaryOperator.Subtract => IsTemporalIntervalBinary(b),
        _ => false
    };

    private static bool IsAllowedStrict(Expression expression, DialectCapabilities? caps) => expression switch
    {
        ColumnReference or ParameterReference or NamedBindMarkerExpression or PolicyParameterExpression or PageOffsetParameterExpression or KeysetSeekParameterExpression
                    or KeysetSeekParameterExpression
            or ParenthesizedExpression or CurrentDateTimeExpression or TypedLiteralExpression or IntervalLiteralExpression
            or GroupingOperationExpression or PositionExpression or ExtractExpression or RowValueExpression or ArrayConstructorExpression
            or IsDistinctFromExpression or BetweenExpression or CaseExpression or InListExpression or InSubqueryExpression
            or ExistsExpression or QuantifiedComparisonExpression => true,
        ScalarSubqueryExpression scalar => ReturnsExactlyOneRow(scalar.Subquery),
        LiteralExpression literal => IsConsistentLiteral(literal),
        BinaryExpression binary => IsAllowedBinary(binary),
        UnaryExpression unary => unary.Operator != UnaryOperator.Negate || TryEvaluate(unary, out _),
        LikeExpression like => IsConstant(like.Pattern) && (like.Escape is null || IsConstant(like.Escape)),
        FunctionCallExpression call => IsAllowedFunction(call, caps),
        SubstringExpression sub => IsInt32Literal(sub.Start, allowNegative: true) && (sub.Length is null || IsInt32Literal(sub.Length, allowNegative: false)),
        TrimExpression trim => trim.Characters is null || IsConstant(trim.Characters),
        CastExpression { IsTryCast: true } tryCast => IsNonRaisingTryCast(tryCast, caps),
        CastExpression => true,   // judged by the coercion stage (target family against operand family)
        DateFunctionExpression date => date.Kind == DateFunctionKind.Trunc || !HasColumn(date.Source),
        // Everything else (subscript, unknown node kinds) can raise on row data: refused.
        _ => false
    };

    internal static bool IsSafeAggregateForm(FunctionCallExpression call)
    {
        if (call.Name.Parts.Count != 1 || call.Window is not null || call.Distinct || call.Filter is not null || call.Arguments.Count != 1)
        {
            return false;
        }

        string name = call.Name.Parts[0].Value;
        if (!name.Equals("sum", StringComparison.OrdinalIgnoreCase) &&
            !name.Equals("avg", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return Unwrap(call.Arguments[0]) switch
        {
            CastExpression { IsTryCast: true } tc => IsWideNumericTarget(tc.TargetType) && IsSafeAggregateOperand(tc.Operand),
            CastExpression { IsTryCast: false } wc => IsWideningExactOrFloatTarget(wc.TargetType) && Unwrap(wc.Operand) is ColumnReference,
            _ => false
        };
    }

    internal static bool IsWideningAggregateCast(CastExpression cast) =>
        !cast.IsTryCast && IsWideningExactOrFloatTarget(cast.TargetType) && Unwrap(cast.Operand) is ColumnReference;

    private static bool IsSafeAggregateOperand(Expression operand) => Unwrap(operand) switch
    {
        ColumnReference => true,
        LiteralExpression l => l.Type is LiteralType.Integer or LiteralType.Decimal or LiteralType.Null,
        FunctionCallExpression inner when inner.Name.Parts.Count == 1 && inner.Window is null && inner.Filter is null && !inner.Distinct
            && inner.Name.Parts[0].Value.ToLowerInvariant() is "nullif" or "coalesce"
            && inner.Arguments.Count >= 1
            && inner.Arguments.All(a => IsSafeAggregateOperand(a) || IsConstant(Unwrap(a))) => true,
        _ => false
    };

    private static bool IsWideNumericTarget(string targetType)
    {
        var trimmed = targetType.Trim().ToLowerInvariant();
        if (trimmed is "double" or "double precision" or "float")
        {
            return true;
        }

        return IsWideDecimalType(trimmed);
    }

    private static bool IsWideningExactOrFloatTarget(string targetType)
    {
        var trimmed = targetType.Trim().ToLowerInvariant();
        if (trimmed is "double" or "double precision")
        {
            return true;
        }

        return IsWideDecimalType(trimmed);
    }

    private static bool IsWideDecimalType(string trimmedLower)
    {
        int paren = trimmedLower.IndexOf('(', StringComparison.Ordinal);
        string baseName = (paren >= 0 ? trimmedLower[..paren] : trimmedLower).Trim();
        if (baseName is not ("decimal" or "numeric"))
        {
            return false;
        }

        if (paren < 0)
        {
            return true;
        }

        int close = trimmedLower.IndexOf(")", paren, StringComparison.Ordinal);
        if (close <= paren)
        {
            return false;
        }

        var parts = trimmedLower[(paren + 1)..close].Split(',', StringSplitOptions.TrimEntries);
        return parts.Length is 1 or 2 && int.TryParse(parts[0], CultureInfo.InvariantCulture, out int precision) && precision >= 38;
    }

    /// <summary>A scalar subquery raises on more than one row, except an ungrouped single count, min or max, which is exactly one row.</summary>
    private static bool ReturnsExactlyOneRow(SelectStatement subquery) =>
        subquery.Body is QuerySpecification { GroupBy: null, Projections: [ColumnSelectItem { Expression: FunctionCallExpression { Window: null } call }] }
        && call.Name.Parts.Count == 1 && call.Name.Parts[0].Value.ToLowerInvariant() is "count" or "min" or "max";

    private static bool IsAllowedBinary(BinaryExpression binary) => binary.Operator switch
    {
        BinaryOperator.And or BinaryOperator.Or
            or BinaryOperator.Equal or BinaryOperator.NotEqual or BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual
            or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual => true,
        // A concatenation of row data can exceed a length limit (Oracle), so it is allowed only between constants.
        BinaryOperator.Concat => !HasColumn(binary.Left) && !HasColumn(binary.Right),
        // Arithmetic can overflow: only a literal expression that folds within the 64-bit range (a raising constant could sit behind a row-dependent branch).
        BinaryOperator.Add or BinaryOperator.Subtract or BinaryOperator.Multiply => TryEvaluate(binary, out _),
        BinaryOperator.Divide or BinaryOperator.Modulo => IsSafeDivisor(binary.Right) || IsNullIfOfSafeDivisor(binary.Right),
        _ => false
    };

    /// <summary>
    /// A text literal compared with a numeric (or unrecognised) catalog column is an implicit string-to-number conversion that fails on
    /// row data. The reverse (a number against a text column) is already rejected by the generator.
    /// </summary>
    private static bool IsConsistentLiteral(LiteralExpression literal)
    {
        if (literal.Type != LiteralType.String) return true;
        if (literal.ColumnTypeUnknown) return false;
        return literal.ColumnType is null || ColumnBindAdapter.Classify(literal.ColumnType) != ColumnTypeClass.Numeric;
    }

    private static bool IsAllowedFunction(FunctionCallExpression call, DialectCapabilities? caps)
    {
        if (IsTryArithmetic(call))
        {
            // Returns NULL instead of raising on division by zero and on overflow, on the dialects that declare it; the operands are judged
            // on their own, and the coercion stage requires them to be numeric (a text or date operand is a conversion or date arithmetic).
            return caps is { HasTryArithmetic: true } && call.Arguments.Count == 2 && call.Window is null && call.Filter is null
                && !call.Distinct && call.OrderWithin is null;
        }

        if (call.Name.Parts.Count == 1 && call.Window is null && call.Name.Parts[0].Value.ToLowerInvariant() is "substring" or "substr")
        {
            return call.Arguments.Count is 2 or 3 && IsInt32Literal(call.Arguments[1], allowNegative: true)
                && (call.Arguments.Count == 2 || IsInt32Literal(call.Arguments[2], allowNegative: false));
        }

        // Zone conversion with literal zone names does not fail on valid values; timestamps at the extremes of the type range could
        // still fall outside it after the offset is applied. Accepted: the gateway's time bucketing relies on it.
        if (call.Name.Parts.Count == 1 && call.Window is null && call.Name.Parts[0].Value.Equals("convert_timezone", StringComparison.OrdinalIgnoreCase))
        {
            for (int i = 0; i < call.Arguments.Count - 1; i++)
            {
                if (!IsConstant(call.Arguments[i])) return false;
            }

            return call.Arguments.Count is 2 or 3;
        }

        if (call.Name.Parts.Count == 1 && call.Name.Parts[0].Value.Equals("concat", StringComparison.OrdinalIgnoreCase) && call.Arguments.Any(HasColumn))
        {
            return false;
        }

        if (call.Name.Parts.Count == 1 && call.Window is null && call.Filter is null && !call.Distinct
            && call.Name.Parts[0].Value.Equals("measure", StringComparison.OrdinalIgnoreCase))
        {
            return call.Arguments.Count == 1 && call.Arguments[0] is ColumnReference;
        }

        if (IsSafeAggregateForm(call))
        {
            return true;
        }

        if (call.Name.Parts.Count != 1 || !SqlFunctionPolicy.RowPolicySafeFunctions.Contains(call.Name.Parts[0].Value)) return false;
        if (call.Window is not null && call.Name.Parts[0].Value.ToLowerInvariant() is not ("count" or "min" or "max")) return false;
        return true;
    }

    /// <summary>Folds a literal-only +, -, * or negation with checked semantics; false when an operand is not a number literal or a result leaves the 64-bit range.</summary>
    private static bool TryEvaluate(Expression expression, out decimal value)
    {
        const decimal Limit = 9.2e18m;
        value = 0m;
        switch (Unwrap(expression))
        {
            case LiteralExpression { Type: LiteralType.Integer or LiteralType.Decimal } literal:
                return TryNumber(literal, out value) && Math.Abs(value) < Limit;
            case UnaryExpression { Operator: UnaryOperator.Negate } negate:
                if (!TryEvaluate(negate.Operand, out value)) return false;
                value = -value;
                return true;
            case BinaryExpression { Operator: BinaryOperator.Add or BinaryOperator.Subtract or BinaryOperator.Multiply } binary
                when TryEvaluate(binary.Left, out var left) && TryEvaluate(binary.Right, out var right):
                try
                {
                    value = binary.Operator switch
                    {
                        BinaryOperator.Add => checked(left + right),
                        BinaryOperator.Subtract => checked(left - right),
                        _ => checked(left * right)
                    };
                }
                catch (OverflowException)
                {
                    return false;
                }

                return Math.Abs(value) < Limit;
            default:
                return false;
        }
    }

    internal static bool HasColumn(Expression expression)
    {
        while (true)
        {
            switch (expression)
            {
                case ColumnReference:
                    return true;
                case LiteralExpression
                    or ParameterReference
                    or NamedBindMarkerExpression
                    or PolicyParameterExpression
                    or PageOffsetParameterExpression
                    or KeysetSeekParameterExpression
                    or CurrentDateTimeExpression
                    or TypedLiteralExpression
                    or IntervalLiteralExpression:
                    return false;
                case ParenthesizedExpression p:
                    expression = p.Expression;
                    continue;
                case UnaryExpression u:
                    expression = u.Operand;
                    continue;
                case CastExpression c:
                    expression = c.Operand;
                    continue;
                case ExtractExpression ext:
                    expression = ext.Source;
                    continue;
                case DateFunctionExpression dt:
                    expression = dt.Source;
                    continue;
                case BinaryExpression b:
                    if (HasColumn(b.Right)) return true;
                    expression = b.Left;
                    continue;
                case IsDistinctFromExpression d:
                    if (HasColumn(d.Right)) return true;
                    expression = d.Left;
                    continue;
                case BetweenExpression bt:
                    if (HasColumn(bt.Operand) || HasColumn(bt.Lower)) return true;
                    expression = bt.Upper;
                    continue;
                case LikeExpression lk:
                    if (HasColumn(lk.Operand) || HasColumn(lk.Pattern)) return true;
                    if (lk.Escape is null) return false;
                    expression = lk.Escape;
                    continue;
                case SubstringExpression sub:
                    if (HasColumn(sub.Source) || HasColumn(sub.Start)) return true;
                    if (sub.Length is null) return false;
                    expression = sub.Length;
                    continue;
                case TrimExpression tr:
                    if (HasColumn(tr.Source)) return true;
                    if (tr.Characters is null) return false;
                    expression = tr.Characters;
                    continue;
                case InListExpression inList:
                    if (HasColumn(inList.Operand)) return true;
                    return AnyHasColumn(inList.Items);
                case FunctionCallExpression call:
                    if (AnyHasColumn(call.Arguments)) return true;
                    if (call.Filter is not null && HasColumn(call.Filter)) return true;
                    if (call.OrderWithin is not null && HasColumnInOrderBy(call.OrderWithin)) return true;
                    if (call.Window is not null)
                    {
                        if (call.Window.PartitionBy is not null && AnyHasColumn(call.Window.PartitionBy)) return true;
                        if (call.Window.OrderBy is not null && HasColumnInOrderBy(call.Window.OrderBy)) return true;
                    }
                    return false;
                case CaseExpression c:
                    if (c.Operand is not null && HasColumn(c.Operand)) return true;
                    var clauses = c.WhenClauses;
                    for (int i = 0; i < clauses.Count; i++)
                    {
                        var when = clauses[i];
                        if (HasColumn(when.Condition) || HasColumn(when.Result)) return true;
                    }
                    if (c.ElseResult is null) return false;
                    expression = c.ElseResult;
                    continue;
                default:
                    return AstReflection.Collect<ColumnReference>(expression).Count > 0;
            }
        }
    }

    private static bool AnyHasColumn(IReadOnlyList<Expression> expressions)
    {
        for (int i = 0; i < expressions.Count; i++)
        {
            if (HasColumn(expressions[i])) return true;
        }

        return false;
    }

    private static bool HasColumnInOrderBy(OrderByClause orderBy)
    {
        var elements = orderBy.Elements;
        for (int i = 0; i < elements.Count; i++)
        {
            if (HasColumn(elements[i].Expression)) return true;
        }

        return false;
    }

    private static bool IsConstant(Expression expression) => expression is LiteralExpression or ParameterReference or NamedBindMarkerExpression or PolicyParameterExpression;

    private static Expression Unwrap(Expression expression)
    {
        while (expression is ParenthesizedExpression p)
        {
            expression = p.Expression;
        }

        return expression;
    }

    private static bool TryNumber(Expression expression, out decimal value)
    {
        value = 0m;
        return Unwrap(expression) is LiteralExpression { Type: LiteralType.Integer or LiteralType.Decimal, Value: not null } literal
            && decimal.TryParse(Convert.ToString(literal.Value, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out value);
    }

    /// <summary>
    /// A number literal with magnitude of at least one other than -1: not zero, a fraction cannot turn a bounded value into an overflow, and
    /// -1 overflows the smallest value of a signed integer type.
    /// </summary>
    private static bool IsSafeDivisor(Expression expression) => TryNumber(expression, out var value) && Math.Abs(value) >= 1m && value != -1m;

    /// <summary>
    /// An explicit <c>NULLIF(&lt;divisor&gt;, 0)</c> whose divisor is a safe divisor on its own and whose second operand is a literal zero. A column,
    /// bind or computed divisor is refused even inside <c>NULLIF</c>: it could be a fraction or -1 and overflow on a row the caller cannot see.
    /// </summary>
    private static bool IsNullIfOfSafeDivisor(Expression expression) =>
        Unwrap(expression) is FunctionCallExpression { Arguments.Count: 2, Window: null, Filter: null, Distinct: false } call
        && call.Name.Parts.Count == 1 && call.Name.Parts[0].Value.Equals("nullif", StringComparison.OrdinalIgnoreCase)
        && IsSafeDivisor(call.Arguments[0])
        && TryNumber(call.Arguments[1], out var zero) && zero == 0m;

    /// <summary>The Databricks arithmetic that returns NULL instead of raising (<see cref="DialectCapabilities.HasTryArithmetic"/>).</summary>
    internal static bool IsTryArithmetic(FunctionCallExpression call) =>
        call.Name.Parts.Count == 1 && call.Name.Parts[0].Value.ToLowerInvariant() is "try_divide" or "try_add" or "try_subtract" or "try_multiply";

    /// <summary>
    /// A <c>TRY_CAST</c> on a dialect that has it (<see cref="DialectCapabilities.SupportsTryCast"/>), to a scalar numeric, temporal, boolean or
    /// character type. A conversion to a structured, binary or otherwise unrecognised type is refused: it is not non-raising on every dialect
    /// (SQL Server raises on malformed xml even under <c>TRY_CAST</c>). Without a dialect, <c>TRY_CAST</c> is refused.
    /// </summary>
    private static bool IsNonRaisingTryCast(CastExpression cast, DialectCapabilities? caps)
    {
        if (caps is not { SupportsTryCast: true })
        {
            return false;
        }

        return AggregateTypeClasses.Classify(cast.TargetType) switch
        {
            AggregateTypeClass.Numeric or AggregateTypeClass.Temporal or AggregateTypeClass.Boolean => true,
            // The classifier files json, xml, uuid, spatial and interval types under text as well: only the character types are scalar text.
            AggregateTypeClass.Text => IsCharacterType(cast.TargetType),
            _ => false
        };
    }

    private static bool IsCharacterType(string targetType)
    {
        var lower = targetType.Trim().ToLowerInvariant();
        return lower.Split('(', '[', ' ')[0].Trim() is "char" or "nchar" or "varchar" or "nvarchar" or "character" or "text" or "ntext" or "string"
            or "clob" or "nclob" or "varchar2" or "nvarchar2" or "bpchar";
    }

    /// <summary>An integer literal within the 32-bit range: a larger bound is an overflow that only the rows reaching it would raise.</summary>
    private static bool IsInt32Literal(Expression expression, bool allowNegative) =>
        Unwrap(expression) is LiteralExpression { Type: LiteralType.Integer } && TryNumber(expression, out var value)
        && value >= (allowNegative ? int.MinValue : 0m) && value <= int.MaxValue;
}
