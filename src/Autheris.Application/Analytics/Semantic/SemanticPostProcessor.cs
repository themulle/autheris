namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Describes a single projected output column of a semantic WebSQL query, including whether it is certified.
/// </summary>
public sealed record SemanticProjectionColumn(
    string OutputName,
    Expression Expression,
    bool IsCertified,
    bool IsMetric,
    bool IsWindowOrPostProcess);

/// <summary>
/// Evaluates ad-hoc expressions over semantic metrics and window post-processing (<c>RANK</c>, <c>DENSE_RANK</c>,
/// <c>ROW_NUMBER</c>, <c>SUM(...) OVER (...)</c> / share of total), plus outer <c>view</c> filter/sort/count operations.
/// Every ad-hoc calculation and post-processing column is explicitly marked <c>certified: false</c>.
/// </summary>
public static class SemanticPostProcessor
{
    public static List<Dictionary<string, object?>> ProjectAndPostProcess(
        IReadOnlyList<AggregationGroupRow> enrichedGroups,
        IReadOnlyList<SemanticProjectionColumn> projections,
        IReadOnlyDictionary<string, object?>? parameters)
    {
        ArgumentNullException.ThrowIfNull(enrichedGroups);
        ArgumentNullException.ThrowIfNull(projections);

        // Flatten each group row into a case-insensitive value dictionary (dimensions + metrics + measures).
        var baseRows = new List<Dictionary<string, object?>>(enrichedGroups.Count);
        foreach (var group in enrichedGroups)
        {
            var flat = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, v) in group.GroupKey)
            {
                flat[k] = v;
            }

            foreach (var (k, v) in group.Aggregates)
            {
                flat[k] = v;
            }

            baseRows.Add(flat);
        }

        // Precompute any window functions referenced in projections.
        var windowValues = new Dictionary<Expression, object?[]>(ReferenceEqualityComparer.Instance);
        foreach (var proj in projections)
        {
            CollectAndEvaluateWindows(proj.Expression, baseRows, parameters, windowValues);
        }

        // Project each row in exact projection order.
        var outputRows = new List<Dictionary<string, object?>>(baseRows.Count);
        for (int i = 0; i < baseRows.Count; i++)
        {
            var rowOut = new Dictionary<string, object?>(projections.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var proj in projections)
            {
                rowOut[proj.OutputName] = EvaluateExpression(proj.Expression, baseRows[i], i, parameters, windowValues);
            }

            outputRows.Add(rowOut);
        }

        return outputRows;
    }

    public static List<Dictionary<string, object?>> ApplyFilter(
        List<Dictionary<string, object?>> rows,
        Expression? predicate,
        IReadOnlyDictionary<string, object?>? parameters)
    {
        if (predicate is null || rows.Count == 0)
        {
            return rows;
        }

        var emptyWindows = new Dictionary<Expression, object?[]>(ReferenceEqualityComparer.Instance);
        var result = new List<Dictionary<string, object?>>(rows.Count);
        for (int i = 0; i < rows.Count; i++)
        {
            if (EvaluateBoolean(predicate, rows[i], i, parameters, emptyWindows))
            {
                result.Add(rows[i]);
            }
        }

        return result;
    }

    public static List<Dictionary<string, object?>> ApplyOrderBy(
        List<Dictionary<string, object?>> rows,
        OrderByClause? orderBy,
        IReadOnlyDictionary<string, object?>? parameters)
    {
        if (orderBy is null || orderBy.Elements.Count == 0 || rows.Count <= 1)
        {
            return rows;
        }

        var emptyWindows = new Dictionary<Expression, object?[]>(ReferenceEqualityComparer.Instance);
        var indexed = rows.Select((r, i) => (Row: r, Index: i)).ToList();

        indexed.Sort((a, b) =>
        {
            foreach (var item in orderBy.Elements)
            {
                var leftVal = EvaluateExpression(item.Expression, a.Row, a.Index, parameters, emptyWindows);
                var rightVal = EvaluateExpression(item.Expression, b.Row, b.Index, parameters, emptyWindows);
                int cmp = CompareInOrder(leftVal, rightVal, item);
                if (cmp != 0)
                {
                    return cmp;
                }
            }

            return a.Index.CompareTo(b.Index);
        });

        return indexed.Select(x => x.Row).ToList();
    }

    public static bool ContainsWindowFunction(Expression expr) => expr switch
    {
        FunctionCallExpression fn => fn.Window is not null || fn.Arguments.Any(ContainsWindowFunction),
        BinaryExpression bin => ContainsWindowFunction(bin.Left) || ContainsWindowFunction(bin.Right),
        UnaryExpression un => ContainsWindowFunction(un.Operand),
        ParenthesizedExpression p => ContainsWindowFunction(p.Expression),
        CastExpression c => ContainsWindowFunction(c.Operand),
        CaseExpression cs => (cs.Operand is not null && ContainsWindowFunction(cs.Operand)) ||
                             cs.WhenClauses.Any(w => ContainsWindowFunction(w.Condition) || ContainsWindowFunction(w.Result)) ||
                             (cs.ElseResult is not null && ContainsWindowFunction(cs.ElseResult)),
        _ => false
    };

    private static void CollectAndEvaluateWindows(
        Expression expr,
        List<Dictionary<string, object?>> rows,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        switch (expr)
        {
            case FunctionCallExpression fn when fn.Window is not null:
                if (!windowValues.ContainsKey(fn))
                {
                    windowValues[fn] = EvaluateWindowFunction(fn, rows, parameters, windowValues);
                }

                break;
            case FunctionCallExpression fn:
                foreach (var arg in fn.Arguments)
                {
                    CollectAndEvaluateWindows(arg, rows, parameters, windowValues);
                }

                break;
            case BinaryExpression bin:
                CollectAndEvaluateWindows(bin.Left, rows, parameters, windowValues);
                CollectAndEvaluateWindows(bin.Right, rows, parameters, windowValues);
                break;
            case UnaryExpression un:
                CollectAndEvaluateWindows(un.Operand, rows, parameters, windowValues);
                break;
            case ParenthesizedExpression p:
                CollectAndEvaluateWindows(p.Expression, rows, parameters, windowValues);
                break;
            case CastExpression c:
                CollectAndEvaluateWindows(c.Operand, rows, parameters, windowValues);
                break;
            case CaseExpression cs:
                if (cs.Operand is not null) CollectAndEvaluateWindows(cs.Operand, rows, parameters, windowValues);
                foreach (var w in cs.WhenClauses)
                {
                    CollectAndEvaluateWindows(w.Condition, rows, parameters, windowValues);
                    CollectAndEvaluateWindows(w.Result, rows, parameters, windowValues);
                }

                if (cs.ElseResult is not null) CollectAndEvaluateWindows(cs.ElseResult, rows, parameters, windowValues);
                break;
        }
    }

    private static object?[] EvaluateWindowFunction(
        FunctionCallExpression fn,
        List<Dictionary<string, object?>> rows,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        var results = new object?[rows.Count];
        if (rows.Count == 0)
        {
            return results;
        }

        var window = fn.Window!;
        var funcName = fn.Name.SimpleName.ToLowerInvariant();
        var indexed = rows.Select((r, i) => (Row: r, Index: i)).ToList();

        var partitions = indexed.GroupBy(item =>
        {
            if (window.PartitionBy is not { Count: > 0 })
            {
                return string.Empty;
            }

            return string.Join("\u001f", window.PartitionBy.Select(p =>
            {
                var val = EvaluateExpression(p, item.Row, item.Index, parameters, windowValues);
                return val is null ? "\0" : Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty;
            }));
        }, StringComparer.Ordinal);

        foreach (var partition in partitions)
        {
            var partItems = partition.ToList();
            if (window.OrderBy is { Elements.Count: > 0 } orderBy)
            {
                partItems.Sort((a, b) =>
                {
                    foreach (var item in orderBy.Elements)
                    {
                        var lv = EvaluateExpression(item.Expression, a.Row, a.Index, parameters, windowValues);
                        var rv = EvaluateExpression(item.Expression, b.Row, b.Index, parameters, windowValues);
                        int cmp = CompareInOrder(lv, rv, item);
                        if (cmp != 0)
                        {
                            return cmp;
                        }
                    }

                    return a.Index.CompareTo(b.Index);
                });
            }

            switch (funcName)
            {
                case "row_number":
                    for (int pos = 0; pos < partItems.Count; pos++)
                    {
                        results[partItems[pos].Index] = (long)(pos + 1);
                    }

                    break;

                case "rank":
                case "dense_rank":
                    long rank = 1;
                    long denseRank = 1;
                    for (int pos = 0; pos < partItems.Count; pos++)
                    {
                        if (pos > 0 && !OrderKeysEqual(partItems[pos - 1], partItems[pos], window.OrderBy, parameters, windowValues))
                        {
                            rank = pos + 1;
                            denseRank++;
                        }

                        results[partItems[pos].Index] = funcName == "rank" ? rank : denseRank;
                    }

                    break;

                case "sum":
                    decimal total = 0m;
                    bool hasAny = false;
                    foreach (var item in partItems)
                    {
                        var val = fn.Arguments.Count > 0
                            ? EvaluateExpression(fn.Arguments[0], item.Row, item.Index, parameters, windowValues)
                            : null;
                        if (val is not null)
                        {
                            total += DecimalConversions.ToDecimal(val);
                            hasAny = true;
                        }
                    }

                    foreach (var item in partItems)
                    {
                        results[item.Index] = hasAny ? total : null;
                    }

                    break;

                case "count":
                    long cnt = partItems.Count;
                    foreach (var item in partItems)
                    {
                        results[item.Index] = cnt;
                    }

                    break;

                case "avg":
                    decimal avgSum = 0m;
                    int avgCount = 0;
                    foreach (var item in partItems)
                    {
                        var val = fn.Arguments.Count > 0
                            ? EvaluateExpression(fn.Arguments[0], item.Row, item.Index, parameters, windowValues)
                            : null;
                        if (val is not null)
                        {
                            avgSum += DecimalConversions.ToDecimal(val);
                            avgCount++;
                        }
                    }

                    decimal? avgVal = avgCount > 0 ? Math.Round(avgSum / avgCount, 6) : null;
                    foreach (var item in partItems)
                    {
                        results[item.Index] = avgVal;
                    }

                    break;
            }
        }

        return results;
    }

    private static bool OrderKeysEqual(
        (Dictionary<string, object?> Row, int Index) a,
        (Dictionary<string, object?> Row, int Index) b,
        OrderByClause? orderBy,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        if (orderBy is null || orderBy.Elements.Count == 0)
        {
            return true;
        }

        foreach (var item in orderBy.Elements)
        {
            var lv = EvaluateExpression(item.Expression, a.Row, a.Index, parameters, windowValues);
            var rv = EvaluateExpression(item.Expression, b.Row, b.Index, parameters, windowValues);
            if (CompareValues(lv, rv) != 0)
            {
                return false;
            }
        }

        return true;
    }

    internal static object? EvaluateExpression(
        Expression expr,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        switch (expr)
        {
            case ParenthesizedExpression p:
                return EvaluateExpression(p.Expression, row, rowIndex, parameters, windowValues);

            case LiteralExpression lit:
                return lit.Type == LiteralType.Null ? null : lit.Value;

            case ColumnReference col:
            {
                var leaf = col.Name.SimpleName;
                if (TryResolveParameterPlaceholder(leaf, parameters, out var paramVal))
                {
                    return paramVal;
                }

                if (row.TryGetValue(leaf, out var val))
                {
                    return val;
                }

                var stripped = SemanticEntityJoinPlanner.StripEntityPrefix(leaf);
                return row.TryGetValue(stripped, out var strippedVal) ? strippedVal : null;
            }

            case ParameterReference pr:
                if (parameters is not null && TryLookupParameter(parameters, pr.Name, out var pv))
                {
                    return pv;
                }

                return null;

            case FunctionCallExpression fn when fn.Window is not null:
                return windowValues.TryGetValue(fn, out var arr) && rowIndex < arr.Length ? arr[rowIndex] : null;

            case FunctionCallExpression fn:
                return EvaluateScalarFunction(fn, row, rowIndex, parameters, windowValues);

            case UnaryExpression un:
                return EvaluateUnary(un, row, rowIndex, parameters, windowValues);

            case BinaryExpression bin:
                return EvaluateBinary(bin, row, rowIndex, parameters, windowValues);

            case CastExpression cast:
                return EvaluateExpression(cast.Operand, row, rowIndex, parameters, windowValues);

            case CaseExpression cs:
                return EvaluateCase(cs, row, rowIndex, parameters, windowValues);

            case InListExpression inList:
            {
                var operand = EvaluateExpression(inList.Operand, row, rowIndex, parameters, windowValues);
                if (operand is null) return false;
                bool matched = inList.Items.Any(it => CompareValues(operand, EvaluateExpression(it, row, rowIndex, parameters, windowValues)) == 0);
                return inList.IsNotIn ? !matched : matched;
            }

            case BetweenExpression between:
            {
                var val = EvaluateExpression(between.Operand, row, rowIndex, parameters, windowValues);
                var lo = EvaluateExpression(between.Lower, row, rowIndex, parameters, windowValues);
                var hi = EvaluateExpression(between.Upper, row, rowIndex, parameters, windowValues);
                if (val is null || lo is null || hi is null) return false;
                bool inRange = CompareValues(val, lo) >= 0 && CompareValues(val, hi) <= 0;
                return between.IsNotBetween ? !inRange : inRange;
            }

            case LikeExpression like:
            {
                var val = EvaluateExpression(like.Operand, row, rowIndex, parameters, windowValues);
                var pat = EvaluateExpression(like.Pattern, row, rowIndex, parameters, windowValues);
                if (val is null || pat is null) return false;
                char escapeChar = '\\';
                if (like.Escape is not null)
                {
                    var esc = Convert.ToString(
                        EvaluateExpression(like.Escape, row, rowIndex, parameters, windowValues),
                        CultureInfo.InvariantCulture);
                    if (esc is { Length: 1 })
                    {
                        escapeChar = esc[0];
                    }
                }

                bool matched = MatchSqlLike(
                    Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty,
                    Convert.ToString(pat, CultureInfo.InvariantCulture) ?? string.Empty,
                    escapeChar);
                return like.IsNotLike ? !matched : matched;
            }

            default:
                return null;
        }
    }

    private static object? EvaluateScalarFunction(
        FunctionCallExpression fn,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        var name = fn.Name.SimpleName.ToLowerInvariant();
        switch (name)
        {
            case "measure" when fn.Arguments.Count == 1:
                return EvaluateExpression(fn.Arguments[0], row, rowIndex, parameters, windowValues);

            case "coalesce":
                foreach (var arg in fn.Arguments)
                {
                    var v = EvaluateExpression(arg, row, rowIndex, parameters, windowValues);
                    if (v is not null) return v;
                }

                return null;

            case "nullif" when fn.Arguments.Count == 2:
            {
                var a = EvaluateExpression(fn.Arguments[0], row, rowIndex, parameters, windowValues);
                var b = EvaluateExpression(fn.Arguments[1], row, rowIndex, parameters, windowValues);
                return CompareValues(a, b) == 0 ? null : a;
            }

            case "round" when fn.Arguments.Count is 1 or 2:
            {
                var val = EvaluateExpression(fn.Arguments[0], row, rowIndex, parameters, windowValues);
                if (val is null) return null;
                int digits = fn.Arguments.Count == 2
                    ? Convert.ToInt32(EvaluateExpression(fn.Arguments[1], row, rowIndex, parameters, windowValues) ?? 0, CultureInfo.InvariantCulture)
                    : 0;
                return Math.Round(DecimalConversions.ToDecimal(val), Math.Clamp(digits, 0, 10));
            }

            case "abs" when fn.Arguments.Count == 1:
            {
                var val = EvaluateExpression(fn.Arguments[0], row, rowIndex, parameters, windowValues);
                return val is null ? null : Math.Abs(DecimalConversions.ToDecimal(val));
            }

            default:
                return null;
        }
    }

    private static object? EvaluateUnary(
        UnaryExpression un,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        var val = EvaluateExpression(un.Operand, row, rowIndex, parameters, windowValues);
        return un.Operator switch
        {
            UnaryOperator.IsNull => val is null,
            UnaryOperator.IsNotNull => val is not null,
            UnaryOperator.Not => val is bool b ? !b : null,
            UnaryOperator.Negate => val is null ? null : -DecimalConversions.ToDecimal(val),
            _ => null
        };
    }

    private static object? EvaluateBinary(
        BinaryExpression bin,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        if (bin.Operator == BinaryOperator.And)
        {
            return EvaluateBoolean(bin.Left, row, rowIndex, parameters, windowValues) &&
                   EvaluateBoolean(bin.Right, row, rowIndex, parameters, windowValues);
        }

        if (bin.Operator == BinaryOperator.Or)
        {
            return EvaluateBoolean(bin.Left, row, rowIndex, parameters, windowValues) ||
                   EvaluateBoolean(bin.Right, row, rowIndex, parameters, windowValues);
        }

        var left = EvaluateExpression(bin.Left, row, rowIndex, parameters, windowValues);
        var right = EvaluateExpression(bin.Right, row, rowIndex, parameters, windowValues);

        if (left is null || right is null)
        {
            return null;
        }

        return bin.Operator switch
        {
            BinaryOperator.Equal => CompareValues(left, right) == 0,
            BinaryOperator.NotEqual => CompareValues(left, right) != 0,
            BinaryOperator.LessThan => CompareValues(left, right) < 0,
            BinaryOperator.LessThanOrEqual => CompareValues(left, right) <= 0,
            BinaryOperator.GreaterThan => CompareValues(left, right) > 0,
            BinaryOperator.GreaterThanOrEqual => CompareValues(left, right) >= 0,
            BinaryOperator.Add => DecimalConversions.ToDecimal(left) + DecimalConversions.ToDecimal(right),
            BinaryOperator.Subtract => DecimalConversions.ToDecimal(left) - DecimalConversions.ToDecimal(right),
            BinaryOperator.Multiply => DecimalConversions.ToDecimal(left) * DecimalConversions.ToDecimal(right),
            BinaryOperator.Divide => DecimalConversions.ToDecimal(right) == 0m
                ? (object?)null
                : Math.Round(DecimalConversions.ToDecimal(left) / DecimalConversions.ToDecimal(right), 6),
            BinaryOperator.Modulo => DecimalConversions.ToDecimal(right) == 0m
                ? (object?)null
                : DecimalConversions.ToDecimal(left) % DecimalConversions.ToDecimal(right),
            BinaryOperator.Concat => $"{Convert.ToString(left, CultureInfo.InvariantCulture)}{Convert.ToString(right, CultureInfo.InvariantCulture)}",
            _ => null
        };
    }

    private static object? EvaluateCase(
        CaseExpression cs,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues)
    {
        var operand = cs.Operand is not null
            ? EvaluateExpression(cs.Operand, row, rowIndex, parameters, windowValues)
            : null;

        foreach (var when in cs.WhenClauses)
        {
            bool matched = cs.Operand is not null
                ? CompareValues(operand, EvaluateExpression(when.Condition, row, rowIndex, parameters, windowValues)) == 0
                : EvaluateBoolean(when.Condition, row, rowIndex, parameters, windowValues);
            if (matched)
            {
                return EvaluateExpression(when.Result, row, rowIndex, parameters, windowValues);
            }
        }

        return cs.ElseResult is not null
            ? EvaluateExpression(cs.ElseResult, row, rowIndex, parameters, windowValues)
            : null;
    }

    private static bool EvaluateBoolean(
        Expression expr,
        IReadOnlyDictionary<string, object?> row,
        int rowIndex,
        IReadOnlyDictionary<string, object?>? parameters,
        Dictionary<Expression, object?[]> windowValues) =>
        EvaluateExpression(expr, row, rowIndex, parameters, windowValues) is true;

    private static bool TryResolveParameterPlaceholder(
        string identifier,
        IReadOnlyDictionary<string, object?>? parameters,
        out object? value)
    {
        const string prefix = "__param_";
        if (parameters is not null && identifier.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            var paramName = identifier[prefix.Length..];
            return TryLookupParameter(parameters, paramName, out value);
        }

        value = null;
        return false;
    }

    private static bool TryLookupParameter(
        IReadOnlyDictionary<string, object?> parameters,
        string name,
        out object? value)
    {
        var trimmed = name.TrimStart('@');
        if (parameters.TryGetValue(trimmed, out value) || parameters.TryGetValue("@" + trimmed, out value))
        {
            return true;
        }

        foreach (var (k, v) in parameters)
        {
            if (string.Equals(k.TrimStart('@'), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    /// <summary>The order of two values under one ORDER BY item. A stated NULLS FIRST or NULLS LAST decides about NULL whatever the direction is; without it NULL is the smallest value.</summary>
    private static int CompareInOrder(object? left, object? right, OrderByElement item)
    {
        if (item.NullOrder != NullOrdering.Default && (left is null) != (right is null))
        {
            return (left is null) == (item.NullOrder == NullOrdering.First) ? -1 : 1;
        }

        var cmp = CompareValues(left, right);
        return item.Direction == SortDirection.Descending ? -cmp : cmp;
    }

    internal static int CompareValues(object? left, object? right)
    {
        if (ReferenceEquals(left, right)) return 0;
        if (left is null) return -1;
        if (right is null) return 1;

        if (IsNumeric(left) && IsNumeric(right))
        {
            return DecimalConversions.ToDecimal(left).CompareTo(DecimalConversions.ToDecimal(right));
        }

        if (left is DateTimeOffset ldto && right is DateTimeOffset rdto) return ldto.CompareTo(rdto);
        if (left is DateTime ldt && right is DateTime rdt) return ldt.CompareTo(rdt);
        if (left is DateOnly ld && right is DateOnly rd) return ld.CompareTo(rd);
        if ((IsTemporalObjectOrIsoDate(left) || IsTemporalObjectOrIsoDate(right)) &&
            SemanticTimeGrainHelper.TryParseTemporalValue(left, out var lTemporal) &&
            SemanticTimeGrainHelper.TryParseTemporalValue(right, out var rTemporal))
        {
            return lTemporal.CompareTo(rTemporal);
        }
        if (left is bool lb && right is bool rb) return lb.CompareTo(rb);

        return string.Compare(
            Convert.ToString(left, CultureInfo.InvariantCulture),
            Convert.ToString(right, CultureInfo.InvariantCulture),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsNumeric(object value) =>
        value is byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal;

    private static bool IsTemporalObjectOrIsoDate(object value)
    {
        if (value is DateTimeOffset or DateTime or DateOnly)
        {
            return true;
        }

        if (value is string s && s.Length >= 10)
        {
            return char.IsDigit(s[0]) && char.IsDigit(s[1]) && char.IsDigit(s[2]) && char.IsDigit(s[3]) &&
                   s[4] == '-' && char.IsDigit(s[5]) && char.IsDigit(s[6]) && s[7] == '-' &&
                   char.IsDigit(s[8]) && char.IsDigit(s[9]);
        }

        return false;
    }

    internal static bool MatchSqlLike(string input, string pattern, char escapeChar = '\\')
    {
        int t = 0;
        int p = 0;
        int starP = -1;
        int starT = 0;

        while (t < input.Length)
        {
            if (p < pattern.Length)
            {
                char pc = pattern[p];
                if (pc == '%')
                {
                    while (p + 1 < pattern.Length && pattern[p + 1] == '%')
                    {
                        p++;
                    }

                    starP = p;
                    starT = t;
                    p++;
                    continue;
                }

                if (pc == '_')
                {
                    p++;
                    t++;
                    continue;
                }

                if (pc == escapeChar && p + 1 < pattern.Length)
                {
                    if (CharsEqualOrdinalIgnoreCase(input, t, pattern, p + 1, pattern[p + 1]))
                    {
                        p += 2;
                        t++;
                        continue;
                    }
                }
                else if (CharsEqualOrdinalIgnoreCase(input, t, pattern, p, pc))
                {
                    p++;
                    t++;
                    continue;
                }
            }

            if (starP != -1)
            {
                p = starP + 1;
                starT++;
                t = starT;
                continue;
            }

            return false;
        }

        while (p < pattern.Length && pattern[p] == '%')
        {
            p++;
        }

        return p == pattern.Length;
    }

    private static bool CharsEqualOrdinalIgnoreCase(
        string input,
        int inputIndex,
        string pattern,
        int patternIndex,
        char patternChar) =>
        input[inputIndex] == patternChar ||
        input.AsSpan(inputIndex, 1).Equals(pattern.AsSpan(patternIndex, 1), StringComparison.OrdinalIgnoreCase);

    internal static bool TryMapOrderByToMeasureStage(
        SemanticQueryPlan plan,
        bool hasCumulativeOrOffsetMetrics,
        out IReadOnlyList<TableOrderBy>? mappedOrderBy)
    {
        if (hasCumulativeOrOffsetMetrics)
        {
            mappedOrderBy = null;
            return false;
        }

        if (plan.OrderBy is not { Count: > 0 })
        {
            mappedOrderBy = null;
            return true;
        }

        var mapped = new List<TableOrderBy>(plan.OrderBy.Count);
        foreach (var o in plan.OrderBy)
        {
            var dimMatch = plan.GroupByDimensions.FirstOrDefault(d => string.Equals(d, o.Column, StringComparison.OrdinalIgnoreCase));
            if (dimMatch is not null)
            {
                mapped.Add(o with { Column = dimMatch });
                continue;
            }

            var measureKey = plan.RequiredMeasures.Keys.FirstOrDefault(m => string.Equals(m, o.Column, StringComparison.OrdinalIgnoreCase));
            if (measureKey is not null)
            {
                mapped.Add(o with { Column = measureKey });
                continue;
            }

            // Simple single-measure metrics map directly to their underlying measure alias at the backend stage.
            var metric = plan.RequestedMetrics.FirstOrDefault(m =>
                string.Equals(m.Name, o.Column, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrWhiteSpace(m.Type) || string.Equals(m.Type, "simple", StringComparison.OrdinalIgnoreCase)) &&
                m.Measures.Count == 1);
            if (metric is not null)
            {
                var underlyingMeasure = plan.RequiredMeasures.Keys.FirstOrDefault(m => string.Equals(m, metric.Measures[0], StringComparison.OrdinalIgnoreCase));
                if (underlyingMeasure is not null)
                {
                    mapped.Add(o with { Column = underlyingMeasure });
                    continue;
                }
            }

            mappedOrderBy = null;
            return false;
        }

        mappedOrderBy = mapped;
        return true;
    }

    internal static string? BuildSqlOrderByClause(
        SemanticQueryPlan plan,
        bool hasCumulativeOrOffsetMetrics,
        Func<string, string> quoteIdentifier)
    {
        if (TryMapOrderByToMeasureStage(plan, hasCumulativeOrOffsetMetrics, out var mappedOrderBy) &&
            mappedOrderBy is { Count: > 0 })
        {
            return string.Join(", ", mappedOrderBy.Select(o => $"{quoteIdentifier(o.Column)}{(o.Descending ? " DESC" : " ASC")}"));
        }

        if (plan.GroupByDimensions.Count > 0)
        {
            return string.Join(", ", plan.GroupByDimensions.Select(quoteIdentifier));
        }

        return null;
    }

    internal static (IReadOnlyList<AggregationGroupRow> Rows, bool LimitTruncated) ApplyOrderAndLimit(
        IReadOnlyList<AggregationGroupRow> rows,
        IReadOnlyList<TableOrderBy>? orderBy,
        int? limit)
    {
        IEnumerable<AggregationGroupRow> seq = rows;
        if (orderBy is { Count: > 0 } && rows.Count > 1)
        {
            var list = rows.ToList();
            list.Sort((a, b) =>
            {
                foreach (var o in orderBy)
                {
                    a.Aggregates.TryGetValue(o.Column, out var av);
                    if (av is null) a.GroupKey.TryGetValue(o.Column, out av);

                    b.Aggregates.TryGetValue(o.Column, out var bv);
                    if (bv is null) b.GroupKey.TryGetValue(o.Column, out bv);

                    int cmp = CompareValues(av, bv);
                    if (cmp != 0)
                    {
                        return o.Descending ? -cmp : cmp;
                    }
                }

                return 0;
            });
            seq = list;
        }

        bool limitTruncated = false;
        if (limit is > 0)
        {
            var orderedList = seq as IReadOnlyList<AggregationGroupRow> ?? seq.ToList();
            if (orderedList.Count > limit.Value)
            {
                limitTruncated = true;
                seq = orderedList.Take(limit.Value).ToList();
            }
            else
            {
                seq = orderedList;
            }
        }

        return (seq as IReadOnlyList<AggregationGroupRow> ?? seq.ToList(), limitTruncated);
    }
}
