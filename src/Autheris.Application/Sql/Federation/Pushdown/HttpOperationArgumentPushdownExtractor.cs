namespace Autheris.Application.Sql.Federation.Pushdown;

using System;
using System.Collections.Generic;
using System.Globalization;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Nodes;

internal sealed record HttpOperationArgumentExtractionResult(
    IReadOnlyDictionary<string, object?>? OperationArguments,
    IReadOnlyDictionary<ColumnReference, SqlNode>? NonColumnParameterReplacements);

/// <summary>
/// Extracts top-level equality predicates (<c>WHERE param = literal</c> or <c>WHERE param = @clientParam</c>)
/// targeting declared path or query parameters of a declarative HTTP table so WebSQL pushes them into upstream calls.
/// </summary>
internal static class HttpOperationArgumentPushdownExtractor
{
    public static HttpOperationArgumentExtractionResult Extract(
        SqlStatement statement,
        ResolvedSourceTable table,
        TableAccessDecision decision,
        IReadOnlyList<ResolvedSourceTable> allTables,
        IReadOnlyDictionary<string, object?>? clientParameters)
    {
        if (!HttpEndpointParameterRules.IsOperationTable(table.Metadata.Table) ||
            table.Metadata.HttpEndpoint is null)
        {
            return new(null, null);
        }

        var effectiveParameters = HttpEndpointParameterRules.ResolveEffectiveParameters(table.Metadata.HttpEndpoint);
        if (effectiveParameters.Count == 0)
        {
            return new(null, null);
        }

        if (statement is not SelectStatement { Body: QuerySpecification { Where: { } whereExpr } spec })
        {
            return new(null, null);
        }

        var from = TableReferenceNames.Entries(spec.From).ToList();
        var paramByName = new Dictionary<string, HttpEndpointParameter>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in effectiveParameters)
        {
            paramByName.TryAdd(p.Name, p);
        }

        var conjuncts = new List<Expression>();
        SqlConjunctSplitter.FlattenAnd(whereExpr, conjuncts);

        var extractedArgs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var firstReplacementByParam = new Dictionary<string, SqlNode>(StringComparer.OrdinalIgnoreCase);
        var nonColumnReplacements = new Dictionary<ColumnReference, SqlNode>(ReferenceEqualityComparer.Instance);

        foreach (var rawConjunct in conjuncts)
        {
            if (!TryMatchConjunct(UnwrapParentheses(rawConjunct), paramByName, clientParameters, out var colRef, out var httpParam, out var value, out var replacementNode))
            {
                continue;
            }

            if (!MatchesTarget(colRef, from, table, allTables, httpParam.Name))
            {
                continue;
            }

            // Never bypass column protection if the parameter name also names a masked or denied column.
            var catalogColumn = table.Metadata.GetColumn(httpParam.Name);
            if (catalogColumn != null &&
                decision.GetEffectiveColumnAccess(catalogColumn.ColumnName, table.Metadata) != ColumnAccessLevel.Clear)
            {
                continue;
            }

            extractedArgs.TryAdd(httpParam.Name, value);

            if (catalogColumn is null)
            {
                if (!firstReplacementByParam.TryGetValue(httpParam.Name, out var canonicalReplacement))
                {
                    canonicalReplacement = replacementNode;
                    firstReplacementByParam[httpParam.Name] = canonicalReplacement;
                }

                nonColumnReplacements[colRef] = canonicalReplacement;
            }
        }

        return new HttpOperationArgumentExtractionResult(
            extractedArgs.Count > 0 ? extractedArgs : null,
            nonColumnReplacements.Count > 0 ? nonColumnReplacements : null);
    }

    /// <summary>
    /// Matches <c>param = value</c> (either side) for every declared parameter, and <c>param IN (v1, v2, ...)</c> for a repeatable
    /// (array) query parameter with at most <see cref="HttpEndpointParameterRules.MaxRepeatedValues"/> literal or bound values (#1924).
    /// The replacement of an IN list is its first value, so the rewritten predicate stays true for a parameter that is not a column.
    /// </summary>
    private static bool TryMatchConjunct(
        SqlNode expr,
        Dictionary<string, HttpEndpointParameter> paramByName,
        IReadOnlyDictionary<string, object?>? clientParameters,
        out ColumnReference colRef,
        out HttpEndpointParameter httpParam,
        out object? value,
        out SqlNode replacementNode)
    {
        colRef = null!;
        httpParam = null!;
        value = null;
        replacementNode = null!;

        if (expr is InListExpression { IsNotIn: false, Items.Count: > 0 } inList &&
            UnwrapParentheses(inList.Operand) is ColumnReference { Name.Parts.Count: > 0 } inCol &&
            paramByName.TryGetValue(inCol.Name.Parts[^1].Value, out var inParam) &&
            HttpEndpointParameterRules.IsRepeatable(inParam) &&
            inList.Items.Count <= HttpEndpointParameterRules.MaxRepeatedValues)
        {
            var values = new List<object?>(inList.Items.Count);
            SqlNode? firstReplacement = null;
            foreach (var item in inList.Items)
            {
                var itemExpr = UnwrapParentheses(item) as Expression ?? item;
                if (!TryExtractScalarValue(itemExpr, clientParameters, out var itemValue, out var itemReplacement))
                {
                    return false;
                }

                values.Add(itemValue);
                firstReplacement ??= itemReplacement;
            }

            colRef = inCol;
            httpParam = inParam;
            value = values.ToArray();
            replacementNode = firstReplacement!;
            return true;
        }

        if (expr is not BinaryExpression { Operator: BinaryOperator.Equal } eq)
        {
            return false;
        }

        Expression valueExpr;
        if (UnwrapParentheses(eq.Left) is ColumnReference leftCol)
        {
            colRef = leftCol;
            valueExpr = UnwrapParentheses(eq.Right) as Expression ?? eq.Right;
        }
        else if (UnwrapParentheses(eq.Right) is ColumnReference rightCol)
        {
            colRef = rightCol;
            valueExpr = UnwrapParentheses(eq.Left) as Expression ?? eq.Left;
        }
        else
        {
            return false;
        }

        if (colRef.Name.Parts.Count == 0 || !paramByName.TryGetValue(colRef.Name.Parts[^1].Value, out var eqParam))
        {
            return false;
        }

        httpParam = eqParam;
        return TryExtractScalarValue(valueExpr, clientParameters, out value, out replacementNode);
    }

    private static SqlNode UnwrapParentheses(SqlNode node)
    {
        var current = node;
        while (current is ParenthesizedExpression paren)
        {
            current = paren.Expression;
        }

        return current;
    }

    private static bool MatchesTarget(
        ColumnReference colRef,
        List<TableSource> from,
        ResolvedSourceTable table,
        IReadOnlyList<ResolvedSourceTable> allTables,
        string paramName)
    {
        if (colRef.Name.Parts.Count > 1)
        {
            // A named entry of the FROM clause that is known by the qualifier decides; only a derived table passes it on to the table inside.
            var qualifier = TableReferenceNames.QualifierOf(colRef);
            return TableReferenceNames.Selects(qualifier, table) &&
                   !from.Exists(s => s is NamedTableSource named && qualifier.Count == 1 &&
                                     string.Equals(TableReferenceNames.Exposed(named), qualifier[0], StringComparison.OrdinalIgnoreCase) &&
                                     !TableReferenceNames.IsSameReference(named, table.Target));
        }

        // Unqualified reference must not be ambiguous across multiple tables in the query.
        int candidateCount = 0;
        foreach (var candidate in allTables)
        {
            if (candidate.Metadata.GetColumn(paramName) != null ||
                (HttpEndpointParameterRules.IsOperationTable(candidate.Metadata.Table) &&
                 HttpEndpointParameterRules.ResolveEffectiveParameters(candidate.Metadata.HttpEndpoint)
                     .Any(p => string.Equals(p.Name, paramName, StringComparison.OrdinalIgnoreCase))))
            {
                candidateCount++;
            }
        }

        return candidateCount <= 1;
    }

    private static bool TryExtractScalarValue(
        Expression valueExpr,
        IReadOnlyDictionary<string, object?>? clientParameters,
        out object? value,
        out SqlNode replacementNode)
    {
        value = null;
        replacementNode = valueExpr;

        switch (valueExpr)
        {
            case LiteralExpression { Type: LiteralType.Null }:
                return false;

            case LiteralExpression { Type: LiteralType.String, Value: not null } s:
                value = s.Value;
                replacementNode = s;
                return true;

            case LiteralExpression { Type: LiteralType.Boolean, Value: not null } b:
                value = b.Value;
                replacementNode = b;
                return true;

            case LiteralExpression { Type: LiteralType.Integer or LiteralType.Decimal, Value: not null } n:
                if (n.Value is string numStr)
                {
                    if (!TryParseNumber(numStr, out var parsedNum))
                    {
                        return false;
                    }
                    value = parsedNum;
                }
                else
                {
                    value = n.Value;
                }
                replacementNode = n;
                return true;

            case UnaryExpression { Operator: UnaryOperator.Negate, Operand: LiteralExpression { Type: LiteralType.Integer or LiteralType.Decimal, Value: not null } neg }:
                if (neg.Value is long l)
                {
                    value = -l;
                }
                else if (neg.Value is int i)
                {
                    value = -i;
                }
                else if (neg.Value is decimal dec)
                {
                    value = -dec;
                }
                else if (neg.Value is double dbl)
                {
                    value = -dbl;
                }
                else if (neg.Value is string negStr && TryParseNumber("-" + negStr, out var negNum))
                {
                    value = negNum;
                }
                else
                {
                    return false;
                }
                replacementNode = valueExpr;
                return true;

            case ParameterReference or NamedBindMarkerExpression:
                if (!PushdownParameterResolver.TryResolve(valueExpr, clientParameters, out var resolved) || resolved is null)
                {
                    return false;
                }
                value = resolved;
                replacementNode = valueExpr;
                return true;

            default:
                return false;
        }
    }

    private static bool TryParseNumber(string text, out object value)
    {
        if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l))
        {
            value = l;
            return true;
        }

        if (decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d))
        {
            value = d;
            return true;
        }

        if (double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var dbl))
        {
            value = dbl;
            return true;
        }

        value = string.Empty;
        return false;
    }
}
