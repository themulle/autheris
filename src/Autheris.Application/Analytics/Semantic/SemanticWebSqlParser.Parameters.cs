namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;

/// <summary>Statement parameters of the semantic surface: value normalization, bound filter parameters and row-count parameters.</summary>
public static partial class SemanticWebSqlParser
{
    /// <summary>
    /// A client parameter value is never written into the predicate text: it becomes a gateway filter parameter
    /// (<see cref="TreeFilterClauseBuilder.ParameterPrefix"/>), the one parameter shape a planned table read binds. A null value keeps the
    /// <c>NULL</c> keyword, which carries no data.
    /// </summary>
    private static string BindParameter(object? value, Dictionary<string, object?> usedParams)
    {
        if (value is null)
        {
            return "NULL";
        }

        var name = TreeFilterClauseBuilder.ParameterPrefix + usedParams.Count.ToString(CultureInfo.InvariantCulture);
        usedParams[name] = value;
        return name;
    }

    /// <summary>
    /// The statement parameters as plain scalars (JSON values are unwrapped once, like the table path does before binding). A list value
    /// has no position on the semantic surface, and an object or another non-scalar value is a caller error (both answer 400).
    /// </summary>
    private static Dictionary<string, object?> NormalizeParameterValues(IReadOnlyDictionary<string, object?>? parameters)
    {
        var normalized = new Dictionary<string, object?>(parameters?.Count ?? 0, StringComparer.OrdinalIgnoreCase);
        if (parameters is null)
        {
            return normalized;
        }

        foreach (var (name, value) in parameters)
        {
            if (value is ClientListValue || Autheris.Application.Sql.ListParameters.ListParameterNormalizer.IsListCandidate(value))
            {
                throw new ClientListException(GovernedSqlErrorCodes.ListParamPosition);
            }

            var scalar = WebSqlParameterValues.Normalize(value);
            if (!GovernedSqlExecutionService.IsGatewayScalar(scalar))
            {
                throw new ArgumentException("SQL parameters must be scalar values (string, number, boolean or null).");
            }

            normalized[name] = scalar;
        }

        return normalized;
    }

    [GeneratedRegex(@"(?<kw>\bLIMIT|\bOFFSET|\bFETCH\s+(?:NEXT|FIRST))(?<ws>\s+)__param_(?<name>[A-Za-z0-9_]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RowCountParameterPattern();

    /// <summary>
    /// A bound parameter in a row-count position (<c>LIMIT @n</c>, <c>OFFSET @o</c>, <c>FETCH FIRST @n</c>) is resolved to its validated
    /// non-negative integer, as the semantic surface applies limits and offsets as numbers. Every <c>__param_</c> token of the normalized text
    /// was placed by the parameter normalizer (a client text with the prefix is refused before), so the pattern never matches caller text.
    /// Any other value (text, fraction, negative, out of range, null) answers <c>SQL_SYNTAX_ERROR</c>.
    /// </summary>
    private static string BindRowCountParameters(string normalizedSql, IReadOnlyDictionary<string, object?> parameters)
    {
        if (!normalizedSql.Contains("__param_", StringComparison.OrdinalIgnoreCase))
        {
            return normalizedSql;
        }

        return RowCountParameterPattern().Replace(normalizedSql, match =>
        {
            var value = LookupParameterValue(parameters, match.Groups["name"].Value);
            if (!TryGetRowCount(value, out var count))
            {
                throw new GovernedSqlException(GovernedSqlErrorCodes.SyntaxError, default(TargetSqlDialect));
            }

            return match.Groups["kw"].Value + match.Groups["ws"].Value + count.ToString(CultureInfo.InvariantCulture);
        });
    }

    private static bool TryGetRowCount(object? value, out int count)
    {
        count = 0;
        decimal number;
        switch (value)
        {
            case long l: number = l; break;
            case int i: number = i; break;
            case short sh: number = sh; break;
            case byte b: number = b; break;
            case decimal d: number = d; break;
            case double db when double.IsFinite(db) && Math.Abs(db) <= int.MaxValue: number = (decimal)db; break;
            default: return false;
        }

        if (number < 0 || number > int.MaxValue || decimal.Truncate(number) != number)
        {
            return false;
        }

        count = (int)number;
        return true;
    }

    private static object? LookupParameterValue(IReadOnlyDictionary<string, object?> parameters, string name)
    {
        var trimmed = name.TrimStart('@');
        if (parameters.TryGetValue(trimmed, out var val) || parameters.TryGetValue("@" + trimmed, out val))
        {
            return val;
        }

        foreach (var (k, v) in parameters)
        {
            if (string.Equals(k.TrimStart('@'), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return v;
            }
        }

        return null;
    }
}
