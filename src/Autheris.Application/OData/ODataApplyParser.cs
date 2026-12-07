namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using Autheris.Application.Analytics;
using Autheris.Application.Common;

/// <summary>The supported shape of an OData <c>$apply</c>: an optional <c>filter</c> step, then one <c>groupby</c> or <c>aggregate</c>.</summary>
public sealed record ODataApplyPlan(string? Filter, IReadOnlyList<string> GroupBy, IReadOnlyList<AggregateSelection> Aggregates);

/// <summary>Raised for an <c>$apply</c> the parser refuses: <see cref="NotImplemented"/> for a valid but unsupported construct, else a syntax error.</summary>
public sealed class ODataApplyException(bool notImplemented, string message) : Exception(message)
{
    public bool NotImplemented { get; } = notImplemented;
}

/// <summary>
/// Parses the subset of the OData Data Aggregation extension that maps onto the governed aggregation:
/// <c>[filter(&lt;expr&gt;)/]groupby((p1,p2)[,aggregate(...)])</c> or <c>[filter(&lt;expr&gt;)/]aggregate(...)</c>, with aggregate items
/// <c>p with sum|average|min|max|countdistinct as Alias</c> and <c>$count as Alias</c>. Every other transformation is refused as not implemented,
/// never ignored. The parser only splits text; column checks are left to the aggregation service.
/// </summary>
public static class ODataApplyParser
{
    /// <summary>Upper bound of the option text, the grouping properties and the aggregate items.</summary>
    internal const int MaxLength = 4096;
    internal const int MaxItems = 32;

    public static ODataApplyPlan Parse(string apply)
    {
        if (string.IsNullOrWhiteSpace(apply))
        {
            throw Syntax("The query option '$apply' must not be empty.");
        }

        if (apply.Length > MaxLength)
        {
            throw Syntax($"The query option '$apply' must not exceed {MaxLength} characters.");
        }

        var steps = SplitTopLevel(apply.Trim(), '/');
        string? filter = null;
        var index = 0;
        if (steps.Count > 1)
        {
            var (firstName, firstArgs) = ParseCall(steps[0]);
            if (!string.Equals(firstName, "filter", StringComparison.Ordinal) || steps.Count > 2)
            {
                throw NotSupported();
            }

            if (string.IsNullOrWhiteSpace(firstArgs))
            {
                throw Syntax("The 'filter' transformation in '$apply' needs an expression.");
            }

            filter = firstArgs.Trim();
            index = 1;
        }

        var (name, args) = ParseCall(steps[index]);
        return name switch
        {
            "groupby" => ParseGroupBy(args, filter),
            "aggregate" => new ODataApplyPlan(filter, [], ParseAggregates(args, groupBy: [])),
            _ => throw NotSupported()
        };
    }

    private static ODataApplyPlan ParseGroupBy(string args, string? filter)
    {
        var parts = SplitTopLevel(args, ',');
        if (parts.Count is < 1 or > 2)
        {
            throw Syntax("The 'groupby' transformation in '$apply' takes a property list and an optional 'aggregate'.");
        }

        var list = parts[0].Trim();
        if (list.Length < 2 || list[0] != '(' || list[^1] != ')')
        {
            throw Syntax("The 'groupby' transformation in '$apply' needs a parenthesized property list.");
        }

        var groupBy = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in list[1..^1].Split(','))
        {
            var property = raw.Trim();
            if (property.Contains('/', StringComparison.Ordinal))
            {
                // Grouping by a navigation path is not supported.
                throw NotSupported();
            }

            if (!SqlIdentifierGuard.IsValidIdentifier(property, maxLength: null))
            {
                throw Syntax("The 'groupby' property list in '$apply' contains an invalid property.");
            }

            if (!seen.Add(property))
            {
                throw Syntax("A property appears more than once in the 'groupby' list of '$apply'.");
            }

            groupBy.Add(property);
        }

        if (groupBy.Count > MaxItems)
        {
            throw Syntax($"The 'groupby' list of '$apply' must not exceed {MaxItems} properties.");
        }

        IReadOnlyList<AggregateSelection> aggregates = [];
        if (parts.Count == 2)
        {
            var (name, aggregateArgs) = ParseCall(parts[1]);
            if (!string.Equals(name, "aggregate", StringComparison.Ordinal))
            {
                throw NotSupported();
            }

            aggregates = ParseAggregates(aggregateArgs, groupBy);
        }

        return new ODataApplyPlan(filter, groupBy, aggregates);
    }

    private static List<AggregateSelection> ParseAggregates(string args, IReadOnlyList<string> groupBy)
    {
        var items = SplitTopLevel(args, ',');
        if (items.Count == 0 || items.Count > MaxItems)
        {
            throw Syntax($"The 'aggregate' transformation in '$apply' takes 1 to {MaxItems} items.");
        }

        var aliases = new HashSet<string>(groupBy, StringComparer.OrdinalIgnoreCase);
        var result = new List<AggregateSelection>(items.Count);
        foreach (var item in items)
        {
            var tokens = item.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            AggregateSelection selection;
            if (tokens.Length == 3 && tokens[0] == "$count" && tokens[1] == "as")
            {
                selection = new AggregateSelection(AggregateFunction.Count, null, Alias(tokens[2], aliases));
            }
            else if (tokens.Length == 5 && tokens[1] == "with" && tokens[3] == "as")
            {
                if (tokens[0].Contains('/', StringComparison.Ordinal) || tokens[0].Contains('(', StringComparison.Ordinal))
                {
                    throw NotSupported();
                }

                if (!SqlIdentifierGuard.IsValidIdentifier(tokens[0], maxLength: null))
                {
                    throw Syntax("An 'aggregate' item of '$apply' names an invalid property.");
                }

                var function = tokens[2] switch
                {
                    "sum" => AggregateFunction.Sum,
                    "average" => AggregateFunction.Avg,
                    "min" => AggregateFunction.Min,
                    "max" => AggregateFunction.Max,
                    "countdistinct" => AggregateFunction.CountDistinct,
                    _ => throw NotSupported()
                };
                selection = new AggregateSelection(function, tokens[0], Alias(tokens[4], aliases));
            }
            else if ((tokens.Length > 0 && tokens[0] == "$count") || (tokens.Length > 1 && tokens[1] == "with" && !item.Contains('(', StringComparison.Ordinal)))
            {
                throw Syntax("An 'aggregate' item of '$apply' must have the form 'property with method as Alias' or '$count as Alias'.");
            }
            else
            {
                // Custom aggregates, 'from' clauses and expressions are not supported.
                throw NotSupported();
            }

            result.Add(selection);
        }

        return result;
    }

    private static string Alias(string alias, HashSet<string> used)
    {
        if (!SqlIdentifierGuard.IsValidIdentifier(alias, maxLength: 128))
        {
            throw Syntax("An 'aggregate' alias of '$apply' is not a valid name.");
        }

        if (!used.Add(alias))
        {
            throw Syntax("An 'aggregate' alias of '$apply' is used more than once or equals a grouping property.");
        }

        return alias;
    }

    /// <summary>Splits <c>name(args)</c>; the closing parenthesis must end the text.</summary>
    private static (string Name, string Args) ParseCall(string text)
    {
        var trimmed = text.Trim();
        var open = trimmed.IndexOf('(', StringComparison.Ordinal);
        if (open <= 0 || trimmed[^1] != ')')
        {
            throw Syntax("A transformation of '$apply' must have the form 'name(arguments)'.");
        }

        var name = trimmed[..open].Trim();
        if (!SqlIdentifierGuard.IsValidIdentifier(name, maxLength: 64))
        {
            throw Syntax("A transformation of '$apply' has an invalid name.");
        }

        var args = trimmed[(open + 1)..^1];
        if (SplitTopLevel(args, ')').Count > 1)
        {
            throw Syntax("The parentheses of '$apply' are unbalanced.");
        }

        return (name, args);
    }

    /// <summary>
    /// Splits at <paramref name="separator"/> outside parentheses and single-quoted literals (<c>''</c> escapes a quote). Unbalanced
    /// parentheses or an open literal are a syntax error.
    /// </summary>
    private static List<string> SplitTopLevel(string text, char separator)
    {
        var parts = new List<string>();
        var depth = 0;
        var inLiteral = false;
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inLiteral)
            {
                if (c == '\'')
                {
                    if (i + 1 < text.Length && text[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        inLiteral = false;
                    }
                }

                continue;
            }

            switch (c)
            {
                case '\'':
                    inLiteral = true;
                    break;
                case '(':
                    depth++;
                    break;
                case ')':
                    if (separator == ')' && depth == 0)
                    {
                        parts.Add(text[start..i]);
                        start = i + 1;
                        break;
                    }

                    if (--depth < 0)
                    {
                        throw Syntax("The parentheses of '$apply' are unbalanced.");
                    }

                    break;
                default:
                    if (c == separator && depth == 0)
                    {
                        parts.Add(text[start..i]);
                        start = i + 1;
                    }

                    break;
            }
        }

        if (inLiteral || depth != 0)
        {
            throw Syntax("The parentheses or quotes of '$apply' are unbalanced.");
        }

        parts.Add(text[start..]);
        if (separator != ')' && parts.Exists(p => string.IsNullOrWhiteSpace(p)))
        {
            throw Syntax("The query option '$apply' contains an empty step or item.");
        }

        return parts;
    }

    private static ODataApplyException Syntax(string message) => new(notImplemented: false, message);

    private static ODataApplyException NotSupported() => new(notImplemented: true, ODataErrorCodes.NotImplementedMessage);
}
