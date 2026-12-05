namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Autheris.Domain.Model;

public static partial class MetricViewConsistencyChecker
{
    internal static bool FiltersEquivalent(
        string? viewFilter,
        string? metricFilter,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (string.IsNullOrWhiteSpace(viewFilter) && string.IsNullOrWhiteSpace(metricFilter))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(viewFilter) != string.IsNullOrWhiteSpace(metricFilter))
        {
            return false;
        }

        var viewResult = SemanticDbtFilterTemplate.CleanAndResolve(
            viewFilter!,
            anchorModel,
            allModels,
            preserveEntityPrefixForCrossModel: true);
        var metricResult = SemanticDbtFilterTemplate.CleanAndResolve(
            metricFilter!,
            anchorModel,
            allModels,
            preserveEntityPrefixForCrossModel: true);

        if (viewResult.HasUnreachableReference || metricResult.HasUnreachableReference)
        {
            return false;
        }

        if (HasConflictingEntityPrefixes(viewResult.TemplateRefs, metricResult.TemplateRefs, allModels))
        {
            return false;
        }

        return AreSqlFiltersTokenEquivalent(viewResult.CleanedSql, metricResult.CleanedSql);
    }

    internal static string NormalizeAggregation(string? agg) =>
        (agg ?? "sum").Trim().ToLowerInvariant() switch
        {
            "average" => "avg",
            "countdistinct" => "count_distinct",
            var other => other
        };

    internal static string NormalizeExpression(string? expr)
    {
        if (string.IsNullOrWhiteSpace(expr))
        {
            return string.Empty;
        }

        var s = StripOuterParens(expr);
        var tokens = TokenizeFilter(s);
        return string.Join(" ", tokens.Select(static t => t.Text));
    }

    private enum FilterTokenKind
    {
        StringLiteral,
        QuotedIdentifier,
        Identifier,
        Symbol
    }

    private readonly record struct FilterToken(FilterTokenKind Kind, string Text);

    private static bool HasConflictingEntityPrefixes(
        IReadOnlyList<DbtTemplateDimensionRef> viewRefs,
        IReadOnlyList<DbtTemplateDimensionRef> metricRefs,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        static bool MatchesKnownEntity(string prefix, IReadOnlyList<DbtSemanticModel> models) =>
            models.Any(m => m.Entities.Any(e =>
                string.Equals(e.Name, prefix, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(e.Role) && string.Equals(e.Role, prefix, StringComparison.OrdinalIgnoreCase))));

        foreach (var vr in viewRefs)
        {
            if (!string.IsNullOrWhiteSpace(vr.EntityPrefix) && !MatchesKnownEntity(vr.EntityPrefix, allModels))
            {
                return true;
            }
        }

        foreach (var mr in metricRefs)
        {
            if (!string.IsNullOrWhiteSpace(mr.EntityPrefix) && !MatchesKnownEntity(mr.EntityPrefix, allModels))
            {
                return true;
            }
        }

        if (viewRefs.Count == metricRefs.Count)
        {
            for (int i = 0; i < viewRefs.Count; i++)
            {
                var vp = viewRefs[i].EntityPrefix;
                var mp = metricRefs[i].EntityPrefix;
                if (!string.IsNullOrWhiteSpace(vp) &&
                    !string.IsNullOrWhiteSpace(mp) &&
                    !string.Equals(vp, mp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool AreSqlFiltersTokenEquivalent(string leftSql, string rightSql)
    {
        var leftTokens = TokenizeFilter(StripOuterParens(leftSql));
        var rightTokens = TokenizeFilter(StripOuterParens(rightSql));
        if (leftTokens.Count != rightTokens.Count)
        {
            return false;
        }

        for (int i = 0; i < leftTokens.Count; i++)
        {
            var lt = leftTokens[i];
            var rt = rightTokens[i];
            if (lt.Kind != rt.Kind)
            {
                return false;
            }

            var comparison = lt.Kind is FilterTokenKind.StringLiteral or FilterTokenKind.QuotedIdentifier
                ? StringComparison.Ordinal
                : StringComparison.OrdinalIgnoreCase;
            if (!string.Equals(lt.Text, rt.Text, comparison))
            {
                return false;
            }
        }

        return true;
    }

    private static string StripOuterParens(string expr)
    {
        var s = expr.Trim();
        while (s.Length >= 2 && s[0] == '(' && s[^1] == ')' && HasMatchingOuterParens(s))
        {
            s = s[1..^1].Trim();
        }

        return s;
    }

    private static List<FilterToken> TokenizeFilter(string sql)
    {
        var tokens = new List<FilterToken>();
        int i = 0;
        while (i < sql.Length)
        {
            char c = sql[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            if (c == '\'')
            {
                int start = i++;
                while (i < sql.Length)
                {
                    if (sql[i++] == '\'')
                    {
                        if (i < sql.Length && sql[i] == '\'')
                        {
                            i++;
                            continue;
                        }

                        break;
                    }
                }

                tokens.Add(new FilterToken(FilterTokenKind.StringLiteral, sql[start..i]));
                continue;
            }

            if (c is '"' or '`')
            {
                char quote = c;
                int start = i++;
                var unquoted = new StringBuilder();
                while (i < sql.Length)
                {
                    char qc = sql[i++];
                    if (qc == quote)
                    {
                        if (i < sql.Length && sql[i] == quote)
                        {
                            unquoted.Append(quote);
                            i++;
                            continue;
                        }

                        break;
                    }

                    unquoted.Append(qc);
                }

                var inner = unquoted.ToString();
                if (SemanticSqlColumnQualifier.IsPlainIdentifier(inner))
                {
                    tokens.Add(new FilterToken(FilterTokenKind.Identifier, inner));
                }
                else
                {
                    tokens.Add(new FilterToken(FilterTokenKind.QuotedIdentifier, sql[start..i]));
                }

                continue;
            }

            if (char.IsLetterOrDigit(c) || c == '_')
            {
                int start = i;
                while (i < sql.Length && (char.IsLetterOrDigit(sql[i]) || sql[i] == '_'))
                {
                    i++;
                }

                tokens.Add(new FilterToken(FilterTokenKind.Identifier, sql[start..i]));
                continue;
            }

            if (i + 1 < sql.Length &&
                ((c == '<' && sql[i + 1] is '=' or '>') ||
                 (c == '>' && sql[i + 1] == '=') ||
                 (c == '!' && sql[i + 1] == '=') ||
                 (c == '|' && sql[i + 1] == '|') ||
                 (c == ':' && sql[i + 1] == ':')))
            {
                tokens.Add(new FilterToken(FilterTokenKind.Symbol, sql[i..(i + 2)]));
                i += 2;
                continue;
            }

            tokens.Add(new FilterToken(FilterTokenKind.Symbol, c.ToString()));
            i++;
        }

        return tokens;
    }

    private static bool HasMatchingOuterParens(string s)
    {
        int depth = 0;
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            if (c is '\'' or '"' or '`')
            {
                char quote = c;
                i++;
                while (i < s.Length)
                {
                    if (s[i++] == quote)
                    {
                        if (i < s.Length && s[i] == quote)
                        {
                            i++;
                            continue;
                        }

                        break;
                    }
                }

                continue;
            }

            if (c == '(') depth++;
            else if (c == ')')
            {
                depth--;
                if (depth == 0 && i < s.Length - 1)
                {
                    return false;
                }
            }

            i++;
        }

        return depth == 0;
    }
}
