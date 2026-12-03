namespace Autheris.Application.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Shared virtual-filter / hard-row-policy binding applicability evaluator used by both
/// <see cref="MandatoryRowFilterResolver"/> and <c>RowScopeCompiler</c> so compiler, resolver,
/// and <c>ExplainAsync</c> apply identical target-pattern, column-segment, and cross-source rules.
/// </summary>
internal static class VirtualFilterBindingApplicability
{
    internal readonly record struct BindingCheckResult(bool Applies, string? Reason, IReadOnlyList<string> MissingColumns);

    internal static bool MatchesProfileScope(
        string scope,
        TableIdentifier table,
        Func<string, ObjectPattern>? getPattern = null) =>
        TargetPatternMatcher.IsRegex(scope)
            ? TargetPatternMatcher.IsMatch(scope, table)
            : ParsePattern(scope, getPattern).MatchesObject(table);

    internal static BindingCheckResult Check(
        VirtualFilter filter,
        FilterBinding binding,
        VirtualFilterAccessProfile profile,
        TableMetadata metadata,
        FilterObjectKinds objectKind,
        bool allowCrossSourceKeySet,
        Func<string, ObjectPattern>? getPattern = null)
    {
        if (filter.Status != FilterApprovalStatus.Active)
        {
            return new(false, $"filter '{filter.Name}' is not active (status: {filter.Status})", []);
        }

        if ((binding.ObjectKinds & objectKind) == 0)
        {
            return new(false, $"object kind {objectKind} not bound", []);
        }

        var table = metadata.Identifier;
        bool isCrossSource = !string.Equals(table.Domain, filter.Source, StringComparison.OrdinalIgnoreCase);
        if (isCrossSource)
        {
            if (filter.EvaluationMode == RowPolicyEvaluationMode.Live &&
                metadata.Table?.DataSourceType != DataSourceType.HttpDeclarative &&
                binding.TargetPattern is { } explicitPattern &&
                !TargetPatternMatcher.IsRegex(explicitPattern) &&
                !explicitPattern.Contains('*', StringComparison.Ordinal) &&
                !explicitPattern.Contains('?', StringComparison.Ordinal) &&
                ParsePattern(explicitPattern, getPattern).MatchesObject(table))
            {
                RowPolicyParameterBinder.EnsureCrossSourceAllowed(filter, table.Domain);
            }

            bool isHttp = metadata.Table?.DataSourceType == DataSourceType.HttpDeclarative;
            bool isAllowedCrossSourceKeySet = allowCrossSourceKeySet && filter.EvaluationMode == RowPolicyEvaluationMode.KeySet;
            if (!isHttp && !isAllowedCrossSourceKeySet)
            {
                return new(false, $"object is not in the filter's data source '{filter.Source}'", []);
            }

            if (isHttp)
            {
                if (string.IsNullOrWhiteSpace(binding.TargetPattern) ||
                    !MatchesBindingPattern(binding.TargetPattern, metadata, binding.FilterName, getPattern, out _))
                {
                    return new(false, $"object is not in the filter's data source '{filter.Source}'", []);
                }
            }
            else
            {
                var effectivePattern = binding.TargetPattern ?? profile.Scope;
                if (!MatchesBindingPattern(effectivePattern, metadata, binding.FilterName, getPattern, out var nonMatchReason))
                {
                    return new(false, nonMatchReason, []);
                }
            }
        }
        else
        {
            var effectivePattern = binding.TargetPattern ?? profile.Scope;
            if (!MatchesBindingPattern(effectivePattern, metadata, binding.FilterName, getPattern, out var nonMatchReason))
            {
                return new(false, nonMatchReason, []);
            }
        }

        var missing = VirtualFilterColumns.RequiredTargetColumns(filter, binding)
            .Where(c => !metadata.HasColumn(c))
            .ToList();
        return missing.Count == 0
            ? new(true, null, [])
            : new(false, "object lacks columns the filter needs", missing);
    }

    private static bool MatchesBindingPattern(
        string pattern,
        TableMetadata metadata,
        string filterName,
        Func<string, ObjectPattern>? getPattern,
        out string nonMatchReason)
    {
        var table = metadata.Identifier;
        if (TargetPatternMatcher.IsRegex(pattern))
        {
            if (!MatchesRegexTarget(pattern, filterName, table))
            {
                nonMatchReason = "pattern does not match the object";
                return false;
            }

            nonMatchReason = string.Empty;
            return true;
        }

        var parsed = ParsePattern(pattern, getPattern);
        if (!parsed.MatchesObject(table))
        {
            nonMatchReason = "pattern does not match the object";
            return false;
        }

        if (parsed.HasColumnSegment && !metadata.Columns.Any(c => parsed.MatchesColumn(c.ColumnName)))
        {
            nonMatchReason = "pattern matches no column of the object";
            return false;
        }

        nonMatchReason = string.Empty;
        return true;
    }

    private static ObjectPattern ParsePattern(string pattern, Func<string, ObjectPattern>? getPattern) =>
        getPattern != null ? getPattern(pattern) : ObjectPattern.Parse(pattern);

    private static bool MatchesRegexTarget(string pattern, string filterName, TableIdentifier table)
    {
        try
        {
            return TargetPatternMatcher.IsMatch(pattern, table);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            // A pattern that cannot be evaluated never means "binding does not apply": deny with the stable code.
            throw new VirtualFilterBindingException(
                VirtualFilterErrorCodes.PatternEvaluationFailed,
                $"The target pattern of the filter '{filterName}' could not be evaluated for '{table}' ({ex.GetType().Name}).");
        }
    }
}
