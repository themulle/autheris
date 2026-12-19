namespace Autheris.Application.Policy.Enforcement;

using System;
using System.Collections.Generic;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Shared in-memory policy enforcement kernel for applying a <see cref="TableAccessDecision"/>
/// to materialized rows: enforceability checks, typed/text row filtering, denied-column stripping,
/// and column masking.
/// </summary>
public static class InMemoryDecisionApplier
{
    public static readonly MaskingRule DefaultRedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    /// <summary>
    /// Ensures any row filter on <paramref name="decision"/> can be evaluated in memory without
    /// silently dropping rows. Throws <see cref="Autheris.Domain.Exceptions.GatewayForbiddenException"/>
    /// when evaluation is not enforceable.
    /// </summary>
    public static void EnsureEnforceable(TableAccessDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        InMemoryRowFilterEvaluator.EnsureInMemoryFilterIsEnforceable(decision);
    }

    /// <summary>
    /// Filters <paramref name="rows"/> using the decision's typed row policy (falling back to SQL text
    /// only when no typed policy is attached).
    /// </summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        TableAccessDecision decision,
        TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);
        return InMemoryRowFilterEvaluator.FilterRows(rows, decision, metadata);
    }

    /// <summary>
    /// Returns <see langword="true"/> when a single materialized <paramref name="row"/> satisfies the
    /// decision's row policy.
    /// </summary>
    public static bool RowPassesDecision(
        IReadOnlyDictionary<string, object?> row,
        TableAccessDecision decision,
        TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);
        return InMemoryRowFilterEvaluator.RowPassesDecision(row, decision, metadata);
    }

    /// <summary>
    /// Applies column-level deny and masking rules from <paramref name="decision"/> to a single row.
    /// Denied columns are always omitted (fail closed). Masked columns are masked unless
    /// <see cref="TableAccessDecision.MaskingDisabled"/> is <see langword="true"/>.
    /// </summary>
    public static IReadOnlyDictionary<string, object?> ApplyColumnPolicy(
        IReadOnlyDictionary<string, object?> row,
        TableAccessDecision decision,
        TableMetadata metadata,
        IColumnMaskingProvider? maskingProvider,
        IReadOnlyCollection<string>? requestedColumns = null,
        string? defaultHmacKeyId = null)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);

        IEnumerable<string> columns = requestedColumns ?? (IEnumerable<string>)row.Keys;
        var capacity = requestedColumns?.Count ?? row.Count;
        var result = new Dictionary<string, object?>(capacity, StringComparer.OrdinalIgnoreCase);

        foreach (var colName in columns)
        {
            var access = decision.GetEffectiveColumnAccess(colName, metadata);
            if (access == ColumnAccessLevel.Deny)
            {
                continue;
            }

            if (!TryGetColumnValue(row, colName, out var val) || val is null or DBNull)
            {
                result[colName] = null;
                continue;
            }

            result[colName] = access == ColumnAccessLevel.Mask && !decision.MaskingDisabled
                ? MaskColumnValue(colName, val, metadata, maskingProvider, defaultHmacKeyId)
                : val;
        }

        return result;
    }

    /// <summary>
    /// Masks <paramref name="value"/> for <paramref name="columnName"/> when the decision requires masking
    /// and masking is not disabled. If no masking provider is supplied, fails closed with the default
    /// redaction marker.
    /// </summary>
    public static object? MaskValueIfRequired(
        string columnName,
        object? value,
        TableAccessDecision decision,
        TableMetadata metadata,
        IColumnMaskingProvider? maskingProvider,
        string? defaultHmacKeyId = null)
    {
        ArgumentNullException.ThrowIfNull(columnName);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);

        var access = decision.GetEffectiveColumnAccess(columnName, metadata);
        if (access != ColumnAccessLevel.Mask || decision.MaskingDisabled)
        {
            return value;
        }

        return MaskColumnValue(columnName, value, metadata, maskingProvider, defaultHmacKeyId);
    }

    private static object? MaskColumnValue(
        string columnName,
        object? value,
        TableMetadata metadata,
        IColumnMaskingProvider? maskingProvider,
        string? defaultHmacKeyId)
    {
        if (maskingProvider is null)
        {
            return DefaultRedactRule.Replacement;
        }

        var rule = metadata.ColumnMaskingRules.TryGetValue(columnName, out var r) ? r : DefaultRedactRule;
        var effectiveKeyId = defaultHmacKeyId ?? maskingProvider.DefaultHmacKeyId;
        var scopedRule = GatewayExecutionService.WithEffectiveHmacKeyId(rule, effectiveKeyId);
        return maskingProvider.MaskValue(columnName, value, scopedRule);
    }

    private static bool TryGetColumnValue(IReadOnlyDictionary<string, object?> row, string columnName, out object? value)
    {
        if (row.TryGetValue(columnName, out value))
        {
            return true;
        }

        foreach (var kvp in row)
        {
            if (string.Equals(kvp.Key, columnName, StringComparison.OrdinalIgnoreCase))
            {
                value = kvp.Value;
                return true;
            }
        }

        value = null;
        return false;
    }
}
