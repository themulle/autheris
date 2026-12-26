namespace Autheris.Application.Policy.Enforcement;

using System;
using System.Collections.Generic;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Applies the column part of a <see cref="TableAccessDecision"/> to materialized rows: denied columns are left out, masked ones masked.
/// The rows themselves are filtered by <see cref="EffectiveTablePolicy"/>.
/// </summary>
public static class InMemoryDecisionApplier
{
    public static readonly MaskingRule DefaultRedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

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
                ? MaskColumnValue(decision, colName, val, metadata, maskingProvider, defaultHmacKeyId)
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

        return MaskColumnValue(decision, columnName, value, metadata, maskingProvider, defaultHmacKeyId);
    }

    private static object? MaskColumnValue(
        TableAccessDecision decision,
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

        return InMemoryColumnMask.Apply(decision, metadata, columnName, value, maskingProvider, defaultHmacKeyId ?? maskingProvider.DefaultHmacKeyId, DefaultRedactRule);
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
