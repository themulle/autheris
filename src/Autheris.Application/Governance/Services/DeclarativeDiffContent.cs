namespace Autheris.Application.Governance.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// The column rules and row filters of one diff line as the reviewer sees them: the new rules, the rules of the grant they replace, and
/// the changes that need attention (a removed row filter, a column that becomes readable in the clear).
/// </summary>
public sealed record DeclarativeDiffContent(
    IReadOnlyList<string> ColumnRules,
    IReadOnlyList<string> RowFilters,
    IReadOnlyList<string> PreviousColumnRules,
    IReadOnlyList<string> PreviousRowFilters,
    IReadOnlyList<string> Attention)
{
    public static DeclarativeDiffContent For(DeclarativeConsentPolicy policy, IReadOnlyList<Consent> replaced)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(replaced);
        var columns = (policy.ColumnRules ?? []).Select(r => Column(r.ColumnName, r.AccessLevel, r.ApplicableScopes)).Order(StringComparer.Ordinal).ToList();
        var filters = (policy.RowFilters ?? []).Select(f => Filter(f.ColumnName, f.Operator, f.ValueJson, f.UserAttribute)).Order(StringComparer.Ordinal).ToList();
        var previousColumns = replaced.SelectMany(c => c.ColumnRules).Select(r => Column(r.ColumnName, r.AccessLevel.ToString(), null)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var previousFilters = replaced.SelectMany(c => c.RowFilters).Select(f => Filter(f.ColumnName, f.Operator, f.ValueJson, f.UserAttribute)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        var attention = new List<string>();
        attention.AddRange(previousFilters.Except(filters, StringComparer.Ordinal).Select(f => "ROW_FILTER_REMOVED " + f));
        attention.AddRange(columns.Where(c => c.Contains("=Clear", StringComparison.OrdinalIgnoreCase) && !previousColumns.Contains(c, StringComparer.Ordinal))
            .Select(c => "COLUMN_CLEAR " + c));
        return new DeclarativeDiffContent(columns, filters, previousColumns, previousFilters, attention);
    }

    private static string Column(string name, string level, IReadOnlyList<string>? scopes) =>
        name + "=" + level + (scopes is { Count: > 0 } ? " [" + string.Join(',', scopes.Order(StringComparer.Ordinal)) + "]" : string.Empty);

    private static string Filter(string column, string op, string valueJson, string? attribute) =>
        column + " " + op + " " + (string.IsNullOrWhiteSpace(attribute) ? valueJson : "attribute:" + attribute);
}
