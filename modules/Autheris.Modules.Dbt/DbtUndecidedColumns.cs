namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>
/// The columns of one table that a manifest sync added and nobody decided about yet (<see cref="MaskingRule.AwaitingDecision"/>), while a
/// governance import is applied to it. The import decides a column when it declares a masking rule or a sensitivity for it; whatever it
/// declares is the first decision and therefore never a relaxation.
/// </summary>
internal sealed class DbtUndecidedColumns(TableMetadata table)
{
    private readonly Dictionary<string, MaskingRule> _otherRules = table.ColumnMaskingRules
        .Where(static r => !r.Value.AwaitingDecision)
        .ToDictionary(static r => r.Key, static r => r.Value, StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _released = [];

    /// <summary>The columns whose mask the import removes.</summary>
    public IReadOnlyList<string> Released => _released;

    /// <summary>Whether the column was sensitive before the import; the mask of an undecided column is no statement about that.</summary>
    public bool WasSensitive(TableColumn column) =>
        ClassificationMetadata.IsColumnSensitive(table with { ColumnMaskingRules = _otherRules }, column);

    /// <summary>
    /// Applies the decision of <paramref name="payload"/> to <paramref name="rules"/>. A declared masking rule has replaced the mask already.
    /// A high sensitivity keeps the mask as an ordinary one, any other declared sensitivity or an explicit "no rule" (<c>"none"</c> or
    /// <c>false</c>) removes it. Null and blank values say nothing: an entry with nothing else leaves the column undecided.
    /// </summary>
    public void Decide(TableColumn column, JsonElement payload, bool sensitive, Dictionary<string, MaskingRule> rules)
    {
        if (!rules.TryGetValue(column.ColumnName, out var rule) || !rule.AwaitingDecision)
        {
            return;
        }

        if (sensitive)
        {
            rules[column.ColumnName] = rule with { AwaitingDecision = false };
        }
        else if (DeclaresNoRule(payload) ||
                 (payload.TryGetProperty("sensitivity", out var declared) && declared.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(declared.GetString())))
        {
            rules.Remove(column.ColumnName);
            _released.Add(column.ColumnName);
        }
    }

    /// <summary>An explicit "no rule": <c>"none"</c> or <c>false</c>.</summary>
    internal static bool DeclaresNoRule(JsonElement payload) =>
        payload.TryGetProperty("masking_rule", out var rule) &&
        (rule.ValueKind == JsonValueKind.False ||
         (rule.ValueKind == JsonValueKind.String && string.Equals(rule.GetString()?.Trim(), "none", StringComparison.OrdinalIgnoreCase)));

    /// <summary>The intent of the write: the released columns lose their mask, everything else is merged as always.</summary>
    public CatalogWriteIntent Intent(CatalogWriteIntent intent) => _released.Count == 0 ? intent : intent with { ReleasedColumns = _released };
}
