namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>
/// The column protection facts of one table as they apply to a caller: the classifications and mask overrides of the global scope plus
/// the local scope, and the masking rules that result from them (the global rule of the catalog and a local override that applies to every
/// classification of a column). The decision point resolves it once at the start of a decision and attaches it to the decision, so every
/// stage and every consumer of the decision answers "is this column protected" from the same facts.
/// </summary>
/// <param name="Classifications">The effective classifications per column name.</param>
/// <param name="MaskOverrides">The effective mask overrides per column name.</param>
/// <param name="MaskingRules">The effective masking rule per column name.</param>
public sealed record EffectiveColumnPolicy(
    IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> Classifications,
    IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>> MaskOverrides,
    IReadOnlyDictionary<string, MaskingRule> MaskingRules)
{
    /// <summary>The policy of a table whose metadata already carries the facts (nothing is added).</summary>
    public static EffectiveColumnPolicy Of(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return new EffectiveColumnPolicy(metadata.ColumnClassifications, metadata.ColumnMaskOverrides, metadata.ColumnMaskingRules);
    }

    /// <summary>True when <paramref name="column"/> is protected: classified other than PUBLIC, or carrying a masking rule.</summary>
    public bool IsProtected(string column) => ClassificationMetadata.IsColumnSensitive(Classifications, MaskingRules, column);

    /// <summary>The columns a sync registered and nobody decided about yet (see <see cref="MaskingRule.AwaitingDecision"/>).</summary>
    public IReadOnlyList<string> ColumnsAwaitingDecision() =>
        MaskingRules.Where(static r => r.Value.AwaitingDecision).Select(static r => r.Key).ToList();

    /// <summary><paramref name="metadata"/> carrying these facts, for the stages that decide from the metadata alone. Never persisted.</summary>
    public TableMetadata ApplyTo(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return metadata with { ColumnClassifications = Classifications, ColumnMaskOverrides = MaskOverrides, ColumnMaskingRules = MaskingRules };
    }
}
