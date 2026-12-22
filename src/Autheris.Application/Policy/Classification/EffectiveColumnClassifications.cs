namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The single answer to "which classifications apply to these columns": the global rows the catalog hydrates onto
/// <see cref="TableMetadata.ColumnClassifications"/> plus the rows of the classification repository (local scope), which the metadata never
/// carries. Every security decision about a column (product column classes, the definer load, policy resolution) takes its classifications
/// from here; reading <see cref="TableMetadata.ColumnClassifications"/> directly sees the global rows only.
/// </summary>
public static class EffectiveColumnClassifications
{
    /// <summary>
    /// The effective classifications of the columns of <paramref name="metadata"/>, keyed by column name. A failing repository read is not
    /// swallowed: the caller fails closed.
    /// </summary>
    public static async ValueTask<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>> ReadAsync(
        IClassificationRepository? repository,
        TableMetadata metadata,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>? persisted = null;
        if (repository is not null)
        {
            var ids = metadata.Columns.Where(static c => c.Id != Guid.Empty).Select(static c => c.Id.ToString()).ToList();
            if (ids.Count > 0)
            {
                persisted = await repository.GetColumnClassificationsBatchAsync(ids, ClassificationScopes.Local, ct).ConfigureAwait(false);
            }
        }

        return Merge(metadata, persisted);
    }

    /// <summary>Merges the global rows of <paramref name="metadata"/> with <paramref name="persistedByColumnId"/> (repository rows keyed by column id).</summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> Merge(
        TableMetadata metadata,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>? persistedByColumnId)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        var result = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in metadata.Columns)
        {
            var merged = new List<ColumnClassification>();
            if (metadata.ColumnClassifications.TryGetValue(col.ColumnName, out var global))
            {
                merged.AddRange(global);
            }

            if (persistedByColumnId is not null && col.Id != Guid.Empty && persistedByColumnId.TryGetValue(col.Id.ToString(), out var persisted))
            {
                merged.AddRange(persisted);
            }

            if (merged.Count > 0)
            {
                result[col.ColumnName] = merged;
            }
        }

        return result;
    }

    /// <summary><paramref name="metadata"/> carrying the effective classifications, for consumers that decide from the metadata alone.</summary>
    public static async ValueTask<TableMetadata> WithEffectiveAsync(IClassificationRepository? repository, TableMetadata metadata, CancellationToken ct) =>
        metadata with { ColumnClassifications = await ReadAsync(repository, metadata, ct).ConfigureAwait(false) };

    /// <summary>
    /// The columns that must be treated as protected: discovery-hidden columns, columns with a masking rule (whatever
    /// their classification) and columns carrying any classification other than PUBLIC (an unknown or inactive code included). Columns without a classification are protected when <paramref name="unclassifiedIsProtected"/> says so.
    /// </summary>
    public static HashSet<string> ProtectedColumns(
        TableMetadata metadata,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> effective,
        Func<TableColumn, bool>? unclassifiedIsProtected = null)
    {
        var protectedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in metadata.Columns)
        {
            if (col.DiscoveryHidden || metadata.ColumnMaskingRules.ContainsKey(col.ColumnName))
            {
                protectedColumns.Add(col.ColumnName);
            }
            else if (effective.TryGetValue(col.ColumnName, out var list) && list.Count > 0)
            {
                if (list.Any(static cc => ClassificationAccessResolver.IsMaskingClassification(cc.Code)))
                {
                    protectedColumns.Add(col.ColumnName);
                }
            }
            else if (unclassifiedIsProtected?.Invoke(col) == true)
            {
                protectedColumns.Add(col.ColumnName);
            }
        }

        return protectedColumns;
    }
}
