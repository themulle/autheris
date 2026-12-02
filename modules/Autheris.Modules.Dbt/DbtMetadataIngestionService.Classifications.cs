namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Model;

public sealed partial class DbtMetadataIngestionService
{
    private readonly IClassificationRepository? _classificationRepository;

    private async Task SyncColumnClassificationsAsync(
        IReadOnlyList<TableMetadata> tables,
        List<string> warnings,
        List<DbtRemovedColumnClassification> removedClassifications,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        bool allowRelaxation,
        IReadOnlyDictionary<string, int> codeRanks,
        bool dryRun,
        CancellationToken ct)
    {
        if (_classificationRepository is null || tables.Count == 0) return;
        var activeCodes = new HashSet<string>(codeRanks.Keys, StringComparer.OrdinalIgnoreCase);
        var now = _timeProvider.GetUtcNow();
        var removedForCol = new List<string>();
        var suppressedForCol = new List<string>();
        foreach (var metadata in tables)
        {
            foreach (var col in metadata.Columns)
            {
                removedForCol.Clear();
                suppressedForCol.Clear();
                var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(col.Meta, activeCodes);
                await IngestionClassificationMapper.SyncColumnAsync(
                    _classificationRepository,
                    "dbt table",
                    $"{metadata.Identifier}.{col.ColumnName}",
                    col.Id,
                    codes,
                    unknown,
                    "system:dbt-sync",
                    now,
                    warnings,
                    _logger,
                    ct,
                    dryRun: dryRun,
                    removedCodes: removedForCol,
                    allowRelaxation: allowRelaxation,
                    codeRanks: codeRanks,
                    suppressedCodes: suppressedForCol).ConfigureAwait(false);

                foreach (var code in removedForCol)
                {
                    removedClassifications.Add(new DbtRemovedColumnClassification(
                        metadata.Identifier,
                        col.ColumnName,
                        code,
                        IngestionClassificationMapper.IngestionSource));
                }

                foreach (var code in suppressedForCol)
                {
                    suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                        metadata.Identifier,
                        $"{col.ColumnName}.classification",
                        $"Stored classification '{code}' cannot be removed or lowered via manifest sync."));
                }
            }
        }
    }
}
