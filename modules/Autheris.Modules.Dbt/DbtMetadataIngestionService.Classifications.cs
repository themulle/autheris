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
        bool dryRun,
        CancellationToken ct)
    {
        if (_classificationRepository is null || tables.Count == 0) return;
        var activeCodes = await IngestionClassificationMapper.LoadActiveCodesAsync(_classificationRepository, ct).ConfigureAwait(false);
        var now = _timeProvider.GetUtcNow();
        var removedForCol = new List<string>();
        foreach (var metadata in tables)
        {
            foreach (var col in metadata.Columns)
            {
                removedForCol.Clear();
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
                    removedCodes: removedForCol).ConfigureAwait(false);

                foreach (var code in removedForCol)
                {
                    removedClassifications.Add(new DbtRemovedColumnClassification(
                        metadata.Identifier,
                        col.ColumnName,
                        code,
                        IngestionClassificationMapper.IngestionSource));
                }
            }
        }
    }
}
