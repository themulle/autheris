namespace Autheris.Modules.OpenMetadata;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class OpenMetadataSyncService
{
    /// <summary>
    /// Fills the INGESTION classification of the synced columns through the column classification service. A column with a manual or
    /// proposal classification is skipped as a whole and counted; the tags never overwrite it.
    /// </summary>
    /// <returns>The number of columns skipped because a higher-ranked classification exists.</returns>
    private async Task<int> SyncColumnClassificationsForTablesAsync(IReadOnlyList<(OpenMetadataTable Source, TableMetadata Target)> targets, List<string> warnings, CancellationToken ct)
    {
        if (_classificationRepo is null || targets.Count == 0) return 0;
        if (_columnClassification is null)
        {
            warnings.Add("OpenMetadata column classifications were not synced: the column classification service is not available.");
            return 0;
        }

        var skipped = 0;
        var activeCodes = await IngestionClassificationMapper.LoadActiveCodesAsync(_classificationRepo, ct).ConfigureAwait(false);
        var catOpts = _options.Value.Catalog;
        foreach (var (source, target) in targets)
        {
            var storedCols = target.Columns.ToDictionary(static c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
            var tenant = TenantId.TryParse(target.OwnerTenantId, out var owner) ? owner : (TenantId?)null;
            foreach (var omCol in source.Columns)
            {
                if (!storedCols.TryGetValue(omCol.Name, out var targetCol) || omCol.Tags.Count == 0) continue;
                var targetName = $"{target.Identifier}.{omCol.Name}";
                var (codes, unknown) = IngestionClassificationMapper.MapOpenMetadataTags(omCol.Tags.Select(static t => t.TagFQN), catOpts.GdprArticle9Tags, catOpts.PiiTags, activeCodes);
                var edit = await IngestionClassificationMapper.BuildColumnEditAsync(
                    _classificationRepo, "OpenMetadata table", targetName, targetCol.Id, codes, unknown, warnings, _logger, ct).ConfigureAwait(false);
                if (edit is null) continue;
                var result = await IngestionColumnWriter.ApplyAsync(
                    _columnClassification, SyncActorSid.Value, tenant, targetCol.Id, edit, dryRun: false, "OpenMetadata table", targetName, warnings, _logger, ct).ConfigureAwait(false);
                if (result.SkippedByPrecedence) skipped++;
            }
        }

        return skipped;
    }
}
