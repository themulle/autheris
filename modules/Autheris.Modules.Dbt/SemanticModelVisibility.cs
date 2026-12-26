namespace Autheris.Modules.Dbt;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Stores whether the virtual tables of imported semantic models are hidden. The metadata write leaves the visibility alone, because it belongs to the
/// catalog settings. A model that must stay hidden is hidden without lifting anything that is stored; only a model the import onboards as visible
/// becomes visible.
/// </summary>
internal static class SemanticModelVisibility
{
    private static readonly Sid Importer = new("system:dbt");

    public static async Task StoreAsync(ITableMetadataRepository repository, IReadOnlyList<TableMetadata> tables, ILogger logger, CancellationToken ct)
    {
        if (repository is not IDatasetSettingsRepository settings)
        {
            return;
        }

        foreach (var table in tables)
        {
            var onboarded = table.WriteIntent is { IncomingOwnsDiscoveryVisibility: true };
            if (table.Table.DiscoveryHidden || onboarded)
            {
                await settings.SetDatasetDiscoveryAsync(
                    table.Identifier, table.Table.DiscoveryHidden, samplesDisabled: null, hiddenColumns: null, Importer, tightenOnly: !onboarded, ct).ConfigureAwait(false);
            }
            else if (await repository.GetTableMetadataAsync(table.Identifier, ct).ConfigureAwait(false) is { Table: { IsActive: true, DiscoveryHidden: true } })
            {
                logger.LogWarning("Semantic model {Model} stays hidden in the catalog although the manifest does not hide it; show it with the dataset settings.", table.Table.TableName);
            }
        }
    }
}
