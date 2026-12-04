namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Builds <see cref="DiscoverySemanticInfo"/> (backend, row-rule enforcement, metrics, and dimensions with description,
/// unit, and allowed time grains) for semantic virtual tables and Databricks metric views in discovery and MCP.
/// </summary>
public static class SemanticDiscoveryEnricher
{
    public static async Task<DiscoverySemanticInfo?> BuildForTableAsync(
        TableMetadata table,
        TenantId tenantId,
        ISemanticCatalogService? semanticCatalog,
        ITableMetadataRepository? metadataRepository,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(table);

        // 1. Semantic virtual table created by dbt semantic manifest import.
        if ((table.Table.ObjectKind == DiscoveryObjectKind.SemanticModel || SemanticVirtualTables.IsVirtualTable(table)) &&
            semanticCatalog is not null &&
            tenantId.Value is not null)
        {
            var model = await semanticCatalog.GetSemanticModelAsync(table.Identifier.TableName, tenantId, ct).ConfigureAwait(false);
            if (model is null)
            {
                return null;
            }

            return await SemanticCubeBuilder.BuildForDbtModelAsync(
                model, tenantId, semanticCatalog, metadataRepository, ct).ConfigureAwait(false);
        }

        // 2. Physical Databricks metric view (materialized: metric_view or source with object_kind: metric_view).
        if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            return SemanticCubeBuilder.BuildForMetricView(table);
        }

        return null;
    }
}
