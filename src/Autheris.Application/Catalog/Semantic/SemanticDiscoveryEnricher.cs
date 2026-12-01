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
        if (SemanticVirtualTables.IsVirtualTable(table) && semanticCatalog is not null && tenantId.Value is not null)
        {
            var model = await semanticCatalog.GetSemanticModelAsync(table.Identifier.TableName, tenantId, ct).ConfigureAwait(false);
            if (model is null)
            {
                return null;
            }

            TableMetadata? baseTable = null;
            if (metadataRepository is not null)
            {
                var resolver = new SemanticBaseTableResolver(metadataRepository);
                baseTable = await resolver.TryResolveAsync(model, isVisible: null, ct).ConfigureAwait(false);
            }

            var descriptor = SemanticBackendResolver.Resolve(model, baseTable);
            var modelMetrics = await semanticCatalog.ListMetricsAsync(model.Name, tenantId, ct).ConfigureAwait(false);

            var metrics = modelMetrics
                .Select(m => new DiscoverySemanticMetric(
                    m.Name,
                    m.Type,
                    m.Description,
                    m.Unit,
                    m.AllowedTimeGranularities))
                .ToList();

            var dimensions = model.Dimensions
                .Select(d => new DiscoverySemanticDimension(
                    d.Name,
                    d.Type,
                    d.Description,
                    d.TimeGranularity,
                    d.AllowedTimeGranularities))
                .ToList();

            return new DiscoverySemanticInfo(descriptor.Backend, descriptor.Enforcement, metrics, dimensions);
        }

        // 2. Physical Databricks metric view (materialized: metric_view or source with object_kind: metric_view).
        if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            var descriptor = SemanticBackendResolver.Resolve(model: null, table);
            var metrics = table.Columns
                .Where(c => c.Role == MetricViewColumnRole.Measure && !c.DiscoveryHidden)
                .Select(c => new DiscoverySemanticMetric(
                    c.ColumnName,
                    "simple",
                    c.Description,
                    Unit: null,
                    AllowedTimeGranularities: null))
                .ToList();

            var dimensions = table.Columns
                .Where(c => c.Role == MetricViewColumnRole.Dimension && !c.DiscoveryHidden)
                .Select(c => new DiscoverySemanticDimension(
                    c.ColumnName,
                    "categorical",
                    c.Description))
                .ToList();

            return new DiscoverySemanticInfo(descriptor.Backend, descriptor.Enforcement, metrics, dimensions);
        }

        return null;
    }
}
