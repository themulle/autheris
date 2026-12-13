namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Non-persistent <see cref="ISemanticCatalogService"/> for tests and <c>Semantic:PersistManifest = false</c>. Same rules as the
/// persistent catalog: one partition, an import replaces the whole partition.
/// </summary>
public sealed class InMemorySemanticCatalog : ISemanticCatalogService
{
    private volatile SemanticCatalogPartition _partition = SemanticCatalogPartition.Empty;

    /// <param name="gatewayOptions">Not read; accepted so the in-memory and persistent catalogs share one construction shape.</param>
    public InMemorySemanticCatalog(IOptions<GatewayOptions>? gatewayOptions = null)
    {
    }

    public Task RegisterManifestAsync(DbtSemanticManifest manifest, string? importedBy = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        _partition = SemanticCatalogPartition.From(manifest);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<DbtMetric>> ListMetricsAsync(string? modelOrDataset, CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListMetrics(modelOrDataset));

    public Task<DbtMetric?> GetMetricAsync(string metricName, CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().GetMetric(metricName));

    public Task<IReadOnlyList<DbtSemanticModel>> ListSemanticModelsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListModels());

    public Task<DbtSemanticModel?> GetSemanticModelAsync(string modelName, CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().GetModel(modelName));

    public Task<string> GetManifestVersionAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().Version);

    public Task<IReadOnlyList<DbtTimeSpine>> ListTimeSpinesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListTimeSpines());

    public Task<IReadOnlyList<MetricViewConsistencyDiagnostic>> ListMetricViewDiagnosticsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListMetricViewDiagnostics());

    public Task<IReadOnlyList<DbtSavedQuery>> ListSavedQueriesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListSavedQueries());

    public Task<IReadOnlyList<SemanticImportDiagnostic>> ListImportDiagnosticsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(Partition().ListImportDiagnostics());

    private SemanticCatalogPartition Partition() => _partition;
}
