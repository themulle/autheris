namespace Autheris.Application.Catalog.Semantic;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Tenant-explicit semantic catalog (#112 A-9, F-6): there are no tenant-less members and no fallback to another tenant's data. A tenant
/// sees only its own manifest; in <c>Single</c> tenancy mode every tenant id maps to the one legacy partition.
/// </summary>
public interface ISemanticCatalogService : ISemanticMetricImport
{
    /// <summary>Replaces the whole manifest of the tenant (removed metrics disappear). Throws <c>GatewayForbiddenException</c> for a tenant that has no catalog standing.</summary>
    Task RegisterManifestAsync(DbtSemanticManifest manifest, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default);

    Task ISemanticMetricImport.ImportAsync(DbtSemanticManifest manifest, TenantId tenantId, string? importedBy, CancellationToken cancellationToken) =>
        RegisterManifestAsync(manifest, tenantId, importedBy, cancellationToken);

    Task<IReadOnlyList<DbtMetric>> ListMetricsAsync(string? modelOrDataset, TenantId tenantId, CancellationToken cancellationToken = default);
    Task<DbtMetric?> GetMetricAsync(string metricName, TenantId tenantId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DbtSemanticModel>> ListSemanticModelsAsync(TenantId tenantId, CancellationToken cancellationToken = default);
    Task<DbtSemanticModel?> GetSemanticModelAsync(string modelName, TenantId tenantId, CancellationToken cancellationToken = default);

    /// <summary>The manifest version of the tenant's own partition (<c>1.0</c> when none was imported). Never reflects another tenant's import.</summary>
    Task<string> GetManifestVersionAsync(TenantId tenantId, CancellationToken cancellationToken = default);

    /// <summary>Time spine table configurations declared on the tenant's manifest, if any.</summary>
    Task<IReadOnlyList<DbtTimeSpine>> ListTimeSpinesAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<DbtTimeSpine>>([]);

    /// <summary>Structured metric-view consistency diagnostics recorded at manifest import/sync time, if any.</summary>
    Task<IReadOnlyList<MetricViewConsistencyDiagnostic>> ListMetricViewDiagnosticsAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<MetricViewConsistencyDiagnostic>>([]);

    /// <summary>Saved query examples declared in the tenant's manifest, if any.</summary>
    Task<IReadOnlyList<DbtSavedQuery>> ListSavedQueriesAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<DbtSavedQuery>>([]);

    /// <summary>Structured metadata/product diagnostics recorded at manifest import time, if any.</summary>
    Task<IReadOnlyList<SemanticImportDiagnostic>> ListImportDiagnosticsAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<SemanticImportDiagnostic>>([]);
}

public interface IDbtSemanticManifestIngestionService
{
    /// <summary>Parses, validates and persists the manifest of <paramref name="tenantId"/> (the server-resolved request tenant).</summary>
    Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default);

    /// <summary>Parses, validates and persists the manifest of <paramref name="tenantId"/> under the caller's product authority context.</summary>
    Task<DbtSemanticManifest> ParseAndIngestAsync(
        string manifestJson,
        TenantId tenantId,
        ProductCaller caller,
        CancellationToken cancellationToken = default) =>
        ParseAndIngestAsync(manifestJson, tenantId, caller.Sid.Value, cancellationToken);

    /// <summary>
    /// Imports the manifest (replacing the tenant's semantic catalog and deactivating models that left it) or, with
    /// <paramref name="dryRun"/>, runs parsing, validation, base-table resolution and product authorization and reports the outcome
    /// without writing anything.
    /// </summary>
    async Task<SemanticManifestImportOutcome> ImportAsync(
        string manifestJson,
        TenantId tenantId,
        ProductCaller caller,
        bool dryRun,
        CancellationToken cancellationToken = default)
    {
        if (dryRun)
        {
            throw new System.NotSupportedException("This ingestion service has no dry run.");
        }

        var manifest = await ParseAndIngestAsync(manifestJson, tenantId, caller, cancellationToken).ConfigureAwait(false);
        return new SemanticManifestImportOutcome(manifest, DryRun: false, BaseTables: [], RemovedModels: [], RemovedModelsCount: 0);
    }
}

/// <summary>The base table a semantic model resolved to (<c>domain.schema.table</c>), or <c>null</c> when it did not resolve.</summary>
public sealed record SemanticModelBaseTable(string Model, string? Table);

/// <summary>Outcome of a semantic manifest import or dry run.</summary>
/// <param name="Manifest">The parsed manifest with its import diagnostics.</param>
/// <param name="DryRun">True when nothing was written.</param>
/// <param name="BaseTables">The base table per model.</param>
/// <param name="RemovedModels">Models of the tenant's catalog that the manifest no longer contains (capped list).</param>
/// <param name="RemovedModelsCount">The uncapped number of removed models.</param>
public sealed record SemanticManifestImportOutcome(
    DbtSemanticManifest Manifest,
    bool DryRun,
    IReadOnlyList<SemanticModelBaseTable> BaseTables,
    IReadOnlyList<string> RemovedModels,
    int RemovedModelsCount);
