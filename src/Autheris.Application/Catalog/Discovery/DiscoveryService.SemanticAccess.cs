namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class DiscoveryService
{
    // Issue #1761: the semantic read decision per (tenant, model table) of this request; null means "not granted".
    private readonly Dictionary<(TenantId, TableIdentifier), TableAccessDecision?> _semanticReadMemo = [];
    private SemanticModelAccessDecider? _semanticAccessDecider;

    /// <summary>
    /// Issue #1761: true for a semantic model of the caller's tenant. Its access state is the read decision of the semantic query path
    /// (<see cref="SemanticModelAccessDecider"/>), not the decision on the virtual table: the model is queried through its backing table.
    /// </summary>
    private static bool IsCallerSemanticModel(TableMetadata table, CatalogCaller caller) =>
        SemanticVirtualTables.BelongsToTenant(table, caller.Tenant);

    /// <summary>
    /// Issue #1761: the semantic read decision of every semantic model of the caller's tenant in <paramref name="tables"/>, keyed by table.
    /// A missing catalog, model, backing table or decision dependency, and any failure, is "not granted" (null), never an allow.
    /// </summary>
    private async Task<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>> DecideSemanticModelReadsAsync(
        CatalogCaller caller,
        IReadOnlyList<TableMetadata> tables,
        CancellationToken ct)
    {
        Dictionary<TableIdentifier, TableAccessDecision?>? result = null;
        foreach (var table in tables)
        {
            if (!IsCallerSemanticModel(table, caller))
            {
                continue;
            }

            result ??= [];
            var key = (caller.Tenant, table.Identifier);
            TableAccessDecision? decision;
            bool cached;
            lock (_memoLock)
            {
                cached = _semanticReadMemo.TryGetValue(key, out decision);
            }

            if (!cached)
            {
                decision = await DecideSemanticModelReadAsync(caller, table, ct).ConfigureAwait(false);
                lock (_memoLock)
                {
                    _semanticReadMemo[key] = decision;
                }
            }

            result[table.Identifier] = decision;
        }

        return result ?? (IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>)EmptySemanticReads;
    }

    private static readonly Dictionary<TableIdentifier, TableAccessDecision?> EmptySemanticReads = [];

    private async Task<TableAccessDecision?> DecideSemanticModelReadAsync(CatalogCaller caller, TableMetadata table, CancellationToken ct)
    {
        if (_semanticCatalog is null || _metadataRepository is null || _decisionPoint is null || caller.Principal is null)
        {
            return null;
        }

        try
        {
            var model = await _semanticCatalog.GetSemanticModelAsync(table.Identifier.TableName, caller.Tenant, ct).ConfigureAwait(false);
            if (model is null)
            {
                return null;
            }

            _semanticAccessDecider ??= new SemanticModelAccessDecider(_decisionPoint, _consentRepository, _grantLimits, _timeProvider, _logger);
            var decision = await _semanticAccessDecider
                .DecideModelReadAsync(caller.Principal, caller.Tenant, model, _metadataRepository, ct)
                .ConfigureAwait(false);
            return decision is { IsAllowed: true } ? decision : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Semantic model access decision failed during discovery; the model is reported as not granted.");
            return null;
        }
    }
}
