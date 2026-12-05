namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class DiscoveryService
{
    /// <inheritdoc />
    public async ValueTask<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>> ResolveVisibleColumnsAsync(
        IReadOnlyCollection<TableIdentifier> candidates,
        CatalogCaller caller,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        ArgumentNullException.ThrowIfNull(caller);
        ct.ThrowIfCancellationRequested();
        var empty = new Dictionary<TableIdentifier, IReadOnlySet<string>>();
        if (candidates.Count == 0)
        {
            return empty;
        }

        try
        {
            var sid = await DiscoveryCallerGate.EnsureAllowedAsync(
                caller, _discoveryOptions, _gatewayOptions, rateLimiter: null, ct).ConfigureAwait(false);
            if (_metadataRepository is null || _decisionPoint is null || _consentRepository is null || caller.Principal is null)
            {
                RecordFailure("Required discovery dependency missing.");
                return empty;
            }

            var scopeKey = BuildScopeMemoKey(sid, caller);
            var scoped = await LoadScopedCatalogAsync(caller, sid, scopeKey, ct).ConfigureAwait(false);
            var wanted = new HashSet<TableIdentifier>(candidates);
            var matches = new List<TableMetadata>(Math.Min(wanted.Count, scoped.VisibleTables.Count));
            foreach (var table in scoped.VisibleTables)
            {
                if (wanted.Contains(table.Identifier))
                {
                    matches.Add(table);
                }
            }

            if (matches.Count == 0)
            {
                return empty;
            }

            var objects = await ResolveObjectsBatchAsync(caller, sid, scopeKey, matches, language: null, ct).ConfigureAwait(false);
            var hiddenVisibility = await _visibilityEvaluator.EvaluateUserHiddenVisibilityAsync(
                caller.Principal, caller.Tenant, matches, includeHiddenColumns: false, _ownershipRepository, ct).ConfigureAwait(false);
            var byId = new Dictionary<TableIdentifier, TableMetadata>(matches.Count);
            foreach (var table in matches)
            {
                byId[table.Identifier] = table;
            }

            var result = new Dictionary<TableIdentifier, IReadOnlySet<string>>(objects.Count);
            foreach (var obj in objects)
            {
                if (!TableIdentifier.TryCreate(obj.Domain, obj.Schema, obj.Name, out var id) || !byId.TryGetValue(id, out var table))
                {
                    continue;
                }

                var hiddenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (!hiddenVisibility.CanViewHiddenColumns(table))
                {
                    foreach (var column in table.Columns)
                    {
                        if (column.DiscoveryHidden)
                        {
                            hiddenNames.Add(column.ColumnName);
                        }
                    }
                }

                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var column in DiscoveryColumnVisibility.VisibleColumns(obj))
                {
                    if (!hiddenNames.Contains(column.Name))
                    {
                        names.Add(column.Name);
                    }
                }

                result[id] = names;
            }

            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
#pragma warning disable CA1031 // Fail closed: any failure yields no visible columns.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            RecordFailure(ex, "Discovery ResolveVisibleColumnsAsync failed closed.");
            return empty;
        }
    }
}
