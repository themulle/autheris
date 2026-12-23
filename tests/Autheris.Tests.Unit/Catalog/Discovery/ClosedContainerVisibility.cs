namespace Autheris.Tests.Unit.Catalog.Discovery;

using Autheris.Application.Services;
using Autheris.Application.Governance.Contracts;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Catalog visibility that shows only the listed tables; every other table behaves like an unknown one.</summary>
internal sealed class ClosedContainerVisibility(IEnumerable<TableMetadata> visible) : ICatalogVisibilityService
{
    private readonly Dictionary<TableIdentifier, TableMetadata> _visible = visible.ToDictionary(t => t.Identifier);

    public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, SchemaContractDefinition? contract = null, CancellationToken ct = default)
        => ValueTask.FromResult(CatalogVisibleSet.Empty);

    public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default)
        => ValueTask.FromResult<CatalogVisibleRow?>(_visible.TryGetValue(table, out var t) ? new CatalogVisibleRow(t, CatalogOutputShape.Full) : null);

    public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default)
        => ValueTask.FromResult<IReadOnlySet<TableIdentifier>>(candidates.Where(_visible.ContainsKey).ToHashSet());
}
