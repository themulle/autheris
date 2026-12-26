namespace Autheris.Application.Catalog.Semantic;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// EXT-08: Map resolving dbt test and model unique IDs to full <see cref="TableIdentifier"/>s. Populated by manifest sync and stored, so that a
/// replica that did not handle the sync knows it too.
/// </summary>
public interface IDbtTestTargetMap
{
    void Replace(
        IReadOnlyDictionary<string, TableIdentifier> modelToTable,
        IReadOnlyDictionary<string, IReadOnlyList<string>> testToModels);

    /// <summary>Stores the map for the other replicas; call it after the tables of the manifest are in the catalog.</summary>
    Task SaveAsync(CancellationToken ct = default);

    /// <summary>Takes the stored map over, which another replica may have replaced. A map that was never stored leaves this one as it is.</summary>
    Task RefreshAsync(CancellationToken ct = default);

    bool TryResolveTest(string testUniqueId, out IReadOnlyList<TableIdentifier> tables);

    bool TryResolveModel(string modelUniqueId, out TableIdentifier table);

    IReadOnlyDictionary<string, TableIdentifier> GetKnownModels();
}
