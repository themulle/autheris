using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// The stored result of a catalog write for a private repository fake: like the persistent repository, a write is merged with the stored
/// governance state (<see cref="TableMetadata.WriteIntent"/>) and a new table gets an id.
/// </summary>
public static class StoredStateMerge
{
    public static TableMetadata Apply(TableMetadata incoming, TableMetadata? stored)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        var merged = CatalogGovernanceRatchet.Merge(incoming, stored);
        return merged.Table.Id == Guid.Empty ? merged with { Table = merged.Table with { Id = Guid.NewGuid() } } : merged;
    }
}
