namespace Autheris.Application.Governance.Services;

using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;

/// <summary>
/// Resolves an active dataset by its canonical <c>domain.schema.table</c> (see <see cref="DatasetId"/>) without loading the whole catalog.
/// Shared by <c>PATCH /datasets/{datasetId}/catalog-settings</c> (issue #94) and the row filter strategy endpoints (issue #107, 14a), so both use
/// the same resolution. The table GUID is internal and is never accepted. Unknown and inactive datasets are indistinguishable.
/// </summary>
public static class DatasetIdResolver
{
    public static async Task<TableIdentifier?> ResolveActiveAsync(string? id, ITableMetadataRepository metadataRepository, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(metadataRepository);
        if (!DatasetId.TryParse(id, out var identifier))
        {
            return null;
        }

        // Catalog row only: the stored key definition is neither loaded nor validated, so an invalid definition can be replaced.
        return await metadataRepository.GetActiveTableIdentifierAsync(identifier, ct).ConfigureAwait(false);
    }
}
