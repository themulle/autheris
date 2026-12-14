namespace Autheris.Application.Catalog;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Catalog lookup port that avoids full catalog scans on per-request hot paths.
/// </summary>
public interface ICatalogLookup
{
    Task<TableMetadata?> FindByIdentifierAsync(TableIdentifier identifier, CancellationToken ct = default);

    Task<TableMetadata?> FindByEntityNameAsync(string entityName, CancellationToken ct = default);

    Task<IReadOnlyList<TableMetadata>> GetTenantTablesAsync(CancellationToken ct = default);

    void Invalidate();
}
