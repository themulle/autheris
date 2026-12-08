namespace Autheris.Application.Catalog.Services;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// One uniform "not found" for an object the caller cannot see: unknown, owned by another tenant, hidden by the catalog visibility rule,
/// or unresolvable (a lookup error). A caller learns nothing beyond "not found" (no existence oracle).
/// </summary>
internal static class VisibleObjectResolver
{
    internal static async Task<(bool Found, TableMetadata? Visible, TableMetadata? Raw)> ResolveAsync(
        ITableMetadataRepository tables,
        ICatalogVisibilityService visibility,
        SecurityPrincipalContext caller,
        TenantId tenant,
        TableIdentifier id,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(visibility);
        ArgumentNullException.ThrowIfNull(caller);

        try
        {
            if (tenant.Value is null)
            {
                return (false, null, null);
            }

            var metadata = await tables.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
            if (metadata is null
                || (metadata.OwnerTenantId is { } ownerTenant && !string.Equals(ownerTenant, tenant.Value, StringComparison.Ordinal)))
            {
                return (false, null, null);
            }

            var visible = await visibility.FindVisibleAsync(new CatalogCaller(caller.Principal, tenant, CatalogChannel.Rest), id, ct).ConfigureAwait(false);
            return visible is { Table: { } visibleTable }
                ? (true, visibleTable, metadata)
                : (false, null, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, null, null);
        }
    }
}
