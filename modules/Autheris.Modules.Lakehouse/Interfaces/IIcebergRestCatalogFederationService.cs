namespace Autheris.Extensions.Lakehouse.Interfaces;

using Autheris.Modules.Lakehouse.Models;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// F-DATA-05: Apache Iceberg REST Catalog (IRC) Federation and Dynamic STS Credential Vending service.
/// </summary>
public interface IIcebergRestCatalogFederationService
{
    ValueTask<IReadOnlyList<string>> ListNamespacesAsync(string catalog, ClaimsPrincipal principal, CancellationToken ct = default);
    ValueTask<IReadOnlyList<string>> ListTablesAsync(string catalog, string @namespace, ClaimsPrincipal principal, CancellationToken ct = default);
    ValueTask<IcebergLoadTableResponse> LoadTableAsync(string catalog, string @namespace, string table, ClaimsPrincipal principal, CancellationToken ct = default);
    ValueTask<IcebergLoadTableResponse> LoadTableAsync(string catalog, TableIdentifier table, ClaimsPrincipal principal, CancellationToken ct = default);
    ValueTask<VendedStorageCredential> VendCredentialAsync(string catalog, string @namespace, string table, ClaimsPrincipal principal, CancellationToken ct = default);
    ValueTask<VendedStorageCredential> VendCredentialAsync(string catalog, TableIdentifier table, ClaimsPrincipal principal, CancellationToken ct = default);
}
