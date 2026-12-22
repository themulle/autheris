namespace Autheris.Modules.DataProducts.Export;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;

/// <summary>
/// Exports the contract of a table for the caller. The table must be discoverable by the caller; a table that does not exist, is hidden from the
/// caller or has no contract gives the same answer (null). Columns are the ones discovery shows the caller.
/// </summary>
public sealed class OdcsExporter(ITableMetadataRepository tables, IDiscoveryService discovery, IDataContractStore contracts)
{
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IDiscoveryService _discovery = discovery ?? throw new ArgumentNullException(nameof(discovery));
    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));

    public async Task<string?> ExportAsync(string? datasetId, ClaimsPrincipal user, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        var id = await DatasetIdResolver.ResolveActiveAsync(datasetId, _tables, ct).ConfigureAwait(false);
        if (id is not { } table)
        {
            return null;
        }

        var caller = new CatalogCaller(user, CatalogChannel.Rest);
        var visibleColumns = await _discovery.ResolveVisibleColumnsAsync([table], caller, ct).ConfigureAwait(false);
        if (!visibleColumns.TryGetValue(table, out var visible))
        {
            return null;
        }

        var contract = await _contracts.FindByTableKeyAsync(DataContractKeys.TableKey(table), ct).ConfigureAwait(false);
        var metadata = await _tables.GetStructuralTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (contract is null || metadata is null)
        {
            return null;
        }

        var columns = metadata.Columns
            .Where(c => visible.Contains(c.ColumnName))
            .Select(c => new ExportColumn(c.ColumnName, c.DataType, c.Description))
            .ToList();
        return OdcsExportWriter.Write(contract, table.TableName, columns, ControlPlanePrivileges.HoldsGovernanceAdminRole(user));
    }
}
