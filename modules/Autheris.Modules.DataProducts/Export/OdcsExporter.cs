namespace Autheris.Modules.DataProducts.Export;

using System;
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
using Autheris.Domain.Model;

/// <summary>
/// Exports the contract of a table for the caller. The table must be discoverable by the caller; a table that does not exist, is hidden from the
/// caller or has no contract gives the same answer (null). Columns and their texts are the ones discovery shows the caller: for a column whose texts it
/// withholds, the description and the rules are left out.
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
        DiscoveryObject? seen;
        try
        {
            seen = await _discovery.GetAsync(table, caller, ct).ConfigureAwait(false);
        }
        catch (DiscoveryStatusException ex) when (ex.Kind != DiscoveryFailureKind.RateLimited)
        {
            return null;
        }

        if (seen is null || await _contracts.FindByTableKeyAsync(DataContractKeys.TableKey(table), ct).ConfigureAwait(false) is not { } contract)
        {
            return null;
        }

        var columns = DiscoveryColumnVisibility.VisibleColumns(seen)
            .Select(c => new ExportColumn(c.Name, c.DataType, c.Description) { WithholdsTexts = seen.HiddenTextColumns.Contains(c.Name) })
            .ToList();
        return OdcsExportWriter.Write(contract, table.TableName, columns, ControlPlanePrivileges.HoldsGovernanceAdminRole(user));
    }
}
