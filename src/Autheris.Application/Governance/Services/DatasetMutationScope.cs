namespace Autheris.Application.Governance.Services;

using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Model;

/// <summary>
/// The scope rule of a structural dataset change (state, keys, required filters). Every catalog table may be changed; a semantic virtual
/// table only when it belongs to the governance domain's semantic schema. Foreign and unknown tables answer alike.
/// </summary>
public static class DatasetMutationScope
{
    public static bool MayMutate(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return !SemanticVirtualTables.IsInSemanticDomain(table.Identifier) || SemanticVirtualTables.BelongsToDomain(table);
    }
}
