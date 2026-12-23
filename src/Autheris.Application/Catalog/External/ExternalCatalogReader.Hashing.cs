namespace Autheris.Application.Catalog.External;

using System.Collections.Generic;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Model;

public sealed partial class ExternalCatalogReader
{
    /// <summary>Computes the admin representation hash of a catalog object (the change-detection key of the external change feed).</summary>
    public static string ComputeAdminRepresentationHash(
        TableMetadata table,
        IReadOnlyList<ContainerOwnerEntry> owners,
        DiscoveryArtifacts? artifacts,
        EffectiveProtection? protection = null) =>
        ExternalCatalogHash.Compute(table, owners, artifacts, protection);
}
