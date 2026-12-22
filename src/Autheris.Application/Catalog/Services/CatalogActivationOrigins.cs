namespace Autheris.Application.Catalog.Services;

/// <summary>
/// Origins of a table deactivation. The origin is stored in the <c>deactivated_by</c> source marker, so a writer can lift only the
/// deactivation it wrote itself. A governance decision (quarantined or inactive lifecycle state) has no origin and is never lifted by a writer.
/// </summary>
public static class CatalogActivationOrigins
{
    /// <summary>Source marker holding the origin of the deactivation.</summary>
    public const string MetaKey = "deactivated_by";

    /// <summary>The Git HTTP API sync deactivated a table that its repository no longer declares.</summary>
    public const string Sync = "sync";

    /// <summary>Data product freshness (or retirement) deactivated the catalog object of a product.</summary>
    public const string ProductFreshness = "product_freshness";

    /// <summary>The dbt semantic manifest import deactivated the virtual table of a model that its manifest no longer contains.</summary>
    public const string SemanticImport = "semantic_import";
}
