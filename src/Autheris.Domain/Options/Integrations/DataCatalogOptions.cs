using System.ComponentModel.DataAnnotations;
using Autheris.Domain.Model;

namespace Autheris.Domain.Options;

/// <summary>Governance catalog visibility and tag-mapping options (<c>Gateway:Catalog</c>).</summary>
public sealed class DataCatalogOptions
{
    /// <summary>Limits of the in-memory catalog caches (<c>Gateway:Catalog:Cache</c>).</summary>
    public CatalogCacheOptions Cache { get; init; } = new();

    /// <summary>
    /// When true, all authenticated users can view the complete metadata catalog
    /// (for data discovery and access requests). Data access itself remains strictly protected by consents.
    /// Default: false (Zero-Trust: users only see tables in the catalog for which they hold consents).
    /// </summary>
    public bool AllowAuthenticatedCatalogDiscovery { get; init; } = false;

    /// <summary>Issue #111: maximum number of catalog tags per dataset (all sources together). Valid range 1-256, default 32.</summary>
    public int MaxTagsPerDataset { get; init; } = 32;

    /// <summary>
    /// Precedence order of documentation sources from highest to lowest priority.
    /// Sources with a lower rank cannot overwrite existing descriptions from higher-ranked sources.
    /// </summary>
    public List<string>? DocumentationSourcePrecedence { get; init; }

    private static readonly string[] DefaultDocumentationSourcePrecedence = ["Manual", "DataCatalog", "dbt", "OpenApi", "Database", "Default"];

    /// <summary>
    /// <see cref="DocumentationSourcePrecedence"/> when configured (it replaces the default order entirely; the configuration binder appends
    /// to pre-filled lists, hence no initializer), otherwise Manual, DataCatalog, dbt, OpenApi, Database, Default.
    /// </summary>
    public IReadOnlyList<string> GetEffectiveDocumentationSourcePrecedence() => DocumentationSourcePrecedence ?? (IReadOnlyList<string>)DefaultDocumentationSourcePrecedence;

}

/// <summary>dbt Cloud/manifest integration options (<c>Gateway:Dbt</c>).</summary>
public sealed class DbtOptions
{
    /// <summary>Enables dbt manifest synchronization and webhook handling.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Shared HMAC secret used to verify incoming dbt Cloud webhook signatures.</summary>
    public string WebhookSecret { get; init; } = string.Empty;

    /// <summary>
    /// Issue #282: a dbt sync registers manifest models and sources that have no catalog entry yet, when their database resolves
    /// to a configured SQL data source. false keeps the previous behaviour (update existing entries only).
    /// </summary>
    public bool CreateMissingTables { get; init; } = true;

    /// <summary>
    /// Issue #282: newly registered tables are inactive (invisible) until an administrator activates them. true makes
    /// them live without masks or consents; configuration only, never a request parameter.
    /// </summary>
    public bool ActivateNewTables { get; init; }

    /// <summary>
    /// Issue #282: dbt database name to<c>DataSources.Connections</c> key. A database without an entry resolves to the
    /// connection of the same name (case-insensitive); there is no wildcard and no default connection.
    /// </summary>
    public Dictionary<string, string> DatabaseMappings { get; init; } = new(StringComparer.OrdinalIgnoreCase);
}
