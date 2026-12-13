namespace Autheris.Domain.Options;

/// <summary>
/// F-GOV-08: Dynamic Schema Contracts &amp; Tag-based Projection.
/// Allows slicing the supergraph into isolated contract views (@tag / @inaccessible) for partners, mobile, and web.
/// </summary>
public sealed class SchemaContractsOptions
{
    /// <summary>Enables dynamic tag-based schema contract projection.</summary>
    public bool Enabled { get; init; } = false;

    /// <summary>Name of the default schema contract applied when a caller specifies none.</summary>
    public string DefaultContract { get; init; } = "default";

    /// <summary>Named schema contract definitions keyed by contract identifier.</summary>
    public Dictionary<string, SchemaContractDefinitionOptions> Contracts { get; init; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>Definition of a single schema contract projection.</summary>
public sealed class SchemaContractDefinitionOptions
{
    /// <summary>Protection classes explicitly included in this contract view.</summary>
    public List<Autheris.Domain.Security.ProtectionClass> IncludedClasses { get; init; } = [];

    /// <summary>Protection classes excluded from this contract view.</summary>
    public List<Autheris.Domain.Security.ProtectionClass> ExcludedClasses { get; init; } = [];

    /// <summary>When true, excludes fields marked <c>@inaccessible</c> from this contract view.</summary>
    public bool ExcludeInaccessible { get; init; } = true;

    /// <summary>Optional allowlist of table names exposed by this contract.</summary>
    public List<string> AllowedTables { get; init; } = [];
}
