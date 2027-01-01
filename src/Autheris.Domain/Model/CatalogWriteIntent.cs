namespace Autheris.Domain.Model;

/// <summary>How a catalog write relates to the governance state that is already stored for the table.</summary>
public enum CatalogWriteMode
{
    /// <summary>
    /// Default. The stored governance state (activation and lifecycle, required filters, masks, classifications, protection and the
    /// column fields the write does not deliver) is kept; the write can only tighten it.
    /// </summary>
    PreserveGovernance = 0,

    /// <summary>The given state is written as it is (restoring a previous state), except that a stored lifecycle state that denies access always wins.</summary>
    Replace = 1
}

/// <summary>
/// Write intent of a catalog upsert, carried on <see cref="TableMetadata.WriteIntent"/>. The merge with the stored state runs inside the
/// locked write transaction, on the rows read there, so the result never depends on a read that happened earlier.
/// </summary>
public sealed record CatalogWriteIntent
{
    /// <summary>The default intent: preserve the stored governance state.</summary>
    public static CatalogWriteIntent Preserve { get; } = new();

    public CatalogWriteMode Mode { get; init; } = CatalogWriteMode.PreserveGovernance;

    /// <summary>
    /// The caller owns the data source routing of the table (source type, HTTP endpoint, plugin name and documentation source) and writes it
    /// as given; otherwise a stored routing is kept.
    /// </summary>
    public bool IncomingOwnsRouting { get; init; }

    /// <summary>
    /// The origin the caller deactivates tables with (the value of the <c>deactivated_by</c> source marker). A stored deactivation is lifted
    /// only by the origin that wrote it; a stored lifecycle state that denies access is never lifted.
    /// </summary>
    public string? ActivationOrigin { get; init; }

    /// <summary>
    /// The caller owns the model identity and descriptive fields of the table (dbt unique id, object kind, source type, titles, descriptions,
    /// source marker and the column titles, meta and roles) and writes them as given, including a cleared value. A stored lifecycle state and
    /// a stored deactivation origin are still kept. The non-personal flag is lowered whenever the caller delivers false.
    /// </summary>
    public bool IncomingOwnsModelIdentity { get; init; }

    /// <summary>
    /// With <see cref="IncomingOwnsModelIdentity"/>: the caller applied its own rules to the non-personal flag, so it may also raise it.
    /// Without it a stored false stays false.
    /// </summary>
    public bool IncomingDecidesNonPersonal { get; init; }

    /// <summary>
    /// A person writes the table definition through the catalog API. A text the definition states replaces a text approved in a review; every other
    /// writer leaves approved texts alone.
    /// </summary>
    public bool IsDirectEdit { get; init; }

    /// <summary>
    /// Columns the caller decided to leave without a mask: their <see cref="MaskingRule.AwaitingDecision"/> mask is removed. Every other
    /// stored mask stays, whatever is named here.
    /// </summary>
    public IReadOnlyList<string> ReleasedColumns { get; init; } = [];

    /// <summary>The caller owns the discovery visibility of a table it has just onboarded and may make it visible.</summary>
    public bool IncomingOwnsDiscoveryVisibility { get; init; }
}
