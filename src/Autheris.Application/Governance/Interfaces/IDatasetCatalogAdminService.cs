namespace Autheris.Application.Governance.Interfaces;

using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Issue #111 ( C-2): one edit of the admin-managed settings of a dataset. A null member is "unchanged", never a reset;
/// an empty <see cref="ReplaceTags"/> list replaces the admin tags with none. <see cref="State"/>, <see cref="Keys"/> and <see cref="RequiredFilters"/>
/// are structural and need governance capacity; an empty (non-null) <see cref="RequiredFilters"/> clears the filters. All present members are applied
/// in one transaction or none of them.
/// </summary>
public sealed record DatasetCatalogEdit(
    IReadOnlyList<string>? ReplaceTags,
    IReadOnlyList<string>? AddTags,
    IReadOnlyList<string>? RemoveTags,
    string? MinGroupSize = null,
    bool? NonPersonal = null,
    bool? DiscoveryHidden = null,
    IReadOnlyList<string>? HiddenColumns = null,
    bool? SamplesDisabled = null,
    string? State = null,
    string? StateReason = null,
    DatasetKeyEdit? Keys = null,
    DatasetRequiredFilters? RequiredFilters = null,
    DatasetProtectionEdit? Protection = null)
{
    /// <summary>
    /// The resolved security context of the caller, used for the owner and administrator rules of the <see cref="Protection"/> member. When null
    /// the context is derived from the principal claims only.
    /// </summary>
    public Autheris.Domain.Security.SecurityPrincipalContext? CallerContext { get; init; }

    /// <summary>The parsed <c>If-Match</c> entity tags; null means unconditional.</summary>
    public IReadOnlyList<string>? IfMatch { get; init; }

    /// <summary>An <c>If-Match</c> header that could not be parsed; answered as <see cref="DatasetCatalogOutcome.PreconditionFailed"/> after authorization.</summary>
    public bool IfMatchMalformed { get; init; }

    /// <summary>A request body that could not be bound (missing or wrong shape); answered as <see cref="DatasetCatalogOutcome.InvalidRequest"/> after authorization.</summary>
    public bool Malformed { get; init; }
}

/// <summary>
/// The table protection member of a settings edit: the declared class (null clears the override so the container default applies) and the
/// mask category (null clears it). The writer source (ADMIN or OWNER) is derived from the caller, never taken from the request.
/// </summary>
public sealed record DatasetProtectionEdit(Autheris.Domain.Security.ProtectionClass? Class, string? MaskCategory);

/// <summary>
/// Result classes of <see cref="IDatasetCatalogAdminService"/>. <see cref="NotFound"/> is identical for unknown, inactive and non-manageable datasets.
/// For reads, <see cref="Unchanged"/> means "found and returned".
/// </summary>
public enum DatasetCatalogOutcome
{
    Applied,
    Unchanged,
    Forbidden,
    NotFound,
    InvalidTag,
    TagLimitExceeded,
    InvalidColumns,
    InvalidRequest,
    Unavailable,
    PreconditionFailed,
    InvalidKeyDefinition
}

/// <summary>Outcome plus, on success, the resolved dataset and its settings after the edit.</summary>
public sealed record DatasetCatalogResult(
    DatasetCatalogOutcome Outcome,
    TableIdentifier? Table = null,
    DatasetCatalogSettings? Settings = null,
    string? Warning = null,
    string? RequiredPolicy = null,
    DatasetSettingsSnapshot? Snapshot = null,
    string? ETag = null)
{
    /// <summary>
    /// True when the caller holds governance capacity, so the structural members of <see cref="Snapshot"/> (state, keys, required filters) may be
    /// returned to it. Channels redact them otherwise.
    /// </summary>
    public bool StructuralVisible { get; init; }

    /// <summary>The protection write result; present only when the edit carried a protection member that was applied or evaluated.</summary>
    public Autheris.Application.Governance.Domains.ProtectionWriteOutcome? Protection { get; init; }

    public bool IsSuccess => Outcome is DatasetCatalogOutcome.Applied or DatasetCatalogOutcome.Unchanged;
}

/// <summary>
/// The only writer of dataset tags and discovery flags (REST, declarative manifest and the MCP admin tool all call it). It authorizes from the
/// authenticated principal through <c>CallerScopeResolver</c>and the ownership store, never from request fields ( A-5).
/// </summary>
public interface IDatasetCatalogAdminService
{
    /// <summary>
    /// <paramref name="source"/> is <c>admin</c>, <c>manifest</c> or <c>mcp</c> (audit detail only). <paramref name="dryRun"/> runs the same authorization,
    /// tenant rule and validation (so it is no visibility oracle), reports <see cref="DatasetCatalogOutcome.Applied"/> or
    /// <see cref="DatasetCatalogOutcome.Unchanged"/> and writes neither data nor audit.
    /// </summary>
    Task<DatasetCatalogResult> ApplyAsync(ClaimsPrincipal? caller, string datasetId, DatasetCatalogEdit edit, string source, CancellationToken ct, bool dryRun = false);

    /// <summary>One aggregated, throttled probe audit entry for the entries a manifest skipped as unknown or not manageable (non-administrators only).</summary>
    Task RecordManifestProbesAsync(ClaimsPrincipal? caller, int attempts, CancellationToken ct);

    Task<DatasetCatalogResult> GetAsync(ClaimsPrincipal? caller, string datasetId, CancellationToken ct);
}
