using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Security;
using MemoryPack;

namespace Autheris.Domain.Model;

/// <summary>
/// High-speed binary DTO serialized with MemoryPack for Redis L2 caching.
/// Zero-allocation, blitting-optimized binary layout.
/// </summary>
[MemoryPackable]
public partial class CachedConsentEnvelope
{
    public string Domain { get; set; } = "default";
    public string Schema { get; set; } = string.Empty;
    public string TableName { get; set; } = string.Empty;
    public bool IsAllowed { get; set; }
    public long Epoch { get; set; }
    public string? RowFilterSql { get; set; }
    public bool HasUnconstrainedColumnAllow { get; set; }
    public Dictionary<string, int> ColumnAccess { get; set; } = new();
    public List<string> DeniedReasons { get; set; } = new();

    /// <summary>WP-X0l: the consent row filter inputs (JSON), so that a typed row policy can be rebuilt from an L2 hit. Appended last (MemoryPack layout).</summary>
    public string? RowFilterRecipeJson { get; set; }

    /// <summary>
    /// Current layout of the restricted-scope fields; an entry with another value (a legacy entry has 0) is a cache miss. Also raised when the
    /// rules for writing an entry change (5: only the table access policy writes one), so a replica of an earlier version shares none.
    /// </summary>
    public const int CurrentRestrictionLayout = 5;

    /// <summary>layout marker of the restriction fields (<see cref="CurrentRestrictionLayout"/>). Appended last (MemoryPack layout).</summary>
    public int RestrictionLayout { get; set; }

    /// <summary>Fingerprint of the restricted-scope list of the writing instance; a reader with another list treats the entry as a miss.</summary>
    public string? RestrictionFingerprint { get; set; }

    /// <summary>The restricted scopes held by the caller of the cached decision; null/empty = unrestricted caller.</summary>
    public List<string>? RestrictedScopesHeld { get; set; }

    /// <summary>The columns cleared by a scope-specific rule (see <see cref="RestrictedScopeClearance.ClearedColumns"/>).</summary>
    public List<string>? ScopeClearedColumns { get; set; }

    /// <summary>Absolute UTC expiry of the cached grant/decision. Appended last (MemoryPack layout).</summary>
    public DateTimeOffset ValidUntil { get; set; }

    public long ClusterGlobalGeneration { get; set; }

    /// <summary>Whether the cached decision belongs to a delegated (OBO) source, which never uses the epoch staleness budget. Appended last (MemoryPack layout).</summary>
    public bool IsDelegatedSource { get; set; }

    /// <summary>The denial kind of the decision (<see cref="TableAccessDenialKind"/>). Appended last (MemoryPack layout).</summary>
    public int DenialKind { get; set; }

    /// <summary>The decision trace (JSON). Appended last (MemoryPack layout).</summary>
    public string? ReasonsJson { get; set; }

    /// <summary>The grants that contributed to the decision (JSON). Appended last (MemoryPack layout).</summary>
    public string? GrantsJson { get; set; }

    /// <summary>The restrictions of explicit DENY consents (<see cref="ExplicitRestrictions"/>, JSON). Appended last (MemoryPack layout).</summary>
    public string? ExplicitRestrictionsJson { get; set; }

    /// <summary>Policy epoch of the decision. Appended last (MemoryPack layout).</summary>
    public long PolicyEpoch { get; set; }

    /// <summary>Catalog epoch of the decision (<c>null</c> when none was recorded). Appended last (MemoryPack layout).</summary>
    public long? CatalogEpoch { get; set; }

    /// <summary>The columns whose clear level is not a release (<see cref="TableAccessDecision.UnreleasedClearColumns"/>). Appended last (MemoryPack layout).</summary>
    public List<string>? UnreleasedClearColumns { get; set; }

    public static CachedConsentEnvelope FromDecision(
        TableAccessDecision decision,
        long epoch,
        string? restrictionFingerprint = null,
        DateTimeOffset validUntil = default,
        long clusterGlobalGeneration = 0,
        bool isDelegatedSource = false)
    {
        ArgumentNullException.ThrowIfNull(decision);

        var env = new CachedConsentEnvelope
        {
            Domain = string.IsNullOrWhiteSpace(decision.Table.Domain) ? "default" : decision.Table.Domain,
            Schema = decision.Table.Schema ?? string.Empty,
            TableName = decision.Table.TableName ?? string.Empty,
            IsAllowed = decision.IsAllowed,
            Epoch = epoch,
            RowFilterSql = decision.CombinedRowFilterSql,
            HasUnconstrainedColumnAllow = decision.HasUnconstrainedColumnAllow,
            ColumnAccess = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
            DeniedReasons = new List<string>(decision.DeniedReasons),
            RowFilterRecipeJson = decision.ConsentFilterRecipe?.ToJson(),
            RestrictionLayout = CurrentRestrictionLayout,
            RestrictionFingerprint = restrictionFingerprint ?? RestrictedScopePolicy.Default.Fingerprint,
            RestrictedScopesHeld = decision.ScopeClearance is { } clearance ? [.. clearance.RestrictedScopesHeld] : null,
            ScopeClearedColumns = decision.ScopeClearance is { } cleared ? [.. cleared.ClearedColumns] : null,
            ValidUntil = validUntil,
            ClusterGlobalGeneration = clusterGlobalGeneration,
            IsDelegatedSource = isDelegatedSource,
            DenialKind = (int)decision.DenialKind,
            ReasonsJson = JsonSerializer.Serialize(decision.Reasons.Select(static r => new ReasonDto(r.Step, r.Code, r.SourceKind, r.SourceId, r.Column))),
            GrantsJson = JsonSerializer.Serialize(decision.Grants.Select(static g => new GrantDto(g.GrantId, g.Source, g.ValidFrom, g.ValidUntil))),
            ExplicitRestrictionsJson = decision.ExplicitRestrictions.ToJson(),
            PolicyEpoch = decision.PolicyEpoch,
            CatalogEpoch = decision.CatalogEpoch,
            UnreleasedClearColumns = decision.UnreleasedClearColumns is { Count: > 0 } unreleased ? [.. unreleased] : null
        };

        foreach (var (col, level) in decision.ColumnAccess)
        {
            env.ColumnAccess[col] = (int)level;
        }

        return env;
    }

    /// <summary>
    /// The decision of this entry, or <c>null</c> (a cache miss) when the entry has another layout (legacy) or was written under another
    /// restricted-scope list (<paramref name="expectedFingerprint"/>): the restriction of such a decision cannot be trusted.
    /// </summary>
    public TableAccessDecision? ToDecision(string expectedFingerprint)
        => ToDecision(expectedFingerprint, utcNow: null);

    /// <summary>
    /// The decision of this entry, or <c>null</c> (a cache miss) when the entry is expired against <paramref name="utcNow"/>,
    /// has an older layout, or was written under another restricted-scope list (<paramref name="expectedFingerprint"/>).
    /// </summary>
    public TableAccessDecision? ToDecision(string expectedFingerprint, DateTimeOffset? utcNow)
    {
        ArgumentNullException.ThrowIfNull(expectedFingerprint);
        if (RestrictionLayout != CurrentRestrictionLayout
            || !string.Equals(RestrictionFingerprint, expectedFingerprint, StringComparison.Ordinal))
        {
            return null;
        }

        if (utcNow.HasValue && (ValidUntil == default || utcNow.Value >= ValidUntil))
        {
            return null;
        }

        // A value that cannot be decoded is a miss: the decision is then evaluated again instead of being trusted without it.
        if (!Enum.IsDefined(typeof(TableAccessDenialKind), DenialKind)
            || (IsAllowed && DenialKind != (int)TableAccessDenialKind.None)
            || !TryDecodeReasons(ReasonsJson, out var reasons)
            || !TryDecodeGrants(GrantsJson, out var grants)
            || !ExplicitRestrictions.TryParse(ExplicitRestrictionsJson, out var explicitRestrictions)
            || explicitRestrictions is null)
        {
            return null;
        }

        var colMap = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var (col, levelVal) in ColumnAccess)
        {
            var candidate = (ColumnAccessLevel)levelVal;
            colMap[col] = candidate is ColumnAccessLevel.Deny or ColumnAccessLevel.Mask or ColumnAccessLevel.Clear
                ? candidate
                : ColumnAccessLevel.Deny;
        }

        var tableId = new TableIdentifier(
            string.IsNullOrWhiteSpace(Domain) ? "default" : Domain,
            string.IsNullOrWhiteSpace(Schema) ? "public" : Schema,
            string.IsNullOrWhiteSpace(TableName) ? "table" : TableName);

        return new TableAccessDecision(
            tableId,
            IsAllowed,
            colMap,
            RowFilterSql,
            DeniedReasons,
            HasUnconstrainedColumnAllow)
        {
            DenialKind = (TableAccessDenialKind)DenialKind,
            Reasons = reasons,
            Grants = grants,
            ExplicitRestrictions = explicitRestrictions,
            PolicyEpoch = PolicyEpoch,
            CatalogEpoch = CatalogEpoch,
            UnreleasedClearColumns = UnreleasedClearColumns is { Count: > 0 } unreleased ? new HashSet<string>(unreleased, StringComparer.OrdinalIgnoreCase) : null,
            // A recipe that does not parse is dropped: a decision with row-filter text but without a recipe is not trusted as typed.
            ConsentFilterRecipe = ConsentRowFilterRecipe.TryParse(RowFilterRecipeJson, out var recipe) ? recipe : null,
            ScopeClearance = RestrictedScopesHeld is { Count: > 0 } held
                ? new RestrictedScopeClearance(
                    new HashSet<string>(held, StringComparer.OrdinalIgnoreCase),
                    new HashSet<string>(ScopeClearedColumns ?? [], StringComparer.OrdinalIgnoreCase))
                : null
        };
    }

    private sealed record ReasonDto(DecisionStep Step, string Code, string? SourceKind, string? SourceId, string? Column);

    private sealed record GrantDto(string GrantId, GrantSourceKind Source, DateTimeOffset ValidFrom, DateTimeOffset? ValidUntil);

    private static bool TryDecodeReasons(string? json, out List<DecisionReason> reasons)
    {
        reasons = [];
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            var dtos = JsonSerializer.Deserialize<List<ReasonDto?>>(json);
            if (dtos is null || dtos.Any(static d => d is null || d.Code is null || !Enum.IsDefined(d.Step)))
            {
                return false;
            }

            reasons = dtos.Select(static d => new DecisionReason(d!.Step, d.Code, d.SourceKind, d.SourceId, d.Column)).ToList();
            return true;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            return false;
        }
    }

    private static bool TryDecodeGrants(string? json, out List<DecisionGrantRef> grants)
    {
        grants = [];
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            var dtos = JsonSerializer.Deserialize<List<GrantDto?>>(json);
            if (dtos is null || dtos.Any(static d => d is null || d.GrantId is null || !Enum.IsDefined(d.Source)))
            {
                return false;
            }

            grants = dtos.Select(static d => new DecisionGrantRef(d!.GrantId, d.Source, d.ValidFrom, d.ValidUntil)).ToList();
            return true;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            return false;
        }
    }
}
