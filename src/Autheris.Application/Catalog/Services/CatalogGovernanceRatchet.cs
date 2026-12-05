namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// SEC M-32: Merge semantics for catalog / metadata mirror syncs. Governance-relevant flags may only be tightened:
/// four-eyes, sensitivity, column sensitivity and masking rules are never weakened, a deactivated table stays inactive,
/// and data source routing fields (DataSourceType, HttpEndpoint, PluginName, SourceType, SourceName) unknown to catalogs
/// are preserved.
/// Columns missing from the incoming snapshot keep their persisted protection.
/// the result is derived from the persisted table, columns and metadata, so properties a catalog does not
/// own (e.g. required filter columns, enforcement mode, physical database name, localized texts) are never wiped by a sync.
/// </summary>
public static class CatalogGovernanceRatchet
{
    public static TableMetadata Merge(TableMetadata incoming, TableMetadata? existing)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        if (existing == null)
        {
            return incoming;
        }

        var inTable = incoming.Table;
        var exTable = existing.Table;
        var tableId = exTable.Id != Guid.Empty ? exTable.Id : inTable.Id;

        int? mergedMinGroupSize = exTable.MinGroupSize.HasValue && inTable.MinGroupSize.HasValue
            ? Math.Max(exTable.MinGroupSize.Value, inTable.MinGroupSize.Value)
            : exTable.MinGroupSize ?? inTable.MinGroupSize;

        // the merge starts from the persisted table so every property a catalog does not own (required filter
        // columns / groups, enforcement mode, physical database, location, row filter, group size, tags, visibility, expected
        // rows, routing fields) survives the sync. Only catalog-owned descriptive fields and the ratcheted governance flags are
        // overridden. Routing fields (DataSourceType, HttpEndpoint, PluginName) are never overridden.
        var table = exTable with
        {
            Id = tableId,
            SourceType = !string.IsNullOrWhiteSpace(exTable.SourceType) ? exTable.SourceType : inTable.SourceType,
            SourceName = RatchetSourceName(exTable.SourceName, inTable.SourceName, existing.Identifier.Domain),
            SchemaName = inTable.SchemaName,
            TableName = inTable.TableName,
            DisplayName = !string.IsNullOrWhiteSpace(inTable.DisplayName) ? inTable.DisplayName : exTable.DisplayName,
            Description = inTable.Description ?? exTable.Description,
            LongDescription = inTable.LongDescription ?? exTable.LongDescription,
            SourceDescription = inTable.SourceDescription ?? exTable.SourceDescription,
            SourceMeta = MergeSourceMeta(exTable.SourceMeta, inTable.SourceMeta),
            Texts = inTable.Texts is { IsEmpty: false } ? inTable.Texts : exTable.Texts,
            DocumentationSource = inTable.DocumentationSource ?? exTable.DocumentationSource,
            IsActive = exTable.IsActive && inTable.IsActive,
            DataSourceType = exTable.DataSourceType,
            EnforcementMode = exTable.EnforcementMode != Autheris.Domain.Options.EnforcementMode.AutherisEnforced ? exTable.EnforcementMode : inTable.EnforcementMode,
            PhysicalDatabaseName = !string.IsNullOrWhiteSpace(exTable.PhysicalDatabaseName) ? exTable.PhysicalDatabaseName : inTable.PhysicalDatabaseName,
            Location = !string.IsNullOrWhiteSpace(exTable.Location) ? exTable.Location : inTable.Location,
            HttpEndpoint = MergeHttpEndpoint(exTable, inTable),
            PluginName = !string.IsNullOrWhiteSpace(exTable.PluginName) ? exTable.PluginName : inTable.PluginName,
            Tags = exTable.Tags,
            RlsExpression = !string.IsNullOrWhiteSpace(exTable.RlsExpression) ? exTable.RlsExpression : inTable.RlsExpression,
            MinGroupSize = mergedMinGroupSize,
            NonPersonal = exTable.NonPersonal,
            SmallGroupStrategy = exTable.SmallGroupStrategy ?? inTable.SmallGroupStrategy,
            RequiredFilterColumns = UnionRequiredFilterColumns(exTable.RequiredFilterColumns, inTable.RequiredFilterColumns),
            RequiredFilterColumnGroups = UnionRequiredFilterColumnGroups(exTable.RequiredFilterColumnGroups, inTable.RequiredFilterColumnGroups),
            ExpectedRows = inTable.ExpectedRows ?? exTable.ExpectedRows,
            DiscoveryHidden = exTable.DiscoveryHidden || inTable.DiscoveryHidden,
            SamplesDisabled = exTable.SamplesDisabled || inTable.SamplesDisabled,
            ObjectKind = inTable.ObjectKind switch
            {
                DiscoveryObjectKind.View or DiscoveryObjectKind.MetricView or DiscoveryObjectKind.SemanticModel => inTable.ObjectKind,
                DiscoveryObjectKind.Table => exTable.ObjectKind,
                DiscoveryObjectKind.Procedure => DiscoveryObjectKind.Procedure,
                _ => throw new ArgumentOutOfRangeException(nameof(incoming), inTable.ObjectKind, "Unknown DiscoveryObjectKind.")
            },
            MetricViewCountMeasure = !string.IsNullOrWhiteSpace(inTable.MetricViewCountMeasure) ? inTable.MetricViewCountMeasure : exTable.MetricViewCountMeasure
        };

        var existingColumns = new Dictionary<string, TableColumn>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in existing.Columns)
        {
            existingColumns.TryAdd(col.ColumnName, col);
        }

        var mergedColumns = new List<TableColumn>(Math.Max(incoming.Columns.Count, existing.Columns.Count));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in incoming.Columns)
        {
            if (!seen.Add(col.ColumnName))
            {
                continue;
            }

            existingColumns.TryGetValue(col.ColumnName, out var exCol);

            // TableColumn is a class (no `with`), so every property is listed; persisted values that the
            // catalog does not deliver (display name, localized texts, ...) are kept.
            mergedColumns.Add(new TableColumn
            {
                Id = exCol?.Id ?? col.Id,
                TableId = tableId,
                ColumnName = col.ColumnName,
                DisplayName = !string.IsNullOrWhiteSpace(col.DisplayName) ? col.DisplayName : exCol?.DisplayName,
                DataType = string.IsNullOrWhiteSpace(col.DataType) && exCol != null ? exCol.DataType : col.DataType,
                Description = col.Description ?? exCol?.Description,
                LongDescription = col.LongDescription ?? exCol?.LongDescription,
                Texts = col.Texts is { IsEmpty: false } ? col.Texts : (exCol?.Texts ?? LocalizedTexts.Empty),
                DocumentationSource = col.DocumentationSource ?? exCol?.DocumentationSource,
                Meta = col.Meta is { Count: > 0 } ? col.Meta : (exCol?.Meta ?? col.Meta),
                DiscoveryHidden = (exCol?.DiscoveryHidden == true) || col.DiscoveryHidden,
                Role = col.Role ?? exCol?.Role
            });
        }

        foreach (var exCol in existing.Columns)
        {
            if (seen.Add(exCol.ColumnName))
            {
                // Column vanished from the catalog snapshot: keep it (and its protection) unchanged.
                mergedColumns.Add(exCol);
            }
        }

        var mergedRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var (colName, rule) in existing.ColumnMaskingRules)
        {
            mergedRules[colName] = rule;
        }

        foreach (var (colName, rule) in incoming.ColumnMaskingRules)
        {
            if (!mergedRules.TryGetValue(colName, out var current) || MaskingRuleStrength(rule) > MaskingRuleStrength(current))
            {
                mergedRules[colName] = rule;
            }
        }

        // the incoming definition (and the replace intent) is carried only when it asks to replace; otherwise the stored
        // definition is kept and the result stays unflagged, so a round trip can never wipe it.
        var replace = incoming.ReplaceKeyDefinition;

        // metadata-level settings a catalog does not own (owner tenant, profile release, synthetic samples,
        // row filter evaluation, group size overrides, row count hints) are carried over from the persisted state as well.
        return existing with
        {
            Table = table,
            Identifier = incoming.Identifier,
            OwnerTenantId = existing.OwnerTenantId,
            Columns = mergedColumns,
            ColumnMaskingRules = mergedRules,
            ColumnClassifications = ClassificationMetadata.Merge(existing.ColumnClassifications, incoming.ColumnClassifications),
            PrimaryKeyColumns = replace ? incoming.PrimaryKeyColumns : existing.PrimaryKeyColumns,
            // I390-SC-12: directions always travel with the column list of the same side (never combined across sides).
            PrimaryKeyDirections = replace ? incoming.PrimaryKeyDirections : existing.PrimaryKeyDirections,
            Indexes = replace ? incoming.Indexes : existing.Indexes,
            CatalogView = existing.CatalogView,
            ReplaceKeyDefinition = replace,
            EstimatedRowCount = incoming.EstimatedRowCount ?? existing.EstimatedRowCount,
            ExpectedRows = incoming.ExpectedRows ?? existing.ExpectedRows,
            IngestedAt = incoming.IngestedAt ?? existing.IngestedAt,
            MinGroupSize = existing.MinGroupSize,
            NonPersonal = existing.NonPersonal,
            SmallGroupStrategy = existing.SmallGroupStrategy,
            DeletedKeyPolicy = existing.DeletedKeyPolicy
        };
    }

    public static ImmutableArray<string> UnionRequiredFilterColumns(ImmutableArray<string> stored, ImmutableArray<string> incoming)
    {
        if (incoming.IsDefaultOrEmpty) return stored;
        if (stored.IsDefaultOrEmpty) return incoming;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var builder = ImmutableArray.CreateBuilder<string>();
        foreach (var col in stored)
        {
            if (!string.IsNullOrWhiteSpace(col) && seen.Add(col))
            {
                builder.Add(col);
            }
        }
        foreach (var col in incoming)
        {
            if (!string.IsNullOrWhiteSpace(col) && seen.Add(col))
            {
                builder.Add(col);
            }
        }
        return builder.ToImmutable();
    }

    public static ImmutableArray<ImmutableArray<string>> UnionRequiredFilterColumnGroups(
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>> incoming)
    {
        if (incoming.IsDefaultOrEmpty) return stored;
        if (stored.IsDefaultOrEmpty) return incoming;

        var builder = ImmutableArray.CreateBuilder<ImmutableArray<string>>();
        var seenKeySets = new List<HashSet<string>>();

        foreach (var g in stored)
        {
            if (g.IsDefaultOrEmpty) continue;
            var set = new HashSet<string>(g, StringComparer.OrdinalIgnoreCase);
            if (set.Count > 0 && !seenKeySets.Any(existing => existing.SetEquals(set)))
            {
                seenKeySets.Add(set);
                builder.Add(g);
            }
        }

        foreach (var g in incoming)
        {
            if (g.IsDefaultOrEmpty) continue;
            var set = new HashSet<string>(g, StringComparer.OrdinalIgnoreCase);
            if (set.Count > 0 && !seenKeySets.Any(existing => existing.SetEquals(set)))
            {
                seenKeySets.Add(set);
                builder.Add(g);
            }
        }

        return builder.ToImmutable();
    }

    public static IReadOnlyList<string> UnionTags(IEnumerable<string>? existing, IEnumerable<string>? incoming)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (existing != null)
        {
            foreach (var t in existing)
            {
                if (!string.IsNullOrWhiteSpace(t) && seen.Add(t))
                    result.Add(t);
            }
        }
        if (incoming != null)
        {
            foreach (var t in incoming)
            {
                if (!string.IsNullOrWhiteSpace(t) && seen.Add(t))
                    result.Add(t);
            }
        }
        return result;
    }

    /// <summary>
    /// EXT-06: Disclosure-based masking relaxation check.
    /// Returns false if incoming tier is higher (strictly tighter);
    /// returns true if lower (relaxation);
    /// at equal tier false only when RuleType is equal and every disclosure parameter is equal or stricter:
    /// KeepPrefix/KeepSuffix/FixedLength-revealed chars not larger, Decimals not larger, RadiusMeters not smaller,
    /// and PatternOrFormat, Replacement, MaskChar, HmacKeyId, Mode, TokenDomain equal.
    /// Everything else (incl. type change inside a tier) is a relaxation.
    /// Issue #1042: a rule that persists to the same enforced override as the stored one (same mask function, parameters and key,
    /// whatever its declared type name, see <see cref="MaskingRuleOverrideMapper.PersistsToSameMask"/>) is never a relaxation,
    /// provided the parameters the override does not persist are not looser. HMAC aliases (HMAC, HMAC_SHA256, HASH) and
    /// TOKENIZE / TOKENIZATION count as the same rule type.
    /// </summary>
    public static bool IsMaskingRelaxation(MaskingRule stored, MaskingRule incoming)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(incoming);

        if (MaskingRuleOverrideMapper.PersistsToSameMask(stored, incoming) && !RevealsMoreOutsideOverride(stored, incoming))
        {
            return false;
        }

        var storedTier = MaskingRuleStrength(stored);
        var incomingTier = MaskingRuleStrength(incoming);

        if (incomingTier > storedTier)
        {
            return false;
        }

        if (incomingTier < storedTier)
        {
            return true;
        }

        // Equal tier: rule type must be equal (aliases of one rule count as equal)
        if (!string.Equals(CanonicalRuleType(stored), CanonicalRuleType(incoming), StringComparison.Ordinal))
        {
            return true;
        }

        // KeepPrefix: not larger
        if ((incoming.KeepPrefix ?? 0) > (stored.KeepPrefix ?? 0))
        {
            return true;
        }

        // KeepSuffix: not larger
        if ((incoming.KeepSuffix ?? 0) > (stored.KeepSuffix ?? 0))
        {
            return true;
        }

        // FixedLength: if stored hides length (true), incoming must not reveal length (false/null)
        if (stored.FixedLength == true && incoming.FixedLength != true)
        {
            return true;
        }

        // Decimals: not larger
        if ((incoming.Decimals ?? 0) > (stored.Decimals ?? 0))
        {
            return true;
        }

        // RadiusMeters: not smaller (larger radius = more noise = stricter privacy)
        if ((incoming.RadiusMeters ?? 0.0) < (stored.RadiusMeters ?? 0.0))
        {
            return true;
        }

        // Parameters that must be equal
        if (!string.Equals(stored.PatternOrFormat ?? string.Empty, incoming.PatternOrFormat ?? string.Empty, StringComparison.Ordinal))
        {
            return true;
        }

        if (!string.Equals(stored.Replacement ?? string.Empty, incoming.Replacement ?? string.Empty, StringComparison.Ordinal))
        {
            return true;
        }

        if (stored.MaskChar != incoming.MaskChar)
        {
            return true;
        }

        if (!string.Equals(stored.HmacKeyId ?? string.Empty, incoming.HmacKeyId ?? string.Empty, StringComparison.Ordinal))
        {
            return true;
        }

        if (!string.Equals(stored.Mode ?? string.Empty, incoming.Mode ?? string.Empty, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.Equals(stored.TokenDomain ?? string.Empty, incoming.TokenDomain ?? string.Empty, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static string CanonicalRuleType(MaskingRule rule) => (rule.RuleType ?? string.Empty).Trim().ToUpperInvariant() switch
    {
        "HMAC" or "HMAC_SHA256" or "HASH" => "HMAC",
        "TOKENIZATION" => "TOKENIZE",
        var other => other
    };

    /// <summary>
    /// The disclosure parameters a column mask override does not persist (geo jitter mode and radius, partial mask fixed length,
    /// token domain): an incoming rule that loosens one of them is not covered by an equal persisted override.
    /// </summary>
    private static bool RevealsMoreOutsideOverride(MaskingRule stored, MaskingRule incoming) =>
        (stored.FixedLength == true && incoming.FixedLength != true)
        || (incoming.RadiusMeters ?? 0.0) < (stored.RadiusMeters ?? 0.0)
        || !string.Equals(stored.Mode ?? string.Empty, incoming.Mode ?? string.Empty, StringComparison.OrdinalIgnoreCase)
        || !string.Equals(stored.TokenDomain ?? string.Empty, incoming.TokenDomain ?? string.Empty, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// EXT-2: SourceName selects the database connection (SqlTableReadExecutor, procedures, plugins). A sync never
    /// moves a table to another connection: a persisted SourceName is kept, and an unbound table (which runs on the
    /// connection of its domain) may only be bound to exactly that domain.
    /// </summary>
    private static string RatchetSourceName(string? existing, string? incoming, string domain)
    {
        if (!string.IsNullOrWhiteSpace(existing))
        {
            return existing;
        }

        return !string.IsNullOrWhiteSpace(incoming) && string.Equals(incoming, domain, StringComparison.OrdinalIgnoreCase)
            ? incoming
            : existing ?? string.Empty;
    }

    /// <summary>Strictness tier of a masking rule (higher is stricter). DENY blocks the column entirely, so it outranks every mask; unknown types rank lowest.</summary>
    public static int MaskingRuleStrength(MaskingRule rule) => (rule.RuleType ?? string.Empty).Trim().ToUpperInvariant() switch
    {
        "DENY" => 5,
        "NULLIFY" => 4,
        "REDACT" => 3,
        "HMAC" or "HMAC_SHA256" or "TOKENIZE" or "TOKENIZATION" => 2,
        _ => 1
    };

    private static IReadOnlyDictionary<string, string>? MergeSourceMeta(
        IReadOnlyDictionary<string, string>? existing,
        IReadOnlyDictionary<string, string>? incoming)
    {
        var baseMeta = incoming is { Count: > 0 } ? incoming : existing;
        const string lifecycleKey = Autheris.Application.Governance.Services.AccessPlanningService.LifecycleStateSourceMetaKey;
        if (existing is not null &&
            existing.TryGetValue(lifecycleKey, out var persistedState) &&
            !string.IsNullOrWhiteSpace(persistedState) &&
            (baseMeta is null || !baseMeta.ContainsKey(lifecycleKey)))
        {
            var merged = baseMeta is not null
                ? new Dictionary<string, string>(baseMeta, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            merged[lifecycleKey] = persistedState;
            return merged;
        }

        return baseMeta;
    }

    private static HttpEndpointDescriptor? MergeHttpEndpoint(Table exTable, Table inTable)
    {
        if (exTable.DataSourceType == DataSourceType.Sql)
        {
            return exTable.HttpEndpoint;
        }

        if (exTable.HttpEndpoint is null)
        {
            return inTable.HttpEndpoint;
        }

        if (inTable.HttpEndpoint is null)
        {
            return exTable.HttpEndpoint;
        }

        var mergedJsonRootPath = exTable.HttpEndpoint.JsonRootPath ?? inTable.HttpEndpoint.JsonRootPath;
        var mergedPagination = exTable.HttpEndpoint.Pagination ?? inTable.HttpEndpoint.Pagination;
        if (string.Equals(mergedJsonRootPath, exTable.HttpEndpoint.JsonRootPath, StringComparison.Ordinal) &&
            Equals(mergedPagination, exTable.HttpEndpoint.Pagination))
        {
            return exTable.HttpEndpoint;
        }

        return new HttpEndpointDescriptor
        {
            Id = exTable.HttpEndpoint.Id,
            Name = exTable.HttpEndpoint.Name,
            BaseUrl = exTable.HttpEndpoint.BaseUrl,
            PathTemplate = exTable.HttpEndpoint.PathTemplate,
            Method = exTable.HttpEndpoint.Method,
            AuthMode = exTable.HttpEndpoint.AuthMode,
            ApiKeyHeaderName = exTable.HttpEndpoint.ApiKeyHeaderName,
            ApiKeySecretName = exTable.HttpEndpoint.ApiKeySecretName,
            OAuth2 = exTable.HttpEndpoint.OAuth2,
            ForwardHeaders = exTable.HttpEndpoint.ForwardHeaders,
            TenantIdQueryParam = exTable.HttpEndpoint.TenantIdQueryParam,
            TenantIdHeaderName = exTable.HttpEndpoint.TenantIdHeaderName,
            BatchType = exTable.HttpEndpoint.BatchType,
            BatchParamName = exTable.HttpEndpoint.BatchParamName,
            MaxConcurrentRequests = exTable.HttpEndpoint.MaxConcurrentRequests,
            Timeout = exTable.HttpEndpoint.Timeout,
            JsonRootPath = mergedJsonRootPath,
            PrimaryKeyField = exTable.HttpEndpoint.PrimaryKeyField,
            CompleteResponse = exTable.HttpEndpoint.CompleteResponse,
            Pagination = mergedPagination
        };
    }
}
