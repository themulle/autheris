namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using Autheris.Application.Governance.Services;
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
    public static TableMetadata Merge(TableMetadata incoming, TableMetadata? existing) =>
        Merge(incoming, existing, out _);

    public static TableMetadata Merge(
        TableMetadata incoming,
        TableMetadata? existing,
        out IReadOnlyList<string> suppressedRelaxations)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        if (existing == null)
        {
            suppressedRelaxations = Array.Empty<string>();
            return ReviewedCatalogTexts.WithoutRecords(incoming);
        }

        var intent = incoming.WriteIntent ?? CatalogWriteIntent.Preserve;
        var inTable = incoming.Table;
        var exTable = existing.Table;
        if (intent.Mode == CatalogWriteMode.Replace)
        {
            suppressedRelaxations = Array.Empty<string>();
            return ReplaceKeepingDeniedLifecycle(incoming, existing, intent);
        }

        var tableId = exTable.Id != Guid.Empty ? exTable.Id : inTable.Id;
        var isActive = ResolveActive(exTable, inTable, intent.ActivationOrigin);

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
            SourceMeta = FinalSourceMeta(MergeSourceMeta(exTable.SourceMeta, inTable.SourceMeta), exTable.SourceMeta, isActive),
            Texts = inTable.Texts is { IsEmpty: false } ? inTable.Texts : exTable.Texts,
            DocumentationSource = inTable.DocumentationSource ?? exTable.DocumentationSource,
            IsActive = isActive,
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
            RequiredFilterColumnGroups = UnionRequiredFilterColumnGroups(
                exTable.RequiredFilterColumnGroups,
                inTable.RequiredFilterColumnGroups,
                out suppressedRelaxations),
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

        if (intent.IncomingOwnsRouting)
        {
            table = table with
            {
                SourceType = !string.IsNullOrWhiteSpace(inTable.SourceType) ? inTable.SourceType : table.SourceType,
                DocumentationSource = inTable.DocumentationSource ?? table.DocumentationSource,
                PluginName = inTable.PluginName ?? table.PluginName,
                HttpEndpoint = OwnedHttpEndpoint(exTable, inTable),
                Tags = inTable.Tags
            };
        }

        if (intent.IncomingOwnsModelIdentity)
        {
            table = OwnModelIdentity(table, exTable, inTable, intent);
        }

        if (intent.IncomingOwnsDiscoveryVisibility)
        {
            table = table with { DiscoveryHidden = inTable.DiscoveryHidden };
        }

        // A replace-columns write (a definition) removes the columns it omits together with their protection; the writer is responsible for
        // having refused or acknowledged that. Every other write keeps a vanished column and its protection unchanged.
        var dropVanished = incoming.ReplaceColumns;
        var mergedColumns = MergeColumns(incoming, existing, tableId, dropVanished, intent.IncomingOwnsModelIdentity);

        var mergedRules = MergeMaskingRules(incoming, existing, intent, dropVanished);

        // the incoming definition (and the replace intent) is carried only when it asks to replace; otherwise the stored
        // definition is kept and the result stays unflagged, so a round trip can never wipe it.
        var replace = incoming.ReplaceKeyDefinition;

        // metadata-level settings a catalog does not own (profile release, synthetic samples,
        // row filter evaluation, group size overrides, row count hints) are carried over from the persisted state as well.
        return existing with
        {
            Table = ReviewedCatalogTexts.Keep(table, exTable, incoming with { WriteIntent = intent }),
            Identifier = incoming.Identifier,
            Columns = ReviewedCatalogTexts.Keep(mergedColumns, existing.Columns, incoming with { WriteIntent = intent }),
            ColumnMaskingRules = mergedRules,
            ColumnClassifications = ClassificationMetadata.Merge(existing.ColumnClassifications, incoming.ColumnClassifications),
            PrimaryKeyColumns = replace ? incoming.PrimaryKeyColumns : existing.PrimaryKeyColumns,
            // I390-SC-12: directions always travel with the column list of the same side (never combined across sides).
            PrimaryKeyDirections = replace ? incoming.PrimaryKeyDirections : existing.PrimaryKeyDirections,
            Indexes = replace ? incoming.Indexes : existing.Indexes,
            CatalogView = existing.CatalogView,
            WithheldColumns = [],
            ReplaceKeyDefinition = replace,
            ReplaceColumns = incoming.ReplaceColumns,
            WriteIntent = intent,
            EstimatedRowCount = incoming.EstimatedRowCount ?? existing.EstimatedRowCount,
            ExpectedRows = incoming.ExpectedRows ?? existing.ExpectedRows,
            IngestedAt = incoming.IngestedAt ?? existing.IngestedAt,
            MinGroupSize = existing.MinGroupSize,
            NonPersonal = existing.NonPersonal,
            SmallGroupStrategy = existing.SmallGroupStrategy,
            DeletedKeyPolicy = existing.DeletedKeyPolicy
        };
    }

    /// <summary>The stored masking rules with the incoming ones that do not relax them, plus the decisions about undecided columns.</summary>
    private static Dictionary<string, MaskingRule> MergeMaskingRules(TableMetadata incoming, TableMetadata existing, CatalogWriteIntent intent, bool dropVanished)
    {
        var mergedRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var (colName, rule) in existing.ColumnMaskingRules)
        {
            if (rule.AwaitingDecision && intent.ReleasedColumns.Contains(colName, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!dropVanished || incoming.Columns.Any(c => string.Equals(c.ColumnName, colName, StringComparison.OrdinalIgnoreCase)))
            {
                mergedRules[colName] = rule;
            }
        }

        var storedColumns = existing.Columns.Select(static c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (colName, rule) in incoming.ColumnMaskingRules)
        {
            if (rule.AwaitingDecision && storedColumns.Contains(colName))
            {
                continue; // the column is stored already: its own state counts, also one that was decided since the writer read it
            }

            // a rule replaces the stored one unless it relaxes it; an identical or equally strict rule is a no-op replacement
            if (!mergedRules.TryGetValue(colName, out var current) || !IsMaskingRelaxation(current, rule))
            {
                mergedRules[colName] = rule;
            }
        }

        return mergedRules;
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

    /// <summary>
    /// Unions stored and incoming required filter column groups without weakening existing protections.
    /// Required filter column groups are alternatives (any satisfied group satisfies the requirement):
    /// when <paramref name="stored"/> already defines groups, an incoming group is added only if it is
    /// a superset of at least one stored group.
    /// </summary>
    public static ImmutableArray<ImmutableArray<string>> UnionRequiredFilterColumnGroups(
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>> incoming) =>
        UnionRequiredFilterColumnGroups(stored, incoming, out _);

    /// <summary>
    /// Unions stored and incoming required filter column groups and outputs descriptions for any
    /// incoming groups suppressed because they would introduce a weaker or unanchored alternative.
    /// </summary>
    public static ImmutableArray<ImmutableArray<string>> UnionRequiredFilterColumnGroups(
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>> incoming,
        out IReadOnlyList<string> suppressedRelaxations)
    {
        if (incoming.IsDefaultOrEmpty)
        {
            suppressedRelaxations = Array.Empty<string>();
            return stored.IsDefault ? ImmutableArray<ImmutableArray<string>>.Empty : stored;
        }

        var evaluation = EvaluateRequiredFilterColumnGroups(stored, incoming);
        // Intended: this rule is shared by the governance import and the dbt sync. A group that is a strict subset of a stored group would add a weaker alternative,
        // so it is dropped here and reported to the caller instead of being added.
        suppressedRelaxations = evaluation.WeakerIncomingGroups;
        return evaluation.Union;
    }

    /// <summary>
    /// Computes all required filter column group relaxations when replacing <paramref name="stored"/> with
    /// <paramref name="incoming"/>: any stored group removed by replacement, plus any incoming group that is
    /// not a superset of at least one stored group (weaker alternative).
    /// </summary>
    public static IReadOnlyList<string> FindRequiredFilterColumnGroupRelaxations(
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>> incoming)
    {
        var evaluation = EvaluateRequiredFilterColumnGroups(stored, incoming);
        if (evaluation.RemovedGroups.Count == 0 && evaluation.WeakerIncomingGroups.Count == 0)
        {
            return Array.Empty<string>();
        }

        var result = new List<string>(evaluation.RemovedGroups.Count + evaluation.WeakerIncomingGroups.Count);
        foreach (var removed in evaluation.RemovedGroups)
        {
            result.Add($"removing required filter column group [{removed}]");
        }

        foreach (var weaker in evaluation.WeakerIncomingGroups)
        {
            result.Add($"adding the weaker required filter column group [{weaker}]");
        }

        return result;
    }

    private readonly record struct FilterGroupEvaluation(
        ImmutableArray<ImmutableArray<string>> Union,
        List<string> RemovedGroups,
        List<string> WeakerIncomingGroups);

    private static FilterGroupEvaluation EvaluateRequiredFilterColumnGroups(
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>> incoming)
    {
        var storedList = stored.IsDefault ? ImmutableArray<ImmutableArray<string>>.Empty : stored;
        var incomingList = incoming.IsDefault ? ImmutableArray<ImmutableArray<string>>.Empty : incoming;

        var unionBuilder = ImmutableArray.CreateBuilder<ImmutableArray<string>>();
        var storedEntries = new List<(string Text, HashSet<string> Set)>();
        var incomingEntries = new List<(ImmutableArray<string> Group, string Text, HashSet<string> Set)>();

        foreach (var g in storedList)
        {
            var group = g.IsDefault ? ImmutableArray<string>.Empty : g;
            var columns = group.Where(static c => !string.IsNullOrWhiteSpace(c)).ToArray();
            var set = new HashSet<string>(columns, StringComparer.OrdinalIgnoreCase);
            if (set.Count == 0)
            {
                continue;
            }

            if (!storedEntries.Any(existing => existing.Set.SetEquals(set)))
            {
                storedEntries.Add((string.Join(", ", columns), set));
                unionBuilder.Add(group);
            }
        }

        foreach (var g in incomingList)
        {
            var group = g.IsDefault ? ImmutableArray<string>.Empty : g;
            var columns = group.Where(static c => !string.IsNullOrWhiteSpace(c)).ToArray();
            var set = new HashSet<string>(columns, StringComparer.OrdinalIgnoreCase);
            incomingEntries.Add((group, string.Join(", ", columns), set));
        }

        var removedGroups = new List<string>();
        foreach (var (text, set) in storedEntries)
        {
            if (!incomingEntries.Any(i => i.Set.SetEquals(set)))
            {
                removedGroups.Add(text);
            }
        }

        var seenKeySets = storedEntries.Select(static s => s.Set).ToList();
        var weakerIncomingGroups = new List<string>();
        var seenWeakerSets = new List<HashSet<string>>();

        foreach (var (group, text, set) in incomingEntries)
        {
            if (set.Count == 0)
            {
                if (storedEntries.Count > 0 && !seenWeakerSets.Any(static w => w.Count == 0))
                {
                    seenWeakerSets.Add(set);
                    weakerIncomingGroups.Add(text);
                }
                continue;
            }

            if (storedEntries.Count > 0 && !storedEntries.Any(s => set.IsSupersetOf(s.Set)))
            {
                if (!seenWeakerSets.Any(w => w.SetEquals(set)))
                {
                    seenWeakerSets.Add(set);
                    weakerIncomingGroups.Add(text);
                }
                continue;
            }

            if (!seenKeySets.Any(existing => existing.SetEquals(set)))
            {
                seenKeySets.Add(set);
                unionBuilder.Add(group);
            }
        }

        return new FilterGroupEvaluation(unionBuilder.ToImmutable(), removedGroups, weakerIncomingGroups);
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

        if (stored.AwaitingDecision != incoming.AwaitingDecision)
        {
            return incoming.AwaitingDecision; // every decision replaces the mask of an undecided column, never the other way round
        }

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

    /// <summary>
    /// The columns of the result: every incoming column with the stored fields it does not deliver (display name, localized texts, role, meta,
    /// collation), followed by the stored columns the incoming snapshot omits unless <paramref name="dropVanished"/>.
    /// </summary>
    private static List<TableColumn> MergeColumns(TableMetadata incoming, TableMetadata existing, Guid tableId, bool dropVanished, bool incomingOwnsModel)
    {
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

            // collation and length semantics describe the native type: a definition states them itself (omitting them clears them), and a
            // column whose native type changed does not keep the ones of the old type
            var keepTypeDetails = !dropVanished && exCol != null &&
                (string.IsNullOrWhiteSpace(col.DataType) || string.Equals(col.DataType, exCol.DataType, StringComparison.OrdinalIgnoreCase));

            // TableColumn is a class (no `with`), so every property is listed; persisted values that the
            // catalog does not deliver (display name, localized texts, ...) are kept.
            mergedColumns.Add(new TableColumn
            {
                Id = exCol?.Id ?? col.Id,
                TableId = tableId,
                ColumnName = col.ColumnName,
                DisplayName = incomingOwnsModel && exCol is not null ? col.DisplayName : !string.IsNullOrWhiteSpace(col.DisplayName) ? col.DisplayName : exCol?.DisplayName,
                DataType = string.IsNullOrWhiteSpace(col.DataType) && exCol != null ? exCol.DataType : col.DataType,
                Collation = col.Collation ?? (keepTypeDetails ? exCol?.Collation : null),
                LengthSemantics = col.LengthSemantics ?? (keepTypeDetails ? exCol?.LengthSemantics : null),
                Description = col.Description ?? exCol?.Description,
                LongDescription = col.LongDescription ?? exCol?.LongDescription,
                Texts = col.Texts is { IsEmpty: false } ? col.Texts : (exCol?.Texts ?? LocalizedTexts.Empty),
                DocumentationSource = col.DocumentationSource ?? exCol?.DocumentationSource,
                Meta = incomingOwnsModel && exCol is not null
                    ? col.Meta
                    : col.Meta is { Count: > 0 } ? col.Meta : ((dropVanished ? CatalogDefaultColumnType.Without(exCol?.Meta) : exCol?.Meta) ?? col.Meta),
                DiscoveryHidden = (exCol?.DiscoveryHidden == true) || col.DiscoveryHidden,
                Role = incomingOwnsModel && exCol is not null ? col.Role : col.Role ?? exCol?.Role
            });
        }

        foreach (var exCol in existing.Columns)
        {
            if (seen.Add(exCol.ColumnName) && !dropVanished)
            {
                mergedColumns.Add(exCol);
            }
        }

        return mergedColumns;
    }

    /// <summary>
    /// Whether the table is active after a write. A deactivation is always applied. A stored deactivation is lifted only when the writer
    /// is the origin that wrote it (the <c>deactivated_by</c> marker); a stored lifecycle state that denies access always wins. A product
    /// row stored inactive without any marker and without a lifecycle state predates the origin marker and counts as a freshness deactivation.
    /// </summary>
    internal static bool ResolveActive(Table stored, Table incoming, string? origin)
    {
        if (!incoming.IsActive)
        {
            return false;
        }

        if (stored.IsActive)
        {
            return true;
        }

        if (DatasetLifecycle.HasDenyingState(stored))
        {
            return false;
        }

        if (stored.SourceMeta is not null &&
            stored.SourceMeta.TryGetValue(CatalogActivationOrigins.MetaKey, out var by) &&
            !string.IsNullOrWhiteSpace(by))
        {
            return origin is not null && string.Equals(by, origin, StringComparison.OrdinalIgnoreCase);
        }

        var hasLifecycleState = stored.SourceMeta is not null &&
            stored.SourceMeta.TryGetValue(DatasetLifecycle.StateSourceMetaKey, out var state) &&
            !string.IsNullOrWhiteSpace(state);
        if (hasLifecycleState)
        {
            return false;
        }

        // the semantic model import deactivated such a row before it wrote the marker; other rows without a marker stay inactive
        return string.Equals(origin, CatalogActivationOrigins.ProductFreshness, StringComparison.Ordinal) ||
            (string.Equals(origin, CatalogActivationOrigins.SemanticImport, StringComparison.Ordinal) &&
             stored.ObjectKind == DiscoveryObjectKind.SemanticModel);
    }

    /// <summary>
    /// The model identity and descriptive fields of a table whose writer owns them (<see cref="CatalogWriteIntent.IncomingOwnsModelIdentity"/>):
    /// the writer's values replace the stored ones, a cleared value stays cleared. The non-personal flag is lowered whenever the writer says
    /// so and raised only by a writer that decides it (<see cref="CatalogWriteIntent.IncomingDecidesNonPersonal"/>).
    /// </summary>
    private static Table OwnModelIdentity(Table merged, Table stored, Table incoming, CatalogWriteIntent intent) => merged with
    {
        DbtUniqueId = incoming.DbtUniqueId,
        ObjectKind = incoming.ObjectKind,
        MetricViewCountMeasure = incoming.MetricViewCountMeasure,
        SourceType = !string.IsNullOrWhiteSpace(incoming.SourceType) ? incoming.SourceType : merged.SourceType,
        DisplayName = incoming.DisplayName,
        Description = incoming.Description,
        LongDescription = incoming.LongDescription,
        SourceDescription = incoming.SourceDescription,
        SourceMeta = FinalSourceMeta(incoming.SourceMeta, stored.SourceMeta, merged.IsActive),
        NonPersonal = !incoming.NonPersonal ? false : stored.NonPersonal || intent.IncomingDecidesNonPersonal
    };

    /// <summary>Replace mode: the given state is written as it is; only the activation rules and the stored lifecycle marker still apply.</summary>
    private static TableMetadata ReplaceKeepingDeniedLifecycle(TableMetadata incoming, TableMetadata existing, CatalogWriteIntent intent)
    {
        var isActive = ResolveActive(existing.Table, incoming.Table, intent.ActivationOrigin);
        var meta = FinalSourceMeta(incoming.Table.SourceMeta, existing.Table.SourceMeta, isActive);
        return incoming with { Table = incoming.Table with { IsActive = isActive, SourceMeta = meta } };
    }

    /// <summary>
    /// The source marker after a write: the stored lifecycle state and the hold of an import survive a write that does not carry one, a deactivation keeps its origin,
    /// and an active table carries no deactivation origin.
    /// </summary>
    private static IReadOnlyDictionary<string, string>? FinalSourceMeta(
        IReadOnlyDictionary<string, string>? meta,
        IReadOnlyDictionary<string, string>? stored,
        bool isActive)
    {
        Dictionary<string, string>? result = null;
        void Carry(string key)
        {
            if (stored is not null &&
                stored.TryGetValue(key, out var value) &&
                !string.IsNullOrWhiteSpace(value) &&
                (meta is null || !meta.ContainsKey(key)))
            {
                result ??= meta is not null
                    ? new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase)
                    : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                result[key] = value;
            }
        }

        Carry(DatasetLifecycle.StateSourceMetaKey);
        Carry(CatalogImportHold.MetaKey);
        if (!isActive)
        {
            Carry(CatalogActivationOrigins.MetaKey);
        }
        else if (meta is not null && meta.ContainsKey(CatalogActivationOrigins.MetaKey))
        {
            result ??= new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase);
            result.Remove(CatalogActivationOrigins.MetaKey);
        }

        if (result is not null)
        {
            return result.Count > 0 ? result : null;
        }

        return meta;
    }

    private static IReadOnlyDictionary<string, string>? MergeSourceMeta(
        IReadOnlyDictionary<string, string>? existing,
        IReadOnlyDictionary<string, string>? incoming) =>
        incoming is { Count: > 0 } ? incoming : existing;

    /// <summary>The routing of a table whose caller owns it: the endpoint as declared, keeping the persisted endpoint id.</summary>
    private static HttpEndpointDescriptor? OwnedHttpEndpoint(Table stored, Table incoming)
    {
        if (stored.DataSourceType == DataSourceType.Sql || incoming.HttpEndpoint is null)
        {
            return MergeHttpEndpoint(stored, incoming);
        }

        return stored.HttpEndpoint is { Id: var id } && id != Guid.Empty
            ? Autheris.Application.Catalog.Sync.HttpApiSyncTableSettings.WithId(incoming.HttpEndpoint, id)
            : incoming.HttpEndpoint;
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
        var exParams = exTable.HttpEndpoint.Parameters ?? [];
        var inParams = inTable.HttpEndpoint.Parameters ?? [];
        var mergedParameters = MergeHttpParameters(exParams, inParams);
        if (string.Equals(mergedJsonRootPath, exTable.HttpEndpoint.JsonRootPath, StringComparison.Ordinal) &&
            Equals(mergedPagination, exTable.HttpEndpoint.Pagination) &&
            HttpParametersEqual(mergedParameters, exParams))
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
            BasicUsername = exTable.HttpEndpoint.BasicUsername,
            ForwardHeaders = exTable.HttpEndpoint.ForwardHeaders,
            BatchType = exTable.HttpEndpoint.BatchType,
            BatchParamName = exTable.HttpEndpoint.BatchParamName,
            MaxConcurrentRequests = exTable.HttpEndpoint.MaxConcurrentRequests,
            Timeout = exTable.HttpEndpoint.Timeout,
            JsonRootPath = mergedJsonRootPath,
            PrimaryKeyField = exTable.HttpEndpoint.PrimaryKeyField,
            CompleteResponse = exTable.HttpEndpoint.CompleteResponse,
            ExpectedRows = exTable.HttpEndpoint.ExpectedRows,
            Pagination = mergedPagination,
            Parameters = mergedParameters,
            PluginSettings = exTable.HttpEndpoint.PluginSettings,
            PluginSecretRefs = exTable.HttpEndpoint.PluginSecretRefs
        };
    }

    private static IReadOnlyList<HttpEndpointParameter> MergeHttpParameters(
        IReadOnlyList<HttpEndpointParameter> existing,
        IReadOnlyList<HttpEndpointParameter> incoming)
    {
        if (incoming.Count == 0)
        {
            return existing;
        }

        if (existing.Count == 0)
        {
            return incoming;
        }

        var inByName = new Dictionary<string, HttpEndpointParameter>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in incoming)
        {
            inByName.TryAdd(p.Name, p);
        }

        var merged = new List<HttpEndpointParameter>(existing.Count + incoming.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ex in existing)
        {
            seen.Add(ex.Name);
            if (inByName.TryGetValue(ex.Name, out var inc))
            {
                var type = !string.IsNullOrWhiteSpace(ex.Type) && !string.Equals(ex.Type, "string", StringComparison.OrdinalIgnoreCase)
                    ? ex.Type
                    : !string.IsNullOrWhiteSpace(inc.Type) ? inc.Type : ex.Type;
                merged.Add(ex with
                {
                    Required = ex.Required || inc.Required,
                    Type = type,
                    Format = ex.Format ?? inc.Format,
                    Description = ex.Description ?? inc.Description,
                    WireName = ex.WireName ?? inc.WireName,
                    FixedValue = ex.FixedValue ?? inc.FixedValue
                });
            }
            else
            {
                merged.Add(ex);
            }
        }

        foreach (var inc in incoming)
        {
            if (seen.Add(inc.Name))
            {
                merged.Add(inc);
            }
        }

        return merged;
    }

    private static bool HttpParametersEqual(
        IReadOnlyList<HttpEndpointParameter> left,
        IReadOnlyList<HttpEndpointParameter> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        for (int i = 0; i < left.Count; i++)
        {
            if (left[i] != right[i])
            {
                return false;
            }
        }

        return true;
    }
}
