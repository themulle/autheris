namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>
/// Manifest ratchet semantics. Protected keys (PII flags, sensitivity, release_* keys, review state, data categories)
/// can only be tightened through a manifest sync unless the caller is a cluster administrator.
/// Intended exception: the protection class (axis 1) is owned by dbt, so a sync may lower or clear it below Secret.
/// Only Secret is held back (see <c>MergeClassificationMeta</c>).
/// </summary>
internal static class DbtManifestRatchet
{
    private static readonly HashSet<string> ProtectedMetaKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "pii", "is_pii", "sensitivity", "classification", "classifications", "data_categories", "data_category",
        "release_value_list", "release_allowed_values", "classification_review"
    };

    public static ImmutableArray<string> MergeRequiredFilterColumns(
        TableIdentifier tableId,
        ImmutableArray<string> stored,
        ImmutableArray<string>? incoming,
        bool incomingSpecified,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        ILogger? logger)
    {
        if (!incomingSpecified || incoming == null)
        {
            return stored.IsDefault ? ImmutableArray<string>.Empty : stored;
        }

        var union = CatalogGovernanceRatchet.UnionRequiredFilterColumns(stored, incoming.Value);
        var s = stored.IsDefault ? ImmutableArray<string>.Empty : stored;
        var inc = incoming.Value.IsDefault ? ImmutableArray<string>.Empty : incoming.Value;

        if (s.Length > 0 && (inc.Length < s.Length || s.Any(col => !inc.Contains(col, StringComparer.OrdinalIgnoreCase))))
        {
            logger?.LogWarning("Table {Table}: manifest sync attempted to relax RequiredFilterColumns; stored filters preserved.", tableId);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                "required_filter_columns",
                "Stored required filter columns cannot be removed or relaxed via manifest sync."));
        }

        return union;
    }

    public static ImmutableArray<ImmutableArray<string>> MergeRequiredFilterColumnGroups(
        TableIdentifier tableId,
        ImmutableArray<ImmutableArray<string>> stored,
        ImmutableArray<ImmutableArray<string>>? incoming,
        bool incomingSpecified,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        ILogger? logger)
    {
        if (!incomingSpecified || incoming == null)
        {
            return stored.IsDefault ? ImmutableArray<ImmutableArray<string>>.Empty : stored;
        }

        // Intended: same rule as the governance import. A strict subset of a stored group is a weaker alternative, so it is not added and the attempt is reported as a suppressed relaxation.
        var union = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(
            stored,
            incoming.Value,
            out var suppressedGroups);
        var storedCount = CountDistinctNonEmptyGroups(stored);
        var incomingCount = CountDistinctNonEmptyGroups(incoming.Value);

        if (suppressedGroups.Count > 0 || (storedCount > 0 && incomingCount < storedCount))
        {
            logger?.LogWarning("Table {Table}: manifest sync attempted to relax RequiredFilterColumnGroups; stored groups preserved.", tableId);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                "required_filter_column_groups",
                "Stored required filter column groups cannot be removed or relaxed via manifest sync."));
        }

        return union;
    }

    private static int CountDistinctNonEmptyGroups(ImmutableArray<ImmutableArray<string>> groups)
    {
        if (groups.IsDefaultOrEmpty)
        {
            return 0;
        }

        var seen = new List<HashSet<string>>();
        foreach (var group in groups)
        {
            if (group.IsDefaultOrEmpty)
            {
                continue;
            }

            var set = new HashSet<string>(group.Where(static c => !string.IsNullOrWhiteSpace(c)), StringComparer.OrdinalIgnoreCase);
            if (set.Count > 0 && !seen.Any(existing => existing.SetEquals(set)))
            {
                seen.Add(set);
            }
        }

        return seen.Count;
    }

    public static IReadOnlyDictionary<string, string> MergeColumnMeta(
        TableIdentifier tableId,
        string columnName,
        IReadOnlyDictionary<string, string>? storedMeta,
        IReadOnlyDictionary<string, string>? incomingMeta,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        ILogger? logger,
        ICollection<string>? removedKeys = null,
        bool allowClassificationRelaxation = false,
        IReadOnlyDictionary<string, int>? classificationRanks = null)
    {
        var stored = storedMeta ?? ImmutableDictionary<string, string>.Empty;
        var incoming = incomingMeta ?? ImmutableDictionary<string, string>.Empty;
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // 1. Check PII dropping / tightening
        var storedIsPii = IsPii(stored);
        var incomingIsPii = IsPii(incoming);
        if (storedIsPii && !incomingIsPii)
        {
            var reason = incoming.Count == 0
                ? "Stored PII flag cannot be dropped via manifest sync."
                : "Stored PII flag cannot be dropped or weakened via manifest sync.";
            logger?.LogWarning("Table {Table}.{Column}: manifest sync omitted or attempted to drop/weaken PII; stored PII preserved.", tableId, columnName);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                $"{columnName}.pii",
                reason));
            if (stored.TryGetValue("pii", out var pVal)) result["pii"] = pVal;
            if (stored.TryGetValue("is_pii", out var ipVal)) result["is_pii"] = ipVal;
        }
        else if (incomingIsPii)
        {
            if (incoming.TryGetValue("pii", out var pVal)) result["pii"] = pVal;
            if (incoming.TryGetValue("is_pii", out var ipVal)) result["is_pii"] = ipVal;
        }

        // 2. Sensitivity
        var storedSens = stored.TryGetValue("sensitivity", out var ss) ? ss : null;
        var incSens = incoming.TryGetValue("sensitivity", out var ins) ? ins : null;
        if (!string.IsNullOrWhiteSpace(incSens))
        {
            var storedRank = ClassifySensitivityRank(storedSens);
            var incRank = ClassifySensitivityRank(incSens);
            if (incRank > storedRank)
            {
                // Tightening sensitivity: allowed!
                result["sensitivity"] = incSens;
            }
            else if (incRank < storedRank)
            {
                // Relaxation: suppressed
                logger?.LogWarning("Table {Table}.{Column}: manifest sync attempted to lower sensitivity from '{Stored}' to '{Incoming}'; stored sensitivity preserved.",
                    tableId, columnName, storedSens, incSens);
                suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                    tableId,
                    $"{columnName}.sensitivity",
                    $"Sensitivity cannot be lowered from '{storedSens}' to '{incSens}' via manifest sync."));
                if (storedSens != null) result["sensitivity"] = storedSens;
            }
            else if (storedSens != null)
            {
                result["sensitivity"] = storedSens;
            }
        }
        else if (!string.IsNullOrWhiteSpace(storedSens))
        {
            result["sensitivity"] = storedSens;
        }

        // 3. release_* keys: preserve stored release_* keys, and never allow manifest to add or widen them
        foreach (var (sk, sv) in stored)
        {
            if (sk.StartsWith("release_", StringComparison.OrdinalIgnoreCase))
            {
                result[sk] = sv;
            }
        }

        foreach (var key in incoming.Keys)
        {
            if (key.StartsWith("release_", StringComparison.OrdinalIgnoreCase))
            {
                string? storedVal = null;
                var storedHasKey = stored.TryGetValue(key, out storedVal) && !string.IsNullOrWhiteSpace(storedVal);
                var incVal = incoming[key];
                if (!storedHasKey)
                {
                    logger?.LogWarning("Table {Table}.{Column}: manifest sync attempted to add protected release key '{Key}'; suppressed.", tableId, columnName, key);
                    suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                        tableId,
                        $"{columnName}.{key}",
                        $"Protected key '{key}' cannot be added via manifest sync."));
                    result.Remove(key);
                }
                else if (string.Equals(storedVal, "false", StringComparison.OrdinalIgnoreCase) && string.Equals(incVal, "true", StringComparison.OrdinalIgnoreCase))
                {
                    logger?.LogWarning("Table {Table}.{Column}: manifest sync attempted to widen protected release key '{Key}'; suppressed.", tableId, columnName, key);
                    suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                        tableId,
                        $"{columnName}.{key}",
                        $"Protected key '{key}' cannot be widened via manifest sync."));
                    result[key] = storedVal!;
                }
            }
        }

        // 4. classification_review
        if (stored.TryGetValue("classification_review", out var storedReview))
        {
            if (incoming.TryGetValue("classification_review", out var incReview) && !string.Equals(storedReview, incReview, StringComparison.Ordinal))
            {
                logger?.LogWarning("Table {Table}.{Column}: manifest sync attempted to modify classification_review; suppressed.", tableId, columnName);
                suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                    tableId,
                    $"{columnName}.classification_review",
                    "classification_review cannot be overwritten via manifest sync."));
            }
            result["classification_review"] = storedReview;
        }

        // 5. classification / classifications ratchet (unless GatewayAdmin or approved relaxation applies)
        MergeClassificationMeta(
            tableId,
            columnName,
            stored,
            incoming,
            result,
            suppressedRelaxations,
            logger,
            allowClassificationRelaxation,
            classificationRanks);

        // Intended: the manifest replaces every unprotected key, so a key it dropped is removed (and reported) instead of being re-applied on every sync.
        // Protected keys are the exception and follow the rules above (axis-1 classes below Secret are not ratcheted, see MergeClassificationMeta).
        // 6. Copy non-protected keys from incoming manifest only (dropped keys are removed)
        foreach (var (k, v) in incoming)
        {
            if (!ProtectedMetaKeys.Contains(k) && !k.StartsWith("release_", StringComparison.OrdinalIgnoreCase))
            {
                result[k] = v;
            }
        }
        DbtDefaultColumnType.Keep(stored, result);
        if (removedKeys is not null)
        {
            foreach (var storedKey in stored.Keys)
            {
                if (!result.ContainsKey(storedKey) && !ReviewedCatalogTexts.IsRecordKey(stored, storedKey))
                {
                    removedKeys.Add(storedKey);
                }
            }
        }

        return result;
    }

    private static void MergeClassificationMeta(
        TableIdentifier tableId,
        string columnName,
        IReadOnlyDictionary<string, string> stored,
        IReadOnlyDictionary<string, string> incoming,
        Dictionary<string, string> result,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        ILogger? logger,
        bool allowRelaxation,
        IReadOnlyDictionary<string, int>? classificationRanks)
    {
        var hasStored = TryExtractClassificationKeys(stored, out var storedSubset);
        var hasIncoming = TryExtractClassificationKeys(incoming, out var incomingSubset);

        if (allowRelaxation)
        {
            CopyClassificationKeys(incoming, result);
            return;
        }

        if (!hasStored)
        {
            CopyClassificationKeys(incoming, result);
            return;
        }

        var ranks = classificationRanks ?? IngestionClassificationMapper.BuiltInCodeRanks;
        var activeCodes = new HashSet<string>(ranks.Keys, StringComparer.OrdinalIgnoreCase);
        var storedCodes = IngestionClassificationMapper.ResolveKnownDbtCodes(storedSubset, activeCodes);
        var storedProt = IngestionClassificationMapper.MapDbtProtection(storedSubset, activeCodes).ProtectionClass;

        // Intended: only data categories (axis 2) and the Secret protection class are ratcheted here. A protection class below Secret is owned by dbt,
        // so a stored value that carries neither is not held back: dropping it or lowering it takes effect and the protection sync clears the override.
        var storedIsRatcheted = storedCodes.Count > 0 || storedProt == ProtectionClass.Secret;

        if (!hasIncoming)
        {
            if (!storedIsRatcheted)
            {
                return;
            }

            CopyClassificationKeys(stored, result);
            logger?.LogWarning(
                "Table {Table}.{Column}: manifest sync omitted classification metadata; stored classification preserved.",
                tableId, columnName);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                $"{columnName}.classification",
                "Stored classification cannot be dropped via manifest sync."));
            return;
        }

        var (incomingCodes, incomingUnknown) = IngestionClassificationMapper.MapDbtMeta(incomingSubset, activeCodes);
        var incomingProtResult = IngestionClassificationMapper.MapDbtProtection(incomingSubset, activeCodes);
        var incomingProt = incomingProtResult.ProtectionClass;
        var incomingProtUnknown = incomingProtResult.Unknown;

        if (incomingUnknown.Count > 0 || incomingProtUnknown.Count > 0)
        {
            if (!storedIsRatcheted)
            {
                // Intended: nothing ratcheted is stored, so the unknown token is let through and fails closed to Confidential with a warning during the sync.
                CopyClassificationKeys(incoming, result);
                return;
            }

            CopyClassificationKeys(stored, result);
            logger?.LogWarning(
                "Table {Table}.{Column}: manifest sync supplied unknown classification token(s); stored classification preserved.",
                tableId, columnName);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                $"{columnName}.classification",
                "Stored classification preserved because incoming manifest contains unknown classification token(s)."));
            return;
        }

        // Every stored category above Public must survive: a category the manifest no longer names is a removal, whatever the highest rank.
        var publicRank = IngestionClassificationMapper.GetCodeRank(ClassificationScopes.PublicCode, ranks);
        var axis2Downgrade = storedCodes.Count > 0 &&
            (incomingCodes.Count == 0 ||
             incomingCodes.Max(c => IngestionClassificationMapper.GetCodeRank(c, ranks)) <
             storedCodes.Max(c => IngestionClassificationMapper.GetCodeRank(c, ranks)) ||
             storedCodes.Any(c => IngestionClassificationMapper.GetCodeRank(c, ranks) > publicRank &&
                                  !incomingCodes.Contains(c, StringComparer.OrdinalIgnoreCase)));
        var axis1Downgrade = storedProt == ProtectionClass.Secret && (incomingProt is null || incomingProt.Value < ProtectionClass.Secret);
        if (axis2Downgrade || axis1Downgrade)
        {
            CopyClassificationKeys(stored, result);
            logger?.LogWarning(
                "Table {Table}.{Column}: manifest sync attempted to lower classification protection; stored classification preserved.",
                tableId, columnName);
            suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                tableId,
                $"{columnName}.classification",
                "Stored classification cannot be lowered via manifest sync."));
            return;
        }

        CopyClassificationKeys(incoming, result);
    }

    private static bool TryExtractClassificationKeys(
        IReadOnlyDictionary<string, string> source,
        out Dictionary<string, string> subset)
    {
        subset = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in new[] { "classification", "classifications", "data_categories", "data_category" })
        {
            if (source.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
            {
                subset[key] = val;
            }
        }

        return subset.Count > 0;
    }

    private static void CopyClassificationKeys(
        IReadOnlyDictionary<string, string> source,
        Dictionary<string, string> target)
    {
        foreach (var key in new[] { "classification", "classifications", "data_categories", "data_category" })
        {
            if (source.TryGetValue(key, out var val))
            {
                target[key] = val;
            }
        }
    }

    private static bool IsPii(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta == null) return false;
        if (meta.TryGetValue("pii", out var p) && (string.Equals(p, "true", StringComparison.OrdinalIgnoreCase) || p == "1"))
            return true;
        if (meta.TryGetValue("is_pii", out var ip) && (string.Equals(ip, "true", StringComparison.OrdinalIgnoreCase) || ip == "1"))
            return true;
        return false;
    }

    internal static int ClassifySensitivityRank(string? value) => (value ?? string.Empty).Trim().ToUpperInvariant() switch
    {
        "PUBLIC" or "1_PUBLIC" or "LOW" => 1,
        "" or "NORMAL" or "INTERNAL" or "2_INTERNAL" => 2,
        "MEDIUM" or "CONFIDENTIAL" or "3_CONFIDENTIAL" or "HIGH" or "RESTRICTED" => 3,
        "SECRET" or "4_SECRET" or "STRICTLY_CONFIDENTIAL" => 4,
        _ => 3
    };
}
