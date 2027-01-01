namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>
/// Issue #448:
/// Ingestion of catalog privacy metadata (autheris.min_group_size and autheris.non_personal) from dbt manifests.
/// </summary>
internal static class DbtCatalogPrivacyMeta
{
    private static readonly IReadOnlySet<string> DefaultActiveCodes =
        new HashSet<string>(IngestionClassificationMapper.BuiltInCodeRanks.Keys, StringComparer.OrdinalIgnoreCase);

    private static readonly string[] Art9TagNames = ["GDPR.Article9"];
    private static readonly string[] PiiTagNames = ["PII"];

    /// <summary>Tags for which the sync proposes a mask.</summary>
    private static readonly string[] MaskTags = ["email", "ssn", "pseudonym"];

    public static async Task<(int? MinGroupSize, bool NonPersonal)> ApplyAsync(
        DbtModelDefinition model,
        TableMetadata? existingMetadata,
        TableIdentifier tableId,
        int? storedMinGroupSize,
        bool storedNonPersonal,
        IAuditWriter? auditWriter,
        bool hasStanding,
        List<string> warnings,
        ILogger logger,
        CancellationToken ct,
        bool dryRun = false,
        Sid? callerSid = null,
        IReadOnlySet<string>? activeCodes = null,
        bool allowClassificationRelaxation = false)
    {
        // 1. Extract raw keys (flat or nested)
        var (rawMinGroup, rawNonPersonal, hasMinGroupKey, hasNonPersonalKey) = ExtractRaw(model.Meta);

        // Security requirement: Require governance-admin or data-owner standing to set min_group_size or non_personal
        // Intended: these keys relax privacy defaults, so they need governance-admin or data-owner standing. DbtAdmin alone may not set them.
        if (!hasStanding && (hasMinGroupKey || hasNonPersonalKey))
        {
            warnings.Add($"Table '{tableId}': setting autheris.min_group_size or autheris.non_personal requires GovernanceAdmin or DataOwner standing; keeping stored values.");
            return (storedMinGroupSize, storedNonPersonal);
        }

        // 2. Parse min_group_size: treat absent as "keep" (ratchet Math.Max)
        int? targetMinGroupSize = storedMinGroupSize;
        if (hasMinGroupKey)
        {
            if (rawMinGroup is null)
            {
                targetMinGroupSize = storedMinGroupSize;
            }
            else if (!CatalogMinGroupSizeRules.TryParseMinGroupSize(rawMinGroup, out var parsedMinGroup, out var error, allowNone: false))
            {
                warnings.Add($"Table '{tableId}': invalid autheris.min_group_size '{rawMinGroup}': {error}; keeping stored value.");
                targetMinGroupSize = storedMinGroupSize;
            }
            else
            {
                // Ratchet Math.Max: cannot lower stored min_group_size
                targetMinGroupSize = storedMinGroupSize.HasValue && parsedMinGroup.HasValue
                    ? Math.Max(storedMinGroupSize.Value, parsedMinGroup.Value)
                    : (storedMinGroupSize ?? parsedMinGroup);
            }
        }

        // 3. Parse non_personal: treat absent as "keep", keep stored NonPersonal
        bool targetNonPersonal = storedNonPersonal;
        if (hasNonPersonalKey)
        {
            if (rawNonPersonal is null)
            {
                targetNonPersonal = storedNonPersonal;
            }
            else if (!CatalogMinGroupSizeRules.TryParseNonPersonal(rawNonPersonal, out var parsedNp) || parsedNp is null)
            {
                warnings.Add($"Table '{tableId}': invalid autheris.non_personal '{rawNonPersonal}'; keeping stored value.");
                targetNonPersonal = storedNonPersonal;
            }
            else
            {
                targetNonPersonal = storedNonPersonal || parsedNp.Value;
            }
        }

        // Intended: non_personal=true is forced to false whenever any stored or incoming column is sensitive, including incoming classification / data_categories meta,
        // so a manifest cannot mark a table non-personal and its columns sensitive in the same sync.
        // 4. Column personal data / PII / classification / protection gate:
        // reject non_personal=true when any stored or incoming column is sensitive, masked, pii,
        // carries non-public classification/data_categories, Confidential/Secret protection, or unknown tokens.
        if (targetNonPersonal)
        {
            var resolvedActiveCodes = activeCodes ?? DefaultActiveCodes;

            if (existingMetadata != null)
            {
                foreach (var col in existingMetadata.Columns)
                {
                    if (ClassificationMetadata.IsColumnSensitive(existingMetadata, col))
                    {
                        targetNonPersonal = false;
                        warnings.Add($"Table '{tableId}': stored column '{col.ColumnName}' is sensitive; autheris.non_personal forced to false.");
                        break;
                    }
                }
            }

            if (targetNonPersonal &&
                HasSensitiveOrPersonalColumn(model, resolvedActiveCodes, out var sensitiveCol, out var sensitiveReason))
            {
                targetNonPersonal = false;
                warnings.Add($"Table '{tableId}': column '{sensitiveCol}' contains personal or sensitive data ({sensitiveReason}); autheris.non_personal forced to false.");
            }

            if (targetNonPersonal && existingMetadata != null)
            {
                foreach (var col in existingMetadata.Columns)
                {
                    if (IsStoredColumnMetaSensitive(col, model, resolvedActiveCodes, allowClassificationRelaxation, out var storedReason))
                    {
                        targetNonPersonal = false;
                        warnings.Add($"Table '{tableId}': stored column '{col.ColumnName}' is sensitive ({storedReason}); autheris.non_personal forced to false.");
                        break;
                    }
                }
            }
        }

        // 5. Change detection
        bool changed = storedMinGroupSize != targetMinGroupSize || storedNonPersonal != targetNonPersonal;
        if (!changed)
        {
            return (storedMinGroupSize, storedNonPersonal);
        }

        if (dryRun)
        {
            return (targetMinGroupSize, targetNonPersonal);
        }

        // 6. Fail-closed audit check
        if (auditWriter is null)
        {
            warnings.Add($"Table '{tableId}': minimum group size or non-personal change could not be audited because no audit writer is configured; keeping stored values.");
            return (storedMinGroupSize, storedNonPersonal);
        }

        // 7. Audit CATALOG_MIN_GROUP_SIZE_CHANGED
        // Intended: the audit actor is the calling principal whenever it is known; 'via' names the channel (dbt sync). The system actor is only a fallback.
        var actorSid = callerSid is { } sid && !string.IsNullOrWhiteSpace(sid.Value)
            ? sid
            : new Sid("system:dbt-sync");

        await auditWriter.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.CatalogMinGroupSizeChanged,
            ActorSid = actorSid,
            TargetTable = tableId.ToString(),
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new
            {
                before = new { minGroupSize = storedMinGroupSize, nonPersonal = storedNonPersonal },
                after = new { minGroupSize = targetMinGroupSize, nonPersonal = targetNonPersonal },
                source = "dbt",
                via = "system:dbt-sync"
            })
        }, ct).ConfigureAwait(false);

        return (targetMinGroupSize, targetNonPersonal);
    }

    private static (string? RawMinGroupSize, string? RawNonPersonal, bool HasMinGroupKey, bool HasNonPersonalKey) ExtractRaw(IReadOnlyDictionary<string, string> meta)
    {
        string? rawMinGroup = null;
        string? rawNonPersonal = null;
        bool hasMinGroup = false;
        bool hasNonPersonal = false;

        if (meta.TryGetValue("autheris.min_group_size", out var flatMgs))
        {
            rawMinGroup = flatMgs;
            hasMinGroup = true;
        }

        if (meta.TryGetValue("autheris.non_personal", out var flatNp))
        {
            rawNonPersonal = flatNp;
            hasNonPersonal = true;
        }

        if (meta.TryGetValue("autheris", out var autherisJson) && !string.IsNullOrWhiteSpace(autherisJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(autherisJson);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    if (!hasMinGroup)
                    {
                        if (doc.RootElement.TryGetProperty("min_group_size", out var mgsProp))
                        {
                            rawMinGroup = JsonValueText.From(mgsProp);
                            hasMinGroup = true;
                        }
                        else if (doc.RootElement.TryGetProperty("minGroupSize", out var mgsCamelProp))
                        {
                            rawMinGroup = JsonValueText.From(mgsCamelProp);
                            hasMinGroup = true;
                        }
                    }

                    if (!hasNonPersonal)
                    {
                        if (doc.RootElement.TryGetProperty("non_personal", out var npProp))
                        {
                            rawNonPersonal = JsonValueText.From(npProp);
                            hasNonPersonal = true;
                        }
                        else if (doc.RootElement.TryGetProperty("nonPersonal", out var npCamelProp))
                        {
                            rawNonPersonal = JsonValueText.From(npCamelProp);
                            hasNonPersonal = true;
                        }
                    }
                }
            }
            catch (JsonException)
            {
                // malformed json
            }
        }

        return (rawMinGroup, rawNonPersonal, hasMinGroup, hasNonPersonal);
    }

    /// <summary>
    /// Whether the manifest declares <paramref name="column"/> protected: a sensitivity or protection class from Confidential, a classification
    /// other than public, or a tag that stands for one or for a mask. The name of the column alone declares nothing.
    /// </summary>
    internal static bool DeclaresProtection(DbtColumnDefinition column, IReadOnlySet<string> activeCodes)
    {
        Dictionary<string, string>? tagScratch = null;
        return (column.Meta.TryGetValue("sensitivity", out var sensitivity) && !string.IsNullOrWhiteSpace(sensitivity) && DbtManifestRatchet.ClassifySensitivityRank(sensitivity) >= 3) ||
               TryGetSensitiveColumnMetaReason(column.Meta, activeCodes, out _) ||
               TryGetSensitiveColumnTagReason(column.Tags, activeCodes, ref tagScratch, out _) ||
               column.Tags.Any(static t => MaskTags.Any(m => t.Contains(m, StringComparison.OrdinalIgnoreCase)));
    }

    private static bool HasSensitiveOrPersonalColumn(
        DbtModelDefinition model,
        IReadOnlySet<string> activeCodes,
        out string? columnName,
        out string? reason)
    {
        Dictionary<string, string>? tagScratch = null;

        foreach (var (colName, colDef) in model.Columns)
        {
            if (TryGetSensitiveColumnMetaReason(colDef.Meta, activeCodes, out var metaReason))
            {
                columnName = colName;
                reason = metaReason;
                return true;
            }

            if (colDef.Tags.Any(static t => t.Contains("email", StringComparison.OrdinalIgnoreCase)) ||
                colName.Contains("email", StringComparison.OrdinalIgnoreCase))
            {
                columnName = colName;
                reason = "email";
                return true;
            }

            if (colDef.Tags.Any(static t => t.Contains("ssn", StringComparison.OrdinalIgnoreCase)) ||
                colName.Contains("ssn", StringComparison.OrdinalIgnoreCase))
            {
                columnName = colName;
                reason = "ssn";
                return true;
            }

            if (colDef.Tags.Any(static t => t.Contains("pseudonym", StringComparison.OrdinalIgnoreCase)))
            {
                columnName = colName;
                reason = "pseudonym";
                return true;
            }

            if (colDef.Tags.Count > 0 &&
                TryGetSensitiveColumnTagReason(colDef.Tags, activeCodes, ref tagScratch, out var tagReason))
            {
                columnName = colName;
                reason = tagReason;
                return true;
            }
        }

        columnName = null;
        reason = null;
        return false;
    }

    private static bool IsStoredColumnMetaSensitive(
        TableColumn col,
        DbtModelDefinition model,
        IReadOnlySet<string> activeCodes,
        bool allowClassificationRelaxation,
        out string reason)
    {
        if (col.Meta.Count == 0)
        {
            reason = string.Empty;
            return false;
        }

        // pii and is_pii flags remain permanently ratcheted even when classification relaxation is allowed.
        if (IsExplicitPiiMeta(col.Meta))
        {
            reason = "meta.pii=true";
            return true;
        }

        if (allowClassificationRelaxation && model.Columns.ContainsKey(col.ColumnName))
        {
            reason = string.Empty;
            return false;
        }

        return TryGetSensitiveColumnMetaReason(col.Meta, activeCodes, out reason);
    }

    private static bool TryGetSensitiveColumnMetaReason(
        IReadOnlyDictionary<string, string> meta,
        IReadOnlySet<string> activeCodes,
        out string reason)
    {
        if (meta.Count == 0)
        {
            reason = string.Empty;
            return false;
        }

        var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(meta, activeCodes);
        if (unknown.Count > 0)
        {
            reason = $"unknown classification [{string.Join(", ", unknown)}]";
            return true;
        }

        var nonPublicCodes = codes
            .Where(static c => !string.Equals(c, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (nonPublicCodes.Count > 0)
        {
            if (nonPublicCodes.Count == 1 &&
                string.Equals(nonPublicCodes[0], ClassificationScopes.PiiCode, StringComparison.OrdinalIgnoreCase) &&
                IsExplicitPiiMeta(meta))
            {
                reason = "meta.pii=true";
                return true;
            }

            reason = $"classification [{string.Join(", ", nonPublicCodes)}]";
            return true;
        }

        var protResult = IngestionClassificationMapper.MapDbtProtection(meta);
        if (protResult.Unknown.Count > 0)
        {
            reason = $"unknown protection class [{string.Join(", ", protResult.Unknown)}]";
            return true;
        }

        if (protResult.ProtectionClass is { } protClass && protClass >= ProtectionClass.Confidential)
        {
            reason = $"protection_class={protClass.ToCanonicalName()}";
            return true;
        }

        reason = string.Empty;
        return false;
    }

    private static bool TryGetSensitiveColumnTagReason(
        IReadOnlyList<string> tags,
        IReadOnlySet<string> activeCodes,
        ref Dictionary<string, string>? tagScratch,
        out string reason)
    {
        List<string>? prefixedTags = null;
        List<string>? gdprPiiTags = null;

        foreach (var rawTag in tags)
        {
            if (string.IsNullOrWhiteSpace(rawTag))
            {
                continue;
            }

            var tag = rawTag.Trim();
            if (IsExplicitClassificationTag(tag))
            {
                prefixedTags ??= [];
                prefixedTags.Add(tag);
                if (tag.StartsWith("GDPR.", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(tag, "GDPR.Article9", StringComparison.OrdinalIgnoreCase))
                {
                    gdprPiiTags ??= [.. PiiTagNames];
                    gdprPiiTags.Add(tag);
                }
                continue;
            }

            if (IngestionClassificationMapper.TryParseHouseProtectionClass(tag, out var houseProt))
            {
                if (houseProt >= ProtectionClass.Confidential)
                {
                    reason = $"tag protection_class={houseProt.ToCanonicalName()}";
                    return true;
                }
                continue;
            }

            if (IngestionClassificationMapper.TryParseLegacyHouseProtectionClass(tag, out var legacyProt))
            {
                if (legacyProt >= ProtectionClass.Confidential)
                {
                    reason = $"tag protection_class={legacyProt.ToCanonicalName()}";
                    return true;
                }
                continue;
            }

            tagScratch ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            tagScratch["data_categories"] = tag;
            var (bareCodes, bareUnknown) = IngestionClassificationMapper.MapDbtMeta(tagScratch, activeCodes);
            if (bareUnknown.Count == 0)
            {
                var nonPublicBare = bareCodes
                    .Where(static c => !string.Equals(c, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (nonPublicBare.Count > 0)
                {
                    reason = $"tag classification [{string.Join(", ", nonPublicBare)}]";
                    return true;
                }
            }
        }

        if (prefixedTags is { Count: > 0 })
        {
            var (tagCodes, tagUnknown) = IngestionClassificationMapper.MapCatalogTags(
                prefixedTags,
                Art9TagNames,
                gdprPiiTags is { Count: > 0 } ? gdprPiiTags : PiiTagNames,
                activeCodes);
            if (tagUnknown.Count > 0)
            {
                reason = $"unknown tag classification [{string.Join(", ", tagUnknown)}]";
                return true;
            }

            var nonPublicTagCodes = tagCodes
                .Where(static c => !string.Equals(c, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (nonPublicTagCodes.Count > 0)
            {
                reason = $"tag classification [{string.Join(", ", nonPublicTagCodes)}]";
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    private static bool IsExplicitClassificationTag(string tag) =>
        string.Equals(tag, "PII", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("PII.", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("PersonalData.", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("GDPR.", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("Classification.", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("DataClassification.", StringComparison.OrdinalIgnoreCase) ||
        tag.StartsWith("Autheris.Classification.", StringComparison.OrdinalIgnoreCase);

    private static bool IsExplicitPiiMeta(IReadOnlyDictionary<string, string> meta) =>
        (meta.TryGetValue("pii", out var piiVal) && IsTrueValue(piiVal)) ||
        (meta.TryGetValue("is_pii", out var isPiiVal) && IsTrueValue(isPiiVal));

    private static bool IsTrueValue(string? value) =>
        string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(value, "1", StringComparison.OrdinalIgnoreCase);
}
