namespace Autheris.Application.Policy.Classification;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed record DbtLegacyProtectionMapping(string LegacyToken, ProtectionClass MappedProtectionClass);

public sealed record DbtProtectionMappingResult(
    ProtectionClass? ProtectionClass,
    IReadOnlyList<string> Unknown,
    IReadOnlyList<string> DeprecationWarnings)
{
    public IReadOnlyList<DbtLegacyProtectionMapping> LegacyMappings { get; init; } = [];
}

public static class IngestionClassificationMapper
{
    public const string IngestionSource = "INGESTION";

    private static readonly Dictionary<string, string> SafeSynonyms = new(StringComparer.OrdinalIgnoreCase)
    {
        ["GDPR"] = ClassificationScopes.PiiCode, ["PERSONAL"] = ClassificationScopes.PiiCode,
        ["PERSONAL_DATA"] = ClassificationScopes.PiiCode, ["GDPR_ART9"] = ClassificationScopes.PiiSpecialCode,
        ["ART9"] = ClassificationScopes.PiiSpecialCode, ["SPECIAL_CATEGORY"] = ClassificationScopes.PiiSpecialCode,
        // Intended: plain 'secret' is deliberately not a synonym. It is the Secret protection class (axis 1), never the CREDENTIALS data category (axis 2).
        ["SECRETS"] = ClassificationScopes.CredentialsCode,
        ["API_KEY"] = ClassificationScopes.CredentialsCode, ["RESTRICTED"] = ClassificationScopes.ConfidentialCode
    };

    public static IReadOnlyDictionary<string, int> BuiltInCodeRanks { get; } =
        ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions
            .ToDictionary(static kv => kv.Key, static kv => kv.Value.RestrictionRank, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Parses one of the four canonical house protection classes (<c>public</c>, <c>internal</c>, <c>confidential</c>, <c>secret</c>),
    /// case-insensitively. Legacy numeric prefixes such as <c>1_public</c> or <c>2_internal</c> are rejected.
    /// </summary>
    public static bool TryParseHouseProtectionClass(string? token, out ProtectionClass protectionClass)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            protectionClass = ProtectionClass.Confidential;
            return false;
        }

        var normalized = token.Trim().Trim('"', '\'');
        return ProtectionClassExtensions.TryParse(normalized, out protectionClass);
    }

    /// <summary>
    /// Parses one of the four deprecated legacy numbered dbt protection classes (<c>1_public</c>, <c>2_internal</c>,
    /// <c>3_confidential</c>, <c>4_secret</c>), case-insensitively. Intended solely for explicit legacy opt-in imports.
    /// </summary>
    public static bool TryParseLegacyHouseProtectionClass(string? token, out ProtectionClass protectionClass)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            protectionClass = ProtectionClass.Confidential;
            return false;
        }

        var normalized = token.Trim().Trim('"', '\'').Trim();
        if (string.Equals(normalized, "1_public", StringComparison.OrdinalIgnoreCase))
        {
            protectionClass = ProtectionClass.Public;
            return true;
        }

        if (string.Equals(normalized, "2_internal", StringComparison.OrdinalIgnoreCase))
        {
            protectionClass = ProtectionClass.Internal;
            return true;
        }

        if (string.Equals(normalized, "3_confidential", StringComparison.OrdinalIgnoreCase))
        {
            protectionClass = ProtectionClass.Confidential;
            return true;
        }

        if (string.Equals(normalized, "4_secret", StringComparison.OrdinalIgnoreCase))
        {
            protectionClass = ProtectionClass.Secret;
            return true;
        }

        protectionClass = ProtectionClass.Confidential;
        return false;
    }

    public static string FormatLegacyProtectionDeprecationWarning(string legacyToken, ProtectionClass canonical) =>
        $"Legacy protection class '{legacyToken}' is deprecated and mapped to {canonical.ToCanonicalName()} (canonical '{canonical}'); migrate dbt metadata from '{legacyToken}' to '{canonical}'.";

    /// <summary>
    /// Maps table- or column-level dbt <c>meta</c> (<c>classification</c> / <c>protection_class</c>) to Axis 1 (<see cref="ProtectionClass"/>).
    /// Unknown tokens (including legacy numeric prefixes like <c>2_internal</c>) fail closed to <see cref="ProtectionClass.Confidential"/>.
    /// Known Axis 2 data-category codes (e.g. <c>PII</c>, <c>PII_SPECIAL</c>, <c>FINANCIAL</c>, <c>CREDENTIALS</c>) passed in
    /// <paramref name="dataCategoryCodes"/> are skipped so legacy column <c>meta.classification</c> entries do not emit spurious warnings.
    /// </summary>
    public static (ProtectionClass? ProtectionClass, IReadOnlyList<string> Unknown) MapDbtProtection(
        IReadOnlyDictionary<string, string>? meta,
        IReadOnlySet<string>? dataCategoryCodes = null)
    {
        var result = MapDbtProtection(meta, allowLegacyProtectionPrefixes: false, dataCategoryCodes);
        return (result.ProtectionClass, result.Unknown);
    }

    /// <summary>
    /// Maps table- or column-level dbt <c>meta</c> (<c>classification</c> / <c>protection_class</c>) to Axis 1 (<see cref="ProtectionClass"/>),
    /// optionally translating deprecated legacy numbered prefixes (<c>1_public</c>.. <c>4_secret</c>) when
    /// <paramref name="allowLegacyProtectionPrefixes"/> is explicitly enabled and emitting structured deprecation warnings.
    /// Arbitrary unknown tokens still fail closed to <see cref="ProtectionClass.Confidential"/>.
    /// </summary>
    public static DbtProtectionMappingResult MapDbtProtection(
        IReadOnlyDictionary<string, string>? meta,
        bool allowLegacyProtectionPrefixes,
        IReadOnlySet<string>? dataCategoryCodes = null)
    {
        if (meta is null || meta.Count == 0)
        {
            return new DbtProtectionMappingResult(null, [], []);
        }

        ProtectionClass? resolved = null;
        var unknown = new List<string>();
        var deprecationWarnings = new List<string>();
        var legacyMappings = new List<DbtLegacyProtectionMapping>();
        HashSet<string>? seenLegacyTokens = null;

        foreach (var key in new[] { "classification", "protection_class" })
        {
            if (!meta.TryGetValue(key, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            foreach (var tok in SplitMetaTokens(raw))
            {
                if (TryParseHouseProtectionClass(tok, out var parsed))
                {
                    resolved = resolved is { } cur ? ProtectionClassExtensions.Max(cur, parsed) : parsed;
                }
                else if (allowLegacyProtectionPrefixes && TryParseLegacyHouseProtectionClass(tok, out var legacyParsed))
                {
                    resolved = resolved is { } cur ? ProtectionClassExtensions.Max(cur, legacyParsed) : legacyParsed;
                    var legacyToken = tok.Trim().Trim('"', '\'').Trim();
                    seenLegacyTokens ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (seenLegacyTokens.Add(legacyToken))
                    {
                        legacyMappings.Add(new DbtLegacyProtectionMapping(legacyToken, legacyParsed));
                        deprecationWarnings.Add(FormatLegacyProtectionDeprecationWarning(legacyToken, legacyParsed));
                    }
                }
                else
                {
                    var norm = NormalizeToken(tok);
                    if (string.IsNullOrEmpty(norm)) continue;
                    if (IsKnownDataCategoryToken(norm, dataCategoryCodes)) continue;
                    unknown.Add(norm);
                }
            }
        }

        // Intended: an unknown protection token fails closed to Confidential (never widened). It can raise a known lower class to Confidential, never lower it.
        if (unknown.Count > 0)
        {
            resolved = resolved is { } cur
                ? ProtectionClassExtensions.Max(cur, ProtectionClass.Confidential)
                : ProtectionClass.Confidential;
        }

        return new DbtProtectionMappingResult(resolved, unknown, deprecationWarnings)
        {
            LegacyMappings = legacyMappings
        };
    }

    public static async Task<IReadOnlySet<string>> LoadActiveCodesAsync(IClassificationRepository repo, CancellationToken ct = default)
    {
        var ranks = await LoadActiveCodeRanksAsync(repo, ct).ConfigureAwait(false);
        return new HashSet<string>(ranks.Keys, StringComparer.OrdinalIgnoreCase);
    }

    public static async Task<IReadOnlyDictionary<string, int>> LoadActiveCodeRanksAsync(IClassificationRepository repo, CancellationToken ct = default)
    {
        var defs = await repo.GetClassificationsAsync(null, includeInactive: false, ct).ConfigureAwait(false);
        if (defs.Count == 0)
        {
            return BuiltInCodeRanks;
        }

        var ranks = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var def in defs)
        {
            if (def.IsActive && ClassificationScopes.IsGlobal(def.Scope))
            {
                ranks[def.Code] = def.RestrictionRank;
            }
        }

        return ranks;
    }

    public static int GetCodeRank(string code, IReadOnlyDictionary<string, int>? codeRanks = null)
    {
        if (codeRanks is not null && codeRanks.TryGetValue(code, out var rank))
        {
            return rank;
        }

        if (BuiltInCodeRanks.TryGetValue(code, out var builtInRank))
        {
            return builtInRank;
        }

        // Conservative fallback for unknown/deactivated custom codes: treat at least as Confidential, never Public.
        return BuiltInCodeRanks.GetValueOrDefault(ClassificationScopes.ConfidentialCode, 20);
    }

    public static (IReadOnlyList<string> Codes, IReadOnlyList<string> Unknown) MapDbtMeta(IReadOnlyDictionary<string, string>? meta, IReadOnlySet<string> activeCodes) =>
        MapDbtMeta(meta, activeCodes, allowLegacyProtectionPrefixes: false);

    public static (IReadOnlyList<string> Codes, IReadOnlyList<string> Unknown) MapDbtMeta(
        IReadOnlyDictionary<string, string>? meta,
        IReadOnlySet<string> activeCodes,
        bool allowLegacyProtectionPrefixes)
    {
        if (meta is null || meta.Count == 0) return ([], []);
        var (codes, unknown) = ResolveDbtTokens(meta, activeCodes, allowLegacyProtectionPrefixes);
        return FinalizeResolved(codes, unknown);
    }

    /// <summary>
    /// Returns only the data-category codes that known tokens resolved to. Unlike <see cref="MapDbtMeta"/> it applies
    /// no fail-closed Confidential fallback for unknown tokens and does not remove Public.
    /// </summary>
    public static IReadOnlyList<string> ResolveKnownDbtCodes(
        IReadOnlyDictionary<string, string>? meta,
        IReadOnlySet<string> activeCodes,
        bool allowLegacyProtectionPrefixes)
    {
        if (meta is null || meta.Count == 0) return [];
        var (codes, _) = ResolveDbtTokens(meta, activeCodes, allowLegacyProtectionPrefixes);
        return codes.Order(StringComparer.Ordinal).ToList();
    }

    private static (HashSet<string> Codes, List<string> Unknown) ResolveDbtTokens(
        IReadOnlyDictionary<string, string> meta,
        IReadOnlySet<string> activeCodes,
        bool allowLegacyProtectionPrefixes)
    {
        var codes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unknown = new List<string>();
        if (IsTrue(meta, "pii") || IsTrue(meta, "is_pii")) codes.Add(ClassificationScopes.PiiCode);
        foreach (var key in new[] { "data_categories", "data_category" })
        {
            if (!meta.TryGetValue(key, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            foreach (var tok in SplitMetaTokens(raw))
                ResolveToken(tok, activeCodes, codes, unknown);
        }

        foreach (var key in new[] { "classification", "classifications" })
        {
            if (!meta.TryGetValue(key, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            foreach (var tok in SplitMetaTokens(raw))
            {
                if (TryParseHouseProtectionClass(tok, out _)) continue;
                if (allowLegacyProtectionPrefixes && TryParseLegacyHouseProtectionClass(tok, out _)) continue;
                ResolveToken(tok, activeCodes, codes, unknown);
            }
        }

        return (codes, unknown);
    }

    public static (IReadOnlyList<string> Codes, IReadOnlyList<string> Unknown) MapOpenMetadataTags(
        IEnumerable<string> tagFqns, IReadOnlyCollection<string> art9Tags, IReadOnlyCollection<string> piiTags, IReadOnlySet<string> activeCodes)
    {
        var codes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unknown = new List<string>();
        foreach (var rawTag in tagFqns)
        {
            if (string.IsNullOrWhiteSpace(rawTag)) continue;
            var tag = rawTag.Trim();
            if (art9Tags.Any(a => string.Equals(tag, a, StringComparison.OrdinalIgnoreCase))) codes.Add(ClassificationScopes.PiiSpecialCode);
            else if (piiTags.Any(p => string.Equals(tag, p, StringComparison.OrdinalIgnoreCase)) || string.Equals(tag, "PII", StringComparison.OrdinalIgnoreCase) || tag.StartsWith("PII.", StringComparison.OrdinalIgnoreCase) || tag.StartsWith("PersonalData.", StringComparison.OrdinalIgnoreCase)) codes.Add(ClassificationScopes.PiiCode);
            else if (ExtractCandidate(tag) is { } candidate) ResolveToken(candidate, activeCodes, codes, unknown);
        }
        return FinalizeResolved(codes, unknown);
    }

    public static async Task SyncColumnAsync(
        IClassificationRepository repo, string sourceLabel, string targetName, Guid colId,
        IReadOnlyList<string> codes, IReadOnlyList<string> unknown, string assignedBy, DateTimeOffset now,
        List<string> warnings, ILogger logger, CancellationToken ct,
        bool dryRun = false, ICollection<string>? removedCodes = null,
        bool allowRelaxation = false,
        IReadOnlyDictionary<string, int>? codeRanks = null,
        ICollection<string>? suppressedCodes = null)
    {
        if (unknown.Count > 0)
        {
            var warning = $"{sourceLabel} '{targetName}': unknown classification code(s) [{string.Join(", ", unknown)}] ignored (fail-closed, not mapped to PUBLIC).";
            logger.LogWarning("{Warning}", warning);
            warnings.Add(warning);
        }

        var existing = await repo.GetColumnClassificationsAsync(colId.ToString(), ClassificationScopes.Global, ct).ConfigureAwait(false);
        var existingIngestion = existing
            .Where(static r => ClassificationScopes.IsGlobal(r.Scope) && string.Equals(r.Source, IngestionSource, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var targetCodes = new HashSet<string>(codes, StringComparer.OrdinalIgnoreCase);
        var maxIncomingRank = codes.Count == 0 ? -1 : codes.Max(c => GetCodeRank(c, codeRanks));
        var publicRank = GetCodeRank(ClassificationScopes.PublicCode, codeRanks);
        // Intended: INGESTION rows are mirrored from the manifest, so a row the manifest no longer yields is pruned, but only a cluster administrator (allowRelaxation) may lower or drop a stored category.
        // For everyone else the removal is suppressed and reported, so a stored higher category is never lost silently; a cluster-admin sync cleans up stale rows.
        var preserveStoredForUnknown = !allowRelaxation && unknown.Count > 0 && existingIngestion.Any(r => GetCodeRank(r.Code, codeRanks) > publicRank);

        foreach (var row in existingIngestion)
        {
            if (targetCodes.Contains(row.Code))
            {
                continue;
            }

            if (!allowRelaxation)
            {
                var rowRank = GetCodeRank(row.Code, codeRanks);
                if (codes.Count == 0 || rowRank > maxIncomingRank || (unknown.Count > 0 && rowRank > publicRank))
                {
                    suppressedCodes?.Add(row.Code);
                    logger.LogWarning(
                        "{Source} '{Target}': suppressed removal/downgrade of classification '{Code}' during non-admin ingestion sync.",
                        sourceLabel, targetName, row.Code);
                    continue;
                }
            }

            if (dryRun)
            {
                removedCodes?.Add(row.Code);
                continue;
            }

            if (await repo.RemoveColumnClassificationAsync(row.Scope, colId.ToString(), row.Code, ct).ConfigureAwait(false))
            {
                removedCodes?.Add(row.Code);
            }
        }

        if (dryRun || codes.Count == 0) return;

        // Unknown tokens only fall back to CONFIDENTIAL when no higher-than-PUBLIC stored INGESTION classification exists.
        if (preserveStoredForUnknown &&
            codes.Count == 1 &&
            string.Equals(codes[0], ClassificationScopes.ConfidentialCode, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var suppressedExisting = suppressedCodes is { Count: > 0 };
        foreach (var code in codes)
        {
            if (!allowRelaxation &&
                suppressedExisting &&
                string.Equals(code, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (existing.Any(r => ClassificationScopes.IsGlobal(r.Scope) && string.Equals(r.Code, code, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            await repo.AssignColumnClassificationAsync(new ColumnClassification
            {
                Scope = ClassificationScopes.Global, TableColumnId = colId.ToString(), Code = code, Source = IngestionSource, AssignedBy = assignedBy, AssignedAt = now
            }, ct).ConfigureAwait(false);
        }
    }

    private static (IReadOnlyList<string>, IReadOnlyList<string>) FinalizeResolved(HashSet<string> codes, List<string> unknown)
    {
        // Intended: an unknown data-category token never leaves a column weaker than Confidential, and Public is dropped when any token is unknown.
        if (unknown.Count > 0) { codes.Remove(ClassificationScopes.PublicCode); if (codes.Count == 0) codes.Add(ClassificationScopes.ConfidentialCode); }
        return (codes.Order(StringComparer.Ordinal).ToList(), unknown);
    }

    private static void ResolveToken(string token, IReadOnlySet<string> activeCodes, HashSet<string> codes, List<string> unknown)
    {
        var norm = NormalizeToken(token);
        if (string.IsNullOrEmpty(norm)) return;
        if (SafeSynonyms.TryGetValue(norm, out var syn) && activeCodes.Contains(syn)) codes.Add(syn);
        else if (activeCodes.Contains(norm)) codes.Add(norm);
        else unknown.Add(norm);
    }

    private static string[] SplitMetaTokens(string raw) =>
        raw.Trim().TrimStart('[').TrimEnd(']').Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static string NormalizeToken(string token) =>
        token.Trim().Trim('"', '\'').ToUpperInvariant();

    private static bool IsKnownDataCategoryToken(string normalizedToken, IReadOnlySet<string>? dataCategoryCodes)
    {
        if (dataCategoryCodes is null) return false;
        if (SafeSynonyms.TryGetValue(normalizedToken, out var syn) && dataCategoryCodes.Contains(syn)) return true;
        return dataCategoryCodes.Contains(normalizedToken);
    }

    private static string? ExtractCandidate(string tag)
    {
        foreach (var prefix in new[] { "Classification.", "DataClassification.", "Autheris.Classification." })
            if (tag.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return tag[prefix.Length..];
        return !tag.Contains('.', StringComparison.Ordinal) && ClassificationHierarchyValidator.IsValidClassificationCode(tag) ? tag : null;
    }

    private static bool IsTrue(IReadOnlyDictionary<string, string> meta, string key) =>
        meta.TryGetValue(key, out var val) && (string.Equals(val, "true", StringComparison.OrdinalIgnoreCase) || string.Equals(val, "1", StringComparison.Ordinal));
}
