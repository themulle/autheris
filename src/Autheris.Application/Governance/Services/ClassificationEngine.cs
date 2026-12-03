namespace Autheris.Application.Governance.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Protection;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// High-performance classification engine supporting 100% deterministic regex pattern matching
/// and optional AI-assisted pre-classification.
/// </summary>
public sealed class ClassificationEngine : IClassificationEngine
{
    private readonly IOptionsMonitor<GatewayOptions> _gatewayOptions;
    private readonly IClassificationAiProvider? _aiProvider;
    private readonly IClassificationProposalStore? _proposalStore;
    private readonly IEnumerable<IGovernanceWorkflowHook>? _hooks;
    private readonly ILogger<ClassificationEngine> _logger;
    private readonly ConcurrentDictionary<string, Regex> _regexCache = new(StringComparer.Ordinal);
    private readonly Func<Regex, string, bool> _isMatch;

    /// <summary>Upper bound for a single pattern evaluation; a timeout is treated fail-closed, never as "no match".</summary>
    internal static readonly TimeSpan DefaultRegexMatchTimeout = TimeSpan.FromSeconds(1);

    private enum RegexMatchOutcome
    {
        NoMatch,
        Match,
        TimedOut
    }

    public ClassificationEngine(
        IOptionsMonitor<GatewayOptions> gatewayOptions,
        ILogger<ClassificationEngine> logger,
        IClassificationAiProvider? aiProvider = null,
        IClassificationProposalStore? proposalStore = null,
        IEnumerable<IGovernanceWorkflowHook>? hooks = null)
        : this(gatewayOptions, logger, static (regex, input) => regex.IsMatch(input), aiProvider, proposalStore, hooks)
    {
    }

    internal ClassificationEngine(
        IOptionsMonitor<GatewayOptions> gatewayOptions,
        ILogger<ClassificationEngine> logger,
        Func<Regex, string, bool> isMatch,
        IClassificationAiProvider? aiProvider = null,
        IClassificationProposalStore? proposalStore = null,
        IEnumerable<IGovernanceWorkflowHook>? hooks = null)
    {
        _isMatch = isMatch ?? throw new ArgumentNullException(nameof(isMatch));
        _gatewayOptions = gatewayOptions ?? throw new ArgumentNullException(nameof(gatewayOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _aiProvider = aiProvider;
        _proposalStore = proposalStore;
        _hooks = hooks;
    }

    public async ValueTask<TableClassificationProposal> ClassifyTableAsync(
        TableClassificationContext context,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (_hooks != null)
        {
            foreach (var hook in _hooks)
            {
                await hook.OnBeforeClassifyAsync(context, ct).ConfigureAwait(false);
            }
        }

        var options = _gatewayOptions.CurrentValue.Classification ?? new ClassificationOptions();
        var profile = options.Workflow.GetActiveProfile();

        // 1. Resolve Owner if not present
        var resolvedOwner = ResolveOwner(context, profile.OwnerResolution);

        // 2. Perform deterministic classification
        var deterministicProposals = ClassifyColumnsDeterministic(context.Columns, options);

        // 3. Optional AI pre-classification if enabled
        IReadOnlyList<ColumnClassificationProposal> finalProposals = deterministicProposals;
        var isAiAssisted = false;
        if (string.Equals(profile.PreClassification.Mode, "HumanInTheLoop", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(profile.PreClassification.Mode, "AutoApproveUnambiguous", StringComparison.OrdinalIgnoreCase))
        {
            if (_aiProvider != null)
            {
                isAiAssisted = true;
                try
                {
                    var aiResult = await _aiProvider.ProposeClassificationsAsync(
                        context,
                        options.SensitivityLevels,
                        options.PiiCategories,
                        ct).ConfigureAwait(false);

                    finalProposals = MergeAndValidateAiProposals(context, deterministicProposals, aiResult, options);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "AI pre-classification failed for table {Table}; falling back to deterministic regex classifier.", LogSanitizer.Sanitize(context.TableIdentifier.ToString()));
                }
            }
        }

        var initialStatus = string.IsNullOrWhiteSpace(resolvedOwner)
            ? "UNCLASSIFIED"
            : "PENDING_OWNER_REVIEW";

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            context.TableIdentifier,
            resolvedOwner,
            initialStatus,
            finalProposals,
            DateTimeOffset.UtcNow,
            IsAiAssisted: isAiAssisted,
            TenantId: context.TenantId);

        if (_proposalStore != null)
        {
            await _proposalStore.SaveProposalAsync(proposal, ct).ConfigureAwait(false);
        }

        Diagnostics.ClassificationDiagnostics.RecordProposalCreated(proposal.Status, profile.PreClassification.Mode);

        return proposal;
    }

    private string? ResolveOwner(TableClassificationContext context, OwnerResolutionConfig config)
    {
        if (!string.IsNullOrWhiteSpace(context.ExistingDataOwnerSid))
        {
            return context.ExistingDataOwnerSid;
        }

        // Strategy A: Metadata tags (dbt meta.owner, data_owner, owner)
        if (context.MetadataTags != null)
        {
            var tagKeys = config.ExtractFromMetadataTags ?? new[] { "owner", "data_owner", "dbt_meta_owner" };
            foreach (var key in tagKeys)
            {
                if (context.MetadataTags.TryGetValue(key, out var ownerVal) && !string.IsNullOrWhiteSpace(ownerVal))
                {
                    return ownerVal.Trim();
                }
            }
        }

        // Strategy B: Rule-based regex mappings
        if (config.RuleBasedMappings != null)
        {
            var tableFullName = context.TableIdentifier.ToQualifiedName();
            var mappingIndex = 0;
            foreach (var (pattern, owner) in config.RuleBasedMappings)
            {
                switch (MatchPattern(tableFullName, pattern))
                {
                    case RegexMatchOutcome.Match:
                        return owner;
                    case RegexMatchOutcome.TimedOut:
                        _logger.LogWarning("Owner rule-based mapping {MappingIndex} timed out; owner left unresolved.", mappingIndex);
                        return null;
                }

                mappingIndex++;
            }
        }

        return null;
    }

    private IReadOnlyList<ColumnClassificationProposal> ClassifyColumnsDeterministic(
        IReadOnlyList<ColumnMetadataContext> columns,
        ClassificationOptions options)
    {
        var result = new List<ColumnClassificationProposal>(columns.Count);
        var defaultLevel = FindSensitivityLevel(options.DefaultSensitivityKey, options.SensitivityLevels);

        foreach (var col in columns)
        {
            var matchedCategories = new List<PiiCategoryDefinition>();
            List<string>? timedOutKeys = null;

            foreach (var category in options.PiiCategories)
            {
                foreach (var pattern in category.NamePatterns)
                {
                    var outcome = MatchPattern(col.ColumnName, pattern);
                    if (outcome == RegexMatchOutcome.NoMatch)
                    {
                        continue;
                    }

                    matchedCategories.Add(category);
                    if (outcome == RegexMatchOutcome.TimedOut)
                    {
                        (timedOutKeys ??= new List<string>()).Add(category.Key);
                        _logger.LogWarning(
                            "Classification regex timed out for PII category {CategoryKey}; treated as matched and flagged for review.",
                            LogSanitizer.Sanitize(category.Key));
                    }

                    break;
                }
            }

            if (timedOutKeys is not null)
            {
                var highest = matchedCategories[0];
                foreach (var cat in matchedCategories)
                {
                    if (cat.DefaultSensitivityRank > highest.DefaultSensitivityRank)
                    {
                        highest = cat;
                    }
                }

                var level = FindSensitivityLevelByRank(highest.DefaultSensitivityRank, options.SensitivityLevels);
                result.Add(new ColumnClassificationProposal(
                    col.ColumnName,
                    col.DataType,
                    level.Key,
                    level.Rank,
                    highest.Key,
                    highest.DefaultMaskingRule,
                    Confidence: 0.65,
                    IsDisputed: true,
                    Reasoning: $"Regex evaluation timed out for PII category(ies) ({string.Join(", ", timedOutKeys)}); treated as matched and flagged for review",
                    ProposedProtectionClass: options.ResolveProtectionClass(level.Key, level.Rank),
                    ProposedMaskCategory: ResolveMaskCategory(highest)));
            }
            else if (matchedCategories.Count == 1)
            {
                var matched = matchedCategories[0];
                var level = FindSensitivityLevelByRank(matched.DefaultSensitivityRank, options.SensitivityLevels);
                var protectionClass = options.ResolveProtectionClass(level.Key, level.Rank);
                var maskCategory = ResolveMaskCategory(matched);

                result.Add(new ColumnClassificationProposal(
                    col.ColumnName,
                    col.DataType,
                    level.Key,
                    level.Rank,
                    matched.Key,
                    matched.DefaultMaskingRule,
                    Confidence: 0.95,
                    IsDisputed: false,
                    Reasoning: $"Deterministic regex match for PII category '{matched.Key}'",
                    ProposedProtectionClass: protectionClass,
                    ProposedMaskCategory: maskCategory));
            }
            else if (matchedCategories.Count > 1)
            {
                // Disputed: Multiple competing PII categories matched
                var highest = matchedCategories[0];
                foreach (var cat in matchedCategories)
                {
                    if (cat.DefaultSensitivityRank > highest.DefaultSensitivityRank)
                    {
                        highest = cat;
                    }
                }

                var level = FindSensitivityLevelByRank(highest.DefaultSensitivityRank, options.SensitivityLevels);
                var protectionClass = options.ResolveProtectionClass(level.Key, level.Rank);
                var maskCategory = ResolveMaskCategory(highest);
                result.Add(new ColumnClassificationProposal(
                    col.ColumnName,
                    col.DataType,
                    level.Key,
                    level.Rank,
                    highest.Key,
                    highest.DefaultMaskingRule,
                    Confidence: 0.65,
                    IsDisputed: true,
                    Reasoning: $"Disputed: Multiple PII patterns matched ({string.Join(", ", matchedCategories.ConvertAll(c => c.Key))})",
                    ProposedProtectionClass: protectionClass,
                    ProposedMaskCategory: maskCategory));
            }
            else
            {
                // No PII pattern matched -> Default sensitivity
                var protectionClass = options.ResolveProtectionClass(defaultLevel.Key, defaultLevel.Rank);
                result.Add(new ColumnClassificationProposal(
                    col.ColumnName,
                    col.DataType,
                    defaultLevel.Key,
                    defaultLevel.Rank,
                    DetectedPiiCategoryKey: null,
                    ProposedMaskingRule: "NONE",
                    Confidence: 1.0,
                    IsDisputed: false,
                    Reasoning: "No PII pattern matched; assigned default sensitivity",
                    ProposedProtectionClass: protectionClass,
                    ProposedMaskCategory: null));
            }
        }

        return result;
    }

    internal static Regex CreatePatternRegex(string pattern, TimeSpan timeout)
    {
        try
        {
            return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, timeout);
        }
        catch (NotSupportedException)
        {
            return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, timeout);
        }
    }

    private RegexMatchOutcome MatchPattern(string input, string pattern)
    {
        var regex = _regexCache.GetOrAdd(pattern, static p => CreatePatternRegex(p, DefaultRegexMatchTimeout));
        try
        {
            return _isMatch(regex, input) ? RegexMatchOutcome.Match : RegexMatchOutcome.NoMatch;
        }
        catch (RegexMatchTimeoutException)
        {
            return RegexMatchOutcome.TimedOut;
        }
    }

    private static string ResolveMaskCategory(PiiCategoryDefinition category)
    {
        if (!string.IsNullOrWhiteSpace(category.MaskCategory))
        {
            return category.MaskCategory.Trim();
        }

        return (category.Key ?? string.Empty).Trim().ToUpperInvariant() switch
        {
            "IBAN" or "CREDIT_CARD" => ClassificationScopes.FinancialCode,
            "HEALTH_DATA" => ClassificationScopes.PiiSpecialCode,
            _ => ClassificationScopes.PiiCode
        };
    }

    private IReadOnlyList<ColumnClassificationProposal> MergeAndValidateAiProposals(
        TableClassificationContext context,
        IReadOnlyList<ColumnClassificationProposal> deterministicProposals,
        IReadOnlyList<ColumnClassificationProposal>? aiResult,
        ClassificationOptions options)
    {
        var sanitizedTable = LogSanitizer.Sanitize(context.TableIdentifier.ToString());
        if (aiResult is null)
        {
            _logger.LogWarning("AI pre-classification returned null for table {Table}; falling back to deterministic classifier.", sanitizedTable);
            return deterministicProposals;
        }

        if (aiResult.Count != deterministicProposals.Count)
        {
            _logger.LogWarning(
                "AI pre-classification column count ({AiCount}) did not match expected column count ({ExpectedCount}) for table {Table}; falling back to deterministic classifier.",
                aiResult.Count,
                deterministicProposals.Count,
                sanitizedTable);
            return deterministicProposals;
        }

        var aiByName = new Dictionary<string, ColumnClassificationProposal>(aiResult.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var aiCol in aiResult)
        {
            if (aiCol is null || string.IsNullOrWhiteSpace(aiCol.ColumnName))
            {
                _logger.LogWarning("AI pre-classification returned a null or unnamed column for table {Table}; falling back to deterministic classifier.", sanitizedTable);
                return deterministicProposals;
            }

            var trimmedName = aiCol.ColumnName.Trim();
            if (!aiByName.TryAdd(trimmedName, aiCol))
            {
                _logger.LogWarning("AI pre-classification returned duplicate column {Column} for table {Table}; falling back to deterministic classifier.", LogSanitizer.Sanitize(trimmedName), sanitizedTable);
                return deterministicProposals;
            }
        }

        var merged = new List<ColumnClassificationProposal>(deterministicProposals.Count);
        foreach (var det in deterministicProposals)
        {
            if (!aiByName.TryGetValue(det.ColumnName, out var aiCol))
            {
                _logger.LogWarning("AI pre-classification omitted column {Column} for table {Table}; falling back to deterministic classifier.", LogSanitizer.Sanitize(det.ColumnName), sanitizedTable);
                return deterministicProposals;
            }

            if (!TryFindExactSensitivityLevel(aiCol.ProposedSensitivityKey, options.SensitivityLevels, out var aiLevel) ||
                aiCol.ProposedSensitivityRank != aiLevel.Rank)
            {
                _logger.LogWarning(
                    "AI pre-classification returned invalid sensitivity key '{Key}' or mismatched rank {Rank} for column {Column} on table {Table}; falling back to deterministic classifier.",
                    LogSanitizer.Sanitize(aiCol.ProposedSensitivityKey ?? string.Empty),
                    aiCol.ProposedSensitivityRank,
                    LogSanitizer.Sanitize(det.ColumnName),
                    sanitizedTable);
                return deterministicProposals;
            }

            if (!Enum.IsDefined(aiCol.ProposedProtectionClass))
            {
                _logger.LogWarning("AI pre-classification returned invalid protection class for column {Column} on table {Table}; falling back to deterministic classifier.", LogSanitizer.Sanitize(det.ColumnName), sanitizedTable);
                return deterministicProposals;
            }

            var levelClass = options.ResolveProtectionClass(aiLevel.Key, aiLevel.Rank);
            if (aiCol.ProposedProtectionClass < levelClass && aiCol.ProposedProtectionClass != ProtectionClass.Confidential)
            {
                _logger.LogWarning("AI pre-classification returned inconsistent protection class {Class} for sensitivity {Key} on column {Column}; falling back to deterministic classifier.", aiCol.ProposedProtectionClass, aiLevel.Key, LogSanitizer.Sanitize(det.ColumnName));
                return deterministicProposals;
            }

            if (!double.IsFinite(aiCol.Confidence) || aiCol.Confidence is < 0.0 or > 1.0)
            {
                _logger.LogWarning("AI pre-classification returned invalid confidence {Confidence} for column {Column}; falling back to deterministic classifier.", aiCol.Confidence, LogSanitizer.Sanitize(det.ColumnName));
                return deterministicProposals;
            }

            if (string.IsNullOrWhiteSpace(aiCol.ProposedMaskingRule))
            {
                _logger.LogWarning("AI pre-classification returned empty masking rule for column {Column}; falling back to deterministic classifier.", LogSanitizer.Sanitize(det.ColumnName));
                return deterministicProposals;
            }

            if (!ProtectionWriteValidator.ValidateMaskCategory(aiCol.ProposedMaskCategory).IsValid)
            {
                _logger.LogWarning("AI pre-classification returned invalid mask category for column {Column}; falling back to deterministic classifier.", LogSanitizer.Sanitize(det.ColumnName));
                return deterministicProposals;
            }

            string? resolvedPiiKey = null;
            PiiCategoryDefinition? matchedAiCategory = null;
            if (!string.IsNullOrWhiteSpace(aiCol.DetectedPiiCategoryKey))
            {
                if (!TryFindPiiCategory(aiCol.DetectedPiiCategoryKey, options.PiiCategories, out matchedAiCategory))
                {
                    _logger.LogWarning("AI pre-classification returned unknown PII category '{Category}' for column {Column}; falling back to deterministic classifier.", LogSanitizer.Sanitize(aiCol.DetectedPiiCategoryKey), LogSanitizer.Sanitize(det.ColumnName));
                    return deterministicProposals;
                }

                resolvedPiiKey = matchedAiCategory.Key;
            }

            var effectiveAiClass = aiCol.ProposedProtectionClass > levelClass && aiCol.ProposedProtectionClass != ProtectionClass.Confidential
                ? aiCol.ProposedProtectionClass
                : levelClass;
            var detClass = det.ProposedProtectionClass.NormalizeOrConfidential();

            if (aiLevel.Rank < det.ProposedSensitivityRank || effectiveAiClass < detClass)
            {
                _logger.LogWarning(
                    "AI pre-classification attempted to downgrade column {Column} on table {Table} from {DetKey}/{DetClass} to {AiKey}/{AiClass}; keeping deterministic floor.",
                    LogSanitizer.Sanitize(det.ColumnName),
                    sanitizedTable,
                    det.ProposedSensitivityKey,
                    detClass,
                    aiLevel.Key,
                    effectiveAiClass);
                merged.Add(det);
                continue;
            }

            var keepDetPii = !string.IsNullOrWhiteSpace(det.DetectedPiiCategoryKey) &&
                (string.IsNullOrWhiteSpace(resolvedPiiKey) || aiLevel.Rank == det.ProposedSensitivityRank && effectiveAiClass == detClass);
            var finalPiiKey = keepDetPii ? det.DetectedPiiCategoryKey : (resolvedPiiKey ?? det.DetectedPiiCategoryKey);
            var aiClearedDetMask = !string.Equals(det.ProposedMaskingRule, "NONE", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(aiCol.ProposedMaskingRule.Trim(), "NONE", StringComparison.OrdinalIgnoreCase);
            var finalMaskRule = aiClearedDetMask ? det.ProposedMaskingRule : aiCol.ProposedMaskingRule.Trim();
            var finalMaskCategory = !string.IsNullOrWhiteSpace(aiCol.ProposedMaskCategory)
                ? aiCol.ProposedMaskCategory.Trim()
                : (matchedAiCategory is not null ? ResolveMaskCategory(matchedAiCategory) : det.ProposedMaskCategory);

            merged.Add(new ColumnClassificationProposal(
                det.ColumnName,
                det.DataType,
                aiLevel.Key,
                aiLevel.Rank,
                finalPiiKey,
                finalMaskRule,
                aiCol.Confidence,
                aiCol.IsDisputed || det.IsDisputed,
                aiCol.Reasoning,
                effectiveAiClass,
                finalMaskCategory));
        }

        return merged;
    }

    private static bool TryFindExactSensitivityLevel(
        string? key,
        IReadOnlyList<SensitivityLevelDefinition> levels,
        out SensitivityLevelDefinition definition)
    {
        if (!string.IsNullOrWhiteSpace(key))
        {
            var trimmed = key.Trim();
            foreach (var l in levels)
            {
                if (string.Equals(l.Key, trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    definition = l;
                    return true;
                }
            }
        }

        definition = default!;
        return false;
    }

    private static bool TryFindPiiCategory(
        string? key,
        IReadOnlyList<PiiCategoryDefinition> categories,
        out PiiCategoryDefinition definition)
    {
        if (!string.IsNullOrWhiteSpace(key))
        {
            var trimmed = key.Trim();
            foreach (var c in categories)
            {
                if (string.Equals(c.Key, trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    definition = c;
                    return true;
                }
            }
        }

        definition = default!;
        return false;
    }

    private static SensitivityLevelDefinition FindSensitivityLevel(string key, IReadOnlyList<SensitivityLevelDefinition> levels)
    {
        foreach (var l in levels)
        {
            if (string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                return l;
            }
        }
        return levels.Count > 0 ? levels[0] : new("L2_INTERNAL", "Intern", "Default", 2);
    }

    private static SensitivityLevelDefinition FindSensitivityLevelByRank(int rank, IReadOnlyList<SensitivityLevelDefinition> levels)
    {
        foreach (var l in levels)
        {
            if (l.Rank == rank)
            {
                return l;
            }
        }
        return FindSensitivityLevel("L2_INTERNAL", levels);
    }
}
