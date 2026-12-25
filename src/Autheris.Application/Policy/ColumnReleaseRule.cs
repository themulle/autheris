namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The one rule that tells a deliberate release of a column from a <c>Clear</c> that was only recorded while the column was unprotected.
/// The consent resolution, the per-cell compilation, the grant comparison and the write decision all ask here.
/// </summary>
internal static class ColumnReleaseRule
{
    /// <summary>
    /// True when <paramref name="consent"/> releases <paramref name="column"/>: every <c>Clear</c> rule of the column that applies to the
    /// caller is a release. A grant without a rule for the column releases nothing.
    /// </summary>
    internal static bool Releases(Consent consent, string column, IReadOnlySet<string>? callerScopes)
    {
        var released = false;
        foreach (var rule in consent.ColumnRules)
        {
            if (rule.AccessLevel == ColumnAccessLevel.Clear
                && string.Equals(rule.ColumnName, column, StringComparison.OrdinalIgnoreCase)
                && ConsentResolutionService.RuleAppliesToScopes(rule, callerScopes))
            {
                if (!rule.IsRelease)
                {
                    return false;
                }

                released = true;
            }
        }

        return released;
    }

    /// <summary>
    /// The columns at <c>Clear</c> that no release covers, with the grouping of the column levels: one releasing grant without row filter is
    /// enough, otherwise every row filter group needs one.
    /// </summary>
    internal static IReadOnlySet<string> Unreleased(
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        IReadOnlyList<Consent> unconstrained,
        IReadOnlyList<List<Consent>> rowGroups,
        IReadOnlySet<string>? callerScopes)
    {
        bool AnyReleases(IEnumerable<Consent> grants, string column) =>
            grants.Any(c => ConsentResolutionService.ResolveConsentColumnLevel(c, column, callerScopes) == ColumnAccessLevel.Clear && Releases(c, column, callerScopes));

        return columnAccess
            .Where(kv => kv.Value == ColumnAccessLevel.Clear
                && !(unconstrained.Count > 0 ? AnyReleases(unconstrained, kv.Key) : rowGroups.Count > 0 && rowGroups.All(g => AnyReleases(g, kv.Key))))
            .Select(static kv => kv.Key)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// An active unmask grant is a deliberate release too. For the recorded columns that only a masking rule protects (no classification;
    /// classified columns are decided by the classification stage) the covered ones are no longer unreleased. A <c>DENY</c> rule is never lifted.
    /// </summary>
    internal static async ValueTask<TableAccessDecision> ReleaseUnmaskedAsync(
        TableAccessDecision decision, TableAccessQuery query, Func<CancellationToken, ValueTask<UnmaskCoverage>> coverage, CancellationToken ct)
    {
        if (decision.UnreleasedClearColumns is not { Count: > 0 } unreleased || !unreleased.Any(c => IsLiftable(query, c)))
        {
            return decision;
        }

        var covered = await coverage(ct).ConfigureAwait(false);
        return covered.IsEmpty
            ? decision
            : decision with
            {
                UnreleasedClearColumns = unreleased.Where(c => !(covered.Covers(c) && IsLiftable(query, c))).ToHashSet(StringComparer.OrdinalIgnoreCase)
            };
    }

    /// <summary>
    /// <paramref name="unreleased"/> after the classification stage: that stage leaves a classified column at <c>Clear</c> only under an active
    /// unmask grant, which releases it.
    /// </summary>
    internal static IReadOnlySet<string>? WithoutUnmaskedClassified(
        IReadOnlySet<string>? unreleased, IReadOnlyDictionary<string, ColumnAccessLevel> resolved, TableAccessQuery query) =>
        unreleased?
            .Where(c => !(resolved.TryGetValue(c, out var level) && level == ColumnAccessLevel.Clear
                && Facts(query).Classifications.TryGetValue(c, out var classes)
                && classes.Any(static row => ClassificationAccessResolver.IsMaskingClassification(row.Code))))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>The unmask coverage a per-cell compilation needs: resolved only when a recorded column is protected by a masking rule alone.</summary>
    internal static ValueTask<UnmaskCoverage> CoverageForRulesAsync(
        IReadOnlyList<Consent> allows, TableAccessQuery query, CancellationToken ct) =>
        query.Unmask is { } unmask && allows.Any(a => a.ColumnRules.Any(r => r.AccessLevel == ColumnAccessLevel.Clear && !r.IsRelease && IsLiftable(query, r.ColumnName)))
            ? unmask.GetAsync(ct)
            : ValueTask.FromResult(UnmaskCoverage.None);

    /// <summary>True when <paramref name="consent"/> names the column in clear and it stays clear: released by its rule or by an unmask grant.</summary>
    internal static bool ReleasesOrUnmasked(Consent consent, string column, IReadOnlySet<string>? callerScopes, TableAccessQuery query, UnmaskCoverage coverage) =>
        Releases(consent, column, callerScopes)
        || (coverage.Covers(column)
            && IsLiftable(query, column)
            && consent.ColumnRules.Any(r => r.AccessLevel == ColumnAccessLevel.Clear
                && string.Equals(r.ColumnName, column, StringComparison.OrdinalIgnoreCase)
                && ConsentResolutionService.RuleAppliesToScopes(r, callerScopes)));

    /// <summary>
    /// A compiled decision with one column signature for all rows. The columns it masks only because no grant releases them, and that a grant
    /// names in clear, stay recorded as unreleased instead of masked, so that an unmasked access profile can still lift them.
    /// </summary>
    internal static TableAccessDecision KeepRecorded(TableAccessDecision compiled, IReadOnlySet<string> maskedWithoutRelease, IReadOnlyList<Consent> allows)
    {
        var recorded = maskedWithoutRelease
            .Where(c => allows.Any(a => a.ColumnRules.Any(r => r.AccessLevel == ColumnAccessLevel.Clear && string.Equals(r.ColumnName, c, StringComparison.OrdinalIgnoreCase))))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var access = new Dictionary<string, ColumnAccessLevel>(compiled.ColumnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var column in recorded)
        {
            access[column] = ColumnAccessLevel.Clear;
        }

        return compiled with { ColumnAccess = access, UnreleasedClearColumns = recorded };
    }

    private static bool IsLiftable(TableAccessQuery query, string column)
    {
        var facts = Facts(query);
        return !(facts.Classifications.TryGetValue(column, out var classes) && classes.Count > 0)
            && facts.MaskingRules.TryGetValue(column, out var rule)
            && !string.Equals(rule.RuleType, "DENY", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The protection facts the decision point resolved for the query; a query without them carries them in its metadata.</summary>
    private static EffectiveColumnPolicy Facts(TableAccessQuery query) => query.ColumnPolicy ?? EffectiveColumnPolicy.Of(query.Metadata);
}
