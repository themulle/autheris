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
    /// An active unmask grant is a deliberate release too. Every column in clear that only a masking rule protects (no classification;
    /// classified columns are decided by the classification stage) becomes an explicit <c>Clear</c> where the grant covers it, whether a data
    /// grant names the column or not. A <c>DENY</c> rule and a column level below <c>Clear</c> are never lifted.
    /// </summary>
    internal static async ValueTask<TableAccessDecision> ReleaseUnmaskedAsync(
        TableAccessDecision decision, TableAccessQuery query, Func<CancellationToken, ValueTask<UnmaskCoverage>> coverage, CancellationToken ct)
    {
        var protectedOnly = Facts(query).MaskingRules.Keys
            .Where(c => IsLiftable(query, c) && decision.GetColumnAccess(c) == ColumnAccessLevel.Clear && !decision.HasExplicitClear(c))
            .ToList();
        if (protectedOnly.Count == 0)
        {
            return decision;
        }

        var covered = await coverage(ct).ConfigureAwait(false);
        var released = protectedOnly.Where(covered.Covers).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (released.Count == 0)
        {
            return decision;
        }

        var access = new Dictionary<string, ColumnAccessLevel>(decision.ColumnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var column in released)
        {
            access[column] = ColumnAccessLevel.Clear;
        }

        return decision with
        {
            ColumnAccess = access,
            UnreleasedClearColumns = decision.UnreleasedClearColumns?.Where(c => !released.Contains(c)).ToHashSet(StringComparer.OrdinalIgnoreCase)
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

    /// <summary>The unmask coverage a per-cell compilation needs: resolved only when a column is protected by a masking rule alone.</summary>
    internal static ValueTask<UnmaskCoverage> CoverageForRulesAsync(TableAccessQuery query, CancellationToken ct) =>
        query.Unmask is { } unmask && Facts(query).MaskingRules.Keys.Any(c => IsLiftable(query, c))
            ? unmask.GetAsync(ct)
            : ValueTask.FromResult(UnmaskCoverage.None);

    /// <summary>True when a column that <paramref name="consent"/> gives in clear stays clear: released by its rule or by an unmask grant.</summary>
    internal static bool ReleasesOrUnmasked(Consent consent, string column, IReadOnlySet<string>? callerScopes, TableAccessQuery query, UnmaskCoverage coverage) =>
        Releases(consent, column, callerScopes) || (coverage.Covers(column) && IsLiftable(query, column));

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
