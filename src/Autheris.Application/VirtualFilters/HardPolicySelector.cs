namespace Autheris.Application.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Application.Policy;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>One filter binding of a profile that applies to the object.</summary>
internal readonly record struct SelectedHardBinding(VirtualFilter Filter, FilterBinding Binding, VirtualFilterAccessProfile Profile);

/// <summary>Why the object is denied by the selection of hard row policies (the caller formats it for its outcome type).</summary>
internal sealed record HardPolicyDenial(string Code, string Detail, string? TextCode = null)
{
    /// <summary>The code that prefixes the text of a SQL-rewriter outcome (a binding that lacks catalog columns is a misconfiguration there).</summary>
    public string TextPrefix => TextCode ?? Code;
}

/// <summary>Result of <see cref="HardPolicySelector.Select"/>: a denial (callers deny and ignore the bindings) and the effective bindings (supersedes applied, sorted).</summary>
internal sealed record HardPolicySelection(
    HardPolicyDenial? Denial,
    IReadOnlyList<SelectedHardBinding> Effective,
    IReadOnlyList<ProfileExplanation> Trace)
{
    public static readonly HardPolicySelection Nothing = new(null, [], []);
}

/// <summary>
/// The one resolver of mandatory (hard) row policies: which profiles of the caller are in scope for an object, which bindings apply,
/// the uncovered policy, and <c>supersedes</c>. Predicates are then built from the effective bindings by the caller (text for the
/// SQL rewriter, typed for the policy compiler); selection and denial rules are not repeated there.
/// </summary>
internal static class HardPolicySelector
{
    public static HardPolicySelection Select(
        VirtualFilterSnapshot snapshot,
        Sid userSid,
        IReadOnlySet<Sid> groupSids,
        IReadOnlySet<Sid>? allUserSids,
        TableMetadata metadata,
        FilterObjectKinds objectKind,
        bool allowCrossSourceKeySet,
        Func<string, ObjectPattern>? getPattern = null,
        bool withTrace = false)
    {
        var table = metadata.Identifier;
        var profiles = snapshot.Profiles
            .Where(p => p.Status == FilterApprovalStatus.Active &&
                        GranteeMatcher.MatchesRestriction(p.GranteeType, p.GranteeSid, userSid, groupSids, allUserSids))
            .OrderBy(p => p.Name, StringComparer.Ordinal)
            .ToList();
        if (profiles.Count == 0)
        {
            return HardPolicySelection.Nothing;
        }

        var filtersByName = snapshot.Filters.ToDictionary(f => f.Name, StringComparer.Ordinal);
        var applying = new List<SelectedHardBinding>();
        var explained = new List<(VirtualFilterAccessProfile Profile, List<(FilterBinding Binding, string? Reason, IReadOnlyList<string> Missing)> Bindings)>();
        var trace = new List<ProfileExplanation>();
        HardPolicyDenial? denial = null;
        try
        {
            foreach (var profile in profiles)
            {
                if (!VirtualFilterBindingApplicability.MatchesProfileScope(profile.Scope, table, getPattern))
                {
                    if (withTrace)
                    {
                        trace.Add(new ProfileExplanation(profile.Name, profile.Scope, InScope: false, profile.Uncovered, []));
                    }

                    continue;
                }

                var covered = false;
                (VirtualFilter Filter, IReadOnlyList<string> Missing)? missingBinding = null;
                var bindingTrace = new List<(FilterBinding Binding, string? Reason, IReadOnlyList<string> Missing)>();
                foreach (var binding in profile.Bindings)
                {
                    if (!filtersByName.TryGetValue(binding.FilterName, out var filter))
                    {
                        return Denied(new HardPolicyDenial(
                            VirtualFilterErrorCodes.BindingMisconfigured,
                            $"The profile '{profile.Name}' binds the unknown virtual filter '{binding.FilterName}'."));
                    }

                    var check = VirtualFilterBindingApplicability.Check(filter, binding, profile, metadata, objectKind, allowCrossSourceKeySet, getPattern);
                    bindingTrace.Add((binding, check.Reason, check.MissingColumns));
                    if (check.Applies)
                    {
                        covered = true;
                        applying.Add(new SelectedHardBinding(filter, binding, profile));
                    }
                    else if (check.MissingColumns.Count > 0)
                    {
                        missingBinding ??= (filter, check.MissingColumns);
                    }
                }

                explained.Add((profile, bindingTrace));
                // A binding that matched the object but lacks columns is a misconfiguration, never "uncovered"; it denies whatever the
                // uncovered policy says, as does an object that no binding of a deny profile covers.
                if (!covered && denial is null && (profile.Uncovered == UncoveredPolicy.Deny || missingBinding is not null))
                {
                    denial = missingBinding is { } missing
                        ? new HardPolicyDenial(
                            Autheris.Application.Policy.RowScopes.RowScopeCompiler.HardPolicyUncoveredCode,
                            $"'{table}' matches filter '{missing.Filter.Name}' in profile '{profile.Name}', but lacks required column(s): {string.Join(", ", missing.Missing)} (uncovered: deny, fail-closed).",
                            VirtualFilterErrorCodes.BindingMisconfigured)
                        : new HardPolicyDenial(
                            Autheris.Application.Policy.RowScopes.RowScopeCompiler.HardPolicyUncoveredCode,
                            $"'{table}' is in the scope of the profile '{profile.Name}' but no filter of the profile covers it (uncovered: deny).");
                    if (!withTrace)
                    {
                        return Denied(denial);
                    }
                }
            }
        }
        catch (VirtualFilterBindingException ex)
        {
            return Denied(new HardPolicyDenial(ex.Code, ex.Message));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            var code = ex is RegexMatchTimeoutException ? VirtualFilterErrorCodes.PatternEvaluationFailed : VirtualFilterErrorCodes.BindingMisconfigured;
            return Denied(new HardPolicyDenial(code, $"a profile scope or binding could not be evaluated for '{table}' ({ex.Message})."));
        }

        var superseded = SupersededBy(applying);
        if (withTrace)
        {
            foreach (var (profile, bindings) in explained)
            {
                trace.Add(new ProfileExplanation(profile.Name, profile.Scope, InScope: true, profile.Uncovered, bindings.Select(b =>
                {
                    var isSuperseded = superseded.TryGetValue((profile.Name, b.Binding.FilterName, b.Binding.TargetPattern), out var by);
                    return new BindingExplanation(
                        b.Binding.FilterName,
                        b.Binding.TargetPattern ?? profile.Scope,
                        Applies: b.Reason == null && !isSuperseded,
                        b.Reason,
                        b.Missing,
                        b.Reason == null && isSuperseded ? by : null);
                }).ToList()));
            }
        }

        var effective = applying
            .Where(a => !superseded.ContainsKey((a.Profile.Name, a.Binding.FilterName, a.Binding.TargetPattern)))
            .OrderBy(a => a.Filter.Name, StringComparer.Ordinal)
            .ThenBy(a => a.Binding.TargetPattern, StringComparer.Ordinal)
            .ThenBy(a => a.Profile.Name, StringComparer.Ordinal)
            .ToList();
        return new HardPolicySelection(denial, effective, trace);

        HardPolicySelection Denied(HardPolicyDenial d) => new(d, [], trace);
    }

    /// <summary>
    /// <c>supersedes</c> is decided per (profile, binding) context: a filter only replaces another one in the same profile, or when both
    /// share identical non-null managed-by contexts.
    /// </summary>
    private static Dictionary<(string ProfileName, string FilterName, string? TargetPattern), string> SupersededBy(List<SelectedHardBinding> applying)
    {
        var map = new Dictionary<(string ProfileName, string FilterName, string? TargetPattern), string>();
        foreach (var target in applying)
        {
            foreach (var candidate in applying)
            {
                if (!candidate.Filter.Supersedes.Contains(target.Filter.Name, StringComparer.Ordinal))
                {
                    continue;
                }

                var sameContext = string.Equals(candidate.Profile.Name, target.Profile.Name, StringComparison.Ordinal) ||
                    (candidate.Filter.ManagedBy != null && target.Filter.ManagedBy != null &&
                     candidate.Filter.ManagedBy.Equals(target.Filter.ManagedBy) &&
                     candidate.Profile.ManagedBy != null && target.Profile.ManagedBy != null &&
                     candidate.Profile.ManagedBy.Equals(target.Profile.ManagedBy));
                if (sameContext)
                {
                    map.TryAdd((target.Profile.Name, target.Binding.FilterName, target.Binding.TargetPattern), candidate.Filter.Name);
                    break;
                }
            }
        }

        return map;
    }
}
