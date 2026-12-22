namespace Autheris.Application.ConsentRequests.ProfileAssignments;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// What an access profile grants, in one place: the targets, the row scope and the write rules per table. A profile assignment approved through the request engine is turned into grants from this definition, and it reads the
/// same <see cref="AccessProfile"/> members (and the same enforced masking mode) as the read-time profile enforcement.
/// </summary>
public static class ProfileGrantDefinition
{
    /// <summary>The non-empty targets of the profile with their position (the item number) and whether they are a wildcard pattern.</summary>
    public static IReadOnlyList<(int ItemNo, string Target, bool IsPattern)> Targets(AccessProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var result = new List<(int, string, bool)>();
        var targets = profile.TargetTables ?? [];
        for (var i = 0; i < targets.Count; i++)
        {
            var raw = targets[i]?.Trim();
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            result.Add((i, raw, raw.Contains('*', StringComparison.Ordinal) || raw.Contains('?', StringComparison.Ordinal)));
        }

        return result;
    }

    public static IReadOnlyList<GrantRowScopeEntry> RowScope(AccessProfile profile) => profile.RowScope ?? [];

    /// <summary>The masking mode the profile is enforced with (an undefined value is enforced as Strict, as at read time).</summary>
    public static MaskingPolicyMode EnforcedMaskingMode(AccessProfile profile) =>
        AccessProfileAssignmentRules.EnforcedMode(profile.MaskingMode);

    /// <summary>The write rules of the profile that belong to one table; a pattern target never carries write rules.</summary>
    public static IReadOnlyList<WriteRule> WriteRules(AccessProfile profile, bool isPattern, TableIdentifier table) =>
        !isPattern && profile.WriteRules is { Count: > 0 } rules
            ? rules
                .Where(r => r.TableIdentifier.Equals(table))
                .Select(r => new WriteRule(r.Id, r.Operation, r.Columns, r.RowScope, r.RowFilter, r.MaxRowsPerStatement))
                .ToArray()
            : [];

    /// <summary>
    /// Refuses a profile whose masking mode a grant cannot carry. Strict and Unmasked are evaluated at read time against the current
    /// classifications, with their own duration limits and the rules for secret tables; column levels frozen at approval would not follow a
    /// later classification. Such a profile is assigned directly, and clear-text access is requested as an unmask grant.
    /// </summary>
    public static void EnsureGrantable(AccessProfile profile)
    {
        var mode = EnforcedMaskingMode(profile);
        if (mode != MaskingPolicyMode.Default)
        {
            throw new ConsentDecisionException(
                "VALIDATION_ERROR",
                $"The masking mode '{mode}' of the profile cannot be granted through a request. Assign the profile directly, or request an unmask grant for clear-text access.",
                422);
        }
    }
}
