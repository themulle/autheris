namespace Autheris.Application.ConsentRequests.ProfileAssignments;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// What an access profile grants, in one place: the targets, the row scope, the write rules per table and the column levels of the
/// masking mode. A profile assignment approved through the request engine is turned into grants from this definition, and it reads the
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
    /// The column levels that carry the masking mode of the profile on a grant. <see cref="MaskingPolicyMode.Default"/> needs none (the
    /// catalog masking applies). <see cref="MaskingPolicyMode.Unmasked"/> and <see cref="MaskingPolicyMode.Strict"/> are written per column
    /// of an exact table (Clear, or Deny for the sensitive columns of Strict). A pattern target covers tables that do not exist yet, so a
    /// non-default mode cannot be expressed for it and the assignment is refused.
    /// </summary>
    public static IReadOnlyList<ConsentColumnRule> ColumnRules(AccessProfile profile, string target, Guid consentId, TableMetadata? table)
    {
        var mode = EnforcedMaskingMode(profile);
        if (mode == MaskingPolicyMode.Default)
        {
            return [];
        }

        if (table is null)
        {
            throw new ConsentDecisionException(
                "VALIDATION_ERROR",
                $"Profile target '{target}' is a pattern; the masking mode '{mode}' of the profile can only be granted for explicit tables.",
                422);
        }

        var rules = new List<ConsentColumnRule>(table.Columns.Count);
        foreach (var column in table.Columns)
        {
            if (column.DiscoveryHidden)
            {
                continue;
            }

            var level = mode == MaskingPolicyMode.Strict && ClassificationMetadata.IsColumnSensitive(table, column)
                ? ColumnAccessLevel.Deny
                : ColumnAccessLevel.Clear;
            rules.Add(new ConsentColumnRule
            {
                Id = Guid.NewGuid(),
                ConsentId = consentId,
                TableColumnId = column.Id,
                ColumnName = column.ColumnName,
                AccessLevel = level
            });
        }

        return rules;
    }
}
