namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The one rule that turns the applicable DENY consents of a table into <see cref="ExplicitRestrictions"/>: the column rules of every
/// DENY apply to all rows, also when that DENY has row filters, and the row filters of every DENY apply in addition. The flat read,
/// the per-cell read, the classification stage and the write path all use it, with the same target match (pattern consents included).
/// </summary>
internal static class ExplicitDenyCollector
{
    /// <summary>The DENY consents of <paramref name="consents"/> that apply to the caller and the table, in a stable order.</summary>
    public static IReadOnlyList<Consent> ApplicableDenies(
        IReadOnlyList<Consent> consents,
        TableIdentifier table,
        DateTimeOffset now,
        Sid userSid,
        IReadOnlySet<Sid> groupSids,
        IReadOnlySet<string> roles,
        IReadOnlySet<Sid>? allUserSids,
        IIndividualGrantLimits limits) =>
        consents
            .Where(c => c.Effect == ConsentEffect.Deny && ConsentResolutionService.IsApplicable(c, table, now, userSid, groupSids, roles, allUserSids, limits))
            .ToList();

    /// <summary>The DENY consents that carry row filters, ordered by id (their filters apply to reads and writes).</summary>
    public static IReadOnlyList<Consent> WithRowFilters(IEnumerable<Consent> denies) =>
        denies.Where(static c => c.Effect == ConsentEffect.Deny && c.RowFilters.Count > 0).OrderBy(static c => c.Id).ToList();

    /// <summary>True when one of <paramref name="columns"/> is a column rule DENY of <paramref name="applicableDenies"/> (applies to all rows).</summary>
    public static bool DeniesAnyColumn(IReadOnlyList<Consent> applicableDenies, IReadOnlySet<string>? callerScopes, IEnumerable<string> columns)
    {
        var denied = Collect(applicableDenies, callerScopes).DeniedColumns;
        return columns.Any(denied.Contains);
    }

    /// <summary>Collects the restrictions of already applicable DENY consents; <see cref="ExplicitRestrictions.None"/> when there is none.</summary>
    public static ExplicitRestrictions Collect(IReadOnlyList<Consent> applicableDenies, IReadOnlySet<string>? callerScopes, bool denyNotEvaluable = false)
    {
        if (applicableDenies.Count == 0)
        {
            return denyNotEvaluable ? ExplicitRestrictions.None with { DenyNotEvaluable = true } : ExplicitRestrictions.None;
        }

        var denied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var masked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var consent in applicableDenies)
        {
            foreach (var rule in consent.ColumnRules)
            {
                if (!ConsentResolutionService.RuleAppliesToScopes(rule, callerScopes))
                {
                    continue;
                }

                if (rule.AccessLevel == ColumnAccessLevel.Deny)
                {
                    denied.Add(rule.ColumnName);
                }
                else if (rule.AccessLevel == ColumnAccessLevel.Mask)
                {
                    masked.Add(rule.ColumnName);
                }
            }
        }

        return ExplicitRestrictions.Create(denied, masked, WithRowFilters(applicableDenies).Select(static c => c.RowFilters), denyNotEvaluable);
    }
}
