namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// The last word about a column that a sync registered and nobody decided about yet (<see cref="MaskingRule.AwaitingDecision"/>): it is masked
/// for everybody but a reader with an active owner grant. Read and write decisions apply it after the grants, unmask grants, access profiles
/// and hooks, so none of them lifts it.
/// </summary>
internal static class UndecidedColumnRule
{
    internal static TableAccessDecision Mask(TableAccessDecision decision, EffectiveColumnPolicy policy)
    {
        if (!decision.IsAllowed || policy.ColumnsAwaitingDecision() is not { Count: > 0 } undecided || decision.Grants.Any(static g => g.Source == GrantSourceKind.Owner))
        {
            return decision;
        }

        var masked = undecided.Where(c => decision.GetColumnAccess(c) != ColumnAccessLevel.Deny).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var access = new Dictionary<string, ColumnAccessLevel>(decision.ColumnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var column in masked.Where(c => decision.PerCellColumns is null || decision.GetColumnAccess(c) != ColumnAccessLevel.RowDependent))
        {
            access[column] = ColumnAccessLevel.Mask;
        }

        return TableAccessPolicy.NarrowColumns(decision with { ColumnAccess = access }, masked);
    }
}
