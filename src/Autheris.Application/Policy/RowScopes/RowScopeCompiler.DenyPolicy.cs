namespace Autheris.Application.Policy.RowScopes;

using System;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

internal static class RowScopeDenyPolicyBuilder
{
    internal static IRowPolicy? TryBuildTypedDenyRowPolicy(ConsentRowFilterRecipe? denyRecipe, DatabaseDialect dialect)
    {
        if (denyRecipe is null)
        {
            return null;
        }

        try
        {
            var target = PolicyParameterNamer.ToTargetDialect(dialect);
            var predicate = new TypedRowFilterBuilder().BuildCombined(denyRecipe.Allow, denyRecipe.Deny, default, target);
            return predicate is null ? null : new PolicyPredicateRowPolicy(predicate, target, new PolicyPredicateRenderer());
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Security.SecurityException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
