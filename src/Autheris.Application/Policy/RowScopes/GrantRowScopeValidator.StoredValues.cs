namespace Autheris.Application.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

/// <summary>Judges the values of named row policies like a decision does (<see cref="ColumnTypedRowPolicies"/>), when an entry is saved and for stored ones.</summary>
public static partial class GrantRowScopeValidator
{
    private static readonly StructuredFilterSqlBuilder Predicates = new();

    /// <summary>True for a grant with a row filter, a row scope or a write rule with a row filter.</summary>
    internal static bool HasRowConditions(Consent consent) =>
        consent.RowFilters.Count > 0 || consent.RowScope.Count > 0 || consent.WriteRules.Any(static r => r.RowFilter is { Count: > 0 });

    /// <summary>The columns of <paramref name="table"/> that the row policies of <paramref name="consent"/> compare with a value that does not fit.</summary>
    internal static IEnumerable<(RowFilterValueSource Source, string Column)> MisfitColumns(Consent consent, IReadOnlyDictionary<string, VirtualFilter> policies, TableMetadata table) =>
        consent.RowScope.Select(static e => (Source: RowFilterValueSource.GrantRowPolicy, Entry: e))
            .Concat(consent.WriteRules.SelectMany(static r => r.RowFilter ?? []).Select(static e => (Source: RowFilterValueSource.WriteRule, Entry: e)))
            .Select(x => (x.Source, Column: policies.TryGetValue(x.Entry.PolicyName, out var policy) ? MisfitColumn(x.Entry, policy, table) : null))
            .Where(static x => x.Column is not null)
            .Select(static x => (x.Source, x.Column!));

    /// <summary>The same for a mandatory row policy that applies to <paramref name="table"/>. A policy with parameters is used by grants only.</summary>
    internal static string? MisfitColumn(VirtualFilterAccessProfile profile, FilterBinding binding, VirtualFilter policy, TableMetadata table) =>
        policy.Parameters.Count == 0 && Applies(profile, binding, policy, table) ? MisfitColumn(policy, binding, table, null) : null;

    private static string? MisfitColumn(GrantRowScopeEntry entry, VirtualFilter policy, TableMetadata table) =>
        MisfitColumn(policy, new FilterBinding { FilterName = policy.Name, ColumnMap = entry.ColumnMap }, table, entry.Parameters);

    /// <summary>
    /// The first column whose value does not fit. Only a policy written in SQL compares a column of the protected table with a value; one that does
    /// not compile has its own error.
    /// </summary>
    private static string? MisfitColumn(VirtualFilter policy, FilterBinding binding, TableMetadata table, IReadOnlyDictionary<string, JsonElement>? parameters)
    {
        if (policy.Sql is null || policy.EvaluationMode == RowPolicyEvaluationMode.KeySet)
        {
            return null;
        }

        PolicyPredicate? predicate;
        try
        {
            predicate = Predicates.BuildTyped(policy, binding, table, table.Dialect, SqlFilterCompiler.DefaultTypedParameterPrefix, parameters);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException or System.Security.SecurityException)
        {
            return null;
        }

        return predicate is null ? null : ColumnTypedRowPolicies.MisfitColumn(predicate, table);
    }

    private static bool Applies(VirtualFilterAccessProfile profile, FilterBinding binding, VirtualFilter policy, TableMetadata table)
    {
        try
        {
            return VirtualFilterBindingApplicability.MatchesProfileScope(profile.Scope, table.Identifier) &&
                   VirtualFilterBindingApplicability.Check(policy, binding, profile, table, FilterObjectKinds.Relation, allowCrossSourceKeySet: true).Applies;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException or RegexMatchTimeoutException)
        {
            return false; // a binding that cannot be evaluated has its own error
        }
    }
}
