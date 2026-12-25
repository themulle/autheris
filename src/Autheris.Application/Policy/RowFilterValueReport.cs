namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

/// <summary>What stores the value.</summary>
public enum RowFilterValueSource
{
    /// <summary>A row filter of a grant; the id is the id of the grant.</summary>
    Grant,

    /// <summary>A named row policy that a grant uses with its own parameters; the id is the id of the grant.</summary>
    GrantRowPolicy,

    /// <summary>A named row policy that a write rule of a grant uses; the id is the id of the grant.</summary>
    WriteRule,

    /// <summary>A mandatory row policy; the id is its name.</summary>
    RowPolicy
}

/// <summary>One stored value that does not fit the type of its column. The value itself is not part of the report.</summary>
public sealed record RowFilterValueMisfit(RowFilterValueSource Source, string Id, string Table, string Column);

/// <param name="Items">At most <see cref="RowFilterValueReport.MaxItems"/> entries.</param>
/// <param name="Truncated">There are more entries.</param>
public sealed record RowFilterValueMisfits(IReadOnlyList<RowFilterValueMisfit> Items, bool Truncated);

/// <summary>
/// The stored grants, write rules and mandatory row policies whose value does not fit the column it is compared with
/// (<see cref="ColumnTypedRowPolicies"/>). Each of them denies its table to the callers it applies to.
/// </summary>
public sealed class RowFilterValueReport(IConsentRepository consents, ITableMetadataRepository tables, IVirtualFilterRepository policies, IVirtualFilterPredicateBuilder predicates)
{
    public const int MaxItems = 1000;

    public async Task<RowFilterValueMisfits> ReadAsync(CancellationToken ct = default)
    {
        var catalog = await CatalogTablePageReader.ReadAllAsync(tables, new CatalogTableQuery(IncludeInactive: false), static t => t.Table.IsActive, ct: ct).ConfigureAwait(false);
        var byName = new Dictionary<TableIdentifier, TableMetadata>();
        foreach (var table in catalog)
        {
            byName.TryAdd(table.Identifier, table);
        }

        var snapshot = await policies.LoadSnapshotAsync(ct).ConfigureAwait(false);
        var filters = snapshot.Filters.ToDictionary(static f => f.Name, StringComparer.Ordinal);
        var found = new List<RowFilterValueMisfit>();

        Guid? after = null;
        do
        {
            var page = await consents.GetConsentPageAsync(
                new ConsentPageQuery(AfterId: after, PageSize: ConsentPageQuery.MaxPageSize, GrantKind: null, IncludePatternGrants: true), ct).ConfigureAwait(false);
            foreach (var consent in page.Items)
            {
                foreach (var table in Targets(consent, byName, catalog))
                {
                    found.AddRange(MisfitsOf(consent, table, filters));
                }
            }

            after = page.NextAfterId;
        }
        while (after is not null && found.Count <= MaxItems);

        found.AddRange(MandatoryMisfits(snapshot, filters, catalog));
        var items = found.Distinct().ToList();
        return new RowFilterValueMisfits([.. items.Take(MaxItems)], items.Count > MaxItems);
    }

    private static IEnumerable<TableMetadata> Targets(Consent consent, Dictionary<TableIdentifier, TableMetadata> byName, IReadOnlyList<TableMetadata> catalog)
    {
        if (consent.RowFilters.Count == 0 && consent.RowScope.Count == 0 && consent.WriteRules.All(static r => r.RowFilter is not { Count: > 0 }))
        {
            return [];
        }

        if (consent.IsPatternGrant)
        {
            return ObjectPatternSpec.TryParse(consent.ObjectPattern, out var spec, out _) ? catalog.Where(t => spec!.Matches(t.Identifier)) : [];
        }

        return byName.TryGetValue(consent.TableIdentifier, out var table) ? [table] : [];
    }

    private IEnumerable<RowFilterValueMisfit> MisfitsOf(Consent consent, TableMetadata table, Dictionary<string, VirtualFilter> filters)
    {
        var id = consent.Id.ToString("D");
        foreach (var filter in consent.RowFilters.Where(f => !ColumnTypedRowPolicies.Fits(f, table, consent.Effect == ConsentEffect.Deny)))
        {
            yield return new RowFilterValueMisfit(RowFilterValueSource.Grant, id, table.Identifier.ToString(), filter.ColumnName);
        }

        var entries = consent.RowScope.Select(static e => (Source: RowFilterValueSource.GrantRowPolicy, Entry: e))
            .Concat(consent.WriteRules.SelectMany(static r => r.RowFilter ?? []).Select(static e => (Source: RowFilterValueSource.WriteRule, Entry: e)));
        foreach (var (source, entry) in entries)
        {
            if (filters.TryGetValue(entry.PolicyName, out var filter) &&
                MisfitColumn(filter, new FilterBinding { FilterName = filter.Name, ColumnMap = entry.ColumnMap }, table, entry.Parameters) is { } column)
            {
                yield return new RowFilterValueMisfit(source, id, table.Identifier.ToString(), column);
            }
        }
    }

    private IEnumerable<RowFilterValueMisfit> MandatoryMisfits(VirtualFilterSnapshot snapshot, Dictionary<string, VirtualFilter> filters, IReadOnlyList<TableMetadata> catalog)
    {
        foreach (var profile in snapshot.Profiles.Where(static p => p.Status == FilterApprovalStatus.Active))
        {
            foreach (var binding in profile.Bindings)
            {
                // A policy with parameters is used by grants only; it is judged with their values above.
                if (!filters.TryGetValue(binding.FilterName, out var filter) || filter.Sql is null || filter.Parameters.Count > 0)
                {
                    continue;
                }

                foreach (var table in catalog.Where(t => Applies(filter, binding, profile, t)))
                {
                    if (MisfitColumn(filter, binding, table, null) is { } column)
                    {
                        yield return new RowFilterValueMisfit(RowFilterValueSource.RowPolicy, filter.Name, table.Identifier.ToString(), column);
                    }
                }
            }
        }
    }

    private static bool Applies(VirtualFilter filter, FilterBinding binding, VirtualFilterAccessProfile profile, TableMetadata table)
    {
        try
        {
            return VirtualFilterBindingApplicability.MatchesProfileScope(profile.Scope, table.Identifier) &&
                   VirtualFilterBindingApplicability.Check(filter, binding, profile, table, FilterObjectKinds.Relation, allowCrossSourceKeySet: true).Applies;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException or System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            return false; // a binding that cannot be evaluated has its own error
        }
    }

    /// <summary>The first column of the table whose value does not fit; null when all fit, and for a policy that does not compile (that has its own error).</summary>
    private string? MisfitColumn(VirtualFilter filter, FilterBinding binding, TableMetadata table, IReadOnlyDictionary<string, JsonElement>? parameters)
    {
        PolicyPredicate? predicate;
        try
        {
            predicate = predicates is StructuredFilterSqlBuilder builder
                ? builder.BuildTyped(filter, binding, table, table.Dialect, SqlFilterCompiler.DefaultTypedParameterPrefix, parameters)
                : predicates.BuildTyped(filter, binding, table, table.Dialect, SqlFilterCompiler.DefaultTypedParameterPrefix);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException or System.Security.SecurityException)
        {
            return null;
        }

        return predicate is null ? null : ColumnTypedRowPolicies.MisfitColumn(predicate, table);
    }
}
