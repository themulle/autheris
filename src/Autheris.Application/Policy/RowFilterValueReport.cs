namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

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
public sealed class RowFilterValueReport(IConsentRepository consents, ITableMetadataRepository tables, IVirtualFilterRepository policies)
{
    public const int MaxItems = 1000;

    public async Task<RowFilterValueMisfits> ReadAsync(CancellationToken ct = default)
    {
        var snapshot = await policies.LoadSnapshotAsync(ct).ConfigureAwait(false);
        var filters = snapshot.Filters.ToDictionary(static f => f.Name, StringComparer.Ordinal);
        var bindings = snapshot.Profiles.Where(static p => p.Status == FilterApprovalStatus.Active)
            .SelectMany(static p => p.Bindings.Select(b => (Profile: p, Binding: b))).Where(x => filters.ContainsKey(x.Binding.FilterName)).ToList();
        var grants = await ReadGrantsAsync(ct).ConfigureAwait(false);
        var byTable = grants.Where(static c => !c.IsPatternGrant).ToLookup(static c => c.TableIdentifier);
        var patterns = grants.Where(static c => c.IsPatternGrant)
            .Select(static c => (Grant: c, Pattern: ObjectPatternSpec.TryParse(c.ObjectPattern, out var spec, out _) ? spec : null)).Where(static x => x.Pattern is not null).ToList();

        // One page of the catalog at a time: only the grants with a row condition are held.
        var found = new HashSet<RowFilterValueMisfit>();
        string? after = null;
        do
        {
            var page = await tables.QueryTablesAsync(new CatalogTableQuery(After: after, Limit: CatalogTableQuery.MaxLimit), ct).ConfigureAwait(false);
            foreach (var table in page.Items.Where(static t => t.Table.IsActive))
            {
                foreach (var grant in byTable[table.Identifier].Concat(patterns.Where(x => x.Pattern!.Matches(table.Identifier)).Select(static x => x.Grant)))
                {
                    found.UnionWith(MisfitsOf(grant, table, filters));
                }

                found.UnionWith(bindings
                    .Where(x => GrantRowScopeValidator.MisfitColumn(x.Profile, x.Binding, filters[x.Binding.FilterName], table) is not null)
                    .Select(x => new RowFilterValueMisfit(
                        RowFilterValueSource.RowPolicy, x.Binding.FilterName, table.Identifier.ToString(), GrantRowScopeValidator.MisfitColumn(x.Profile, x.Binding, filters[x.Binding.FilterName], table)!)));
            }

            after = page.HasMore ? page.NextAfter : null;
        }
        while (after is not null && found.Count <= MaxItems);

        return new RowFilterValueMisfits([.. found.Take(MaxItems)], found.Count > MaxItems);
    }

    private async Task<List<Consent>> ReadGrantsAsync(CancellationToken ct)
    {
        var grants = new List<Consent>();
        Guid? after = null;
        do
        {
            var page = await consents.GetConsentPageAsync(
                new ConsentPageQuery(AfterId: after, PageSize: ConsentPageQuery.MaxPageSize, GrantKind: null, IncludePatternGrants: true), ct).ConfigureAwait(false);
            grants.AddRange(page.Items.Where(GrantRowScopeValidator.HasRowConditions));
            after = page.NextAfterId;
        }
        while (after is not null);

        return grants;
    }

    private static IEnumerable<RowFilterValueMisfit> MisfitsOf(Consent grant, TableMetadata table, Dictionary<string, VirtualFilter> filters) =>
        grant.RowFilters.Where(f => !ColumnTypedRowPolicies.Fits(f, table, grant.Effect == ConsentEffect.Deny)).Select(static f => (Source: RowFilterValueSource.Grant, Column: f.ColumnName))
            .Concat(GrantRowScopeValidator.MisfitColumns(grant, filters, table))
            .Select(x => new RowFilterValueMisfit(x.Source, grant.Id.ToString("D"), table.Identifier.ToString(), x.Column));
}
