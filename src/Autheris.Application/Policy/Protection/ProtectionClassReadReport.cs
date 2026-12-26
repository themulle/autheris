namespace Autheris.Application.Policy.Protection;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Services;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;

/// <summary>Reads of one series (<see cref="ProtectionClassReads"/>) on one table since the first day of the report.</summary>
public sealed record ClassReadCount(string TableId, string GrantId, long Reads, DateOnly LastDay);

public interface IClassReadStore
{
    /// <summary>The counts per table and series of at most 500 stored table ids (compared without case).</summary>
    Task<IReadOnlyList<ClassReadCount>> GetByTableAsync(IReadOnlyCollection<string> tableIds, DateOnly fromUtc, CancellationToken ct = default);

    /// <summary>The first day of any class read in the store; null when there is none.</summary>
    Task<DateOnly?> GetFirstDayAsync(CancellationToken ct = default);

    /// <summary>The counts per series over all tables; <see cref="ClassReadCount.TableId"/> is empty.</summary>
    Task<IReadOnlyList<ClassReadCount>> GetTotalsAsync(DateOnly fromUtc, CancellationToken ct = default);
}

/// <summary>Why a grant to the employee groups would not reach everybody who reads the table by its class.</summary>
public enum ClassReadOpenPoint { NoEmployeeGroup, HiddenTable, NoContainer, OtherCallers }

/// <summary>One kind of caller that reads by the class. Callers are never named; the audit entries of the reads name them.</summary>
public sealed record ClassReadReader(string Caller, IReadOnlyList<string> Channels, long Reads, DateOnly LastRead);

/// <summary>
/// One table that its class opens. <paramref name="EmployeeGrantCoversCallersSeen"/> speaks only of the callers counted in the period: it is no
/// proof that nobody else reads the table.
/// </summary>
public sealed record ClassReadTable(
    string Table, string Class, string ContainerKind, Guid? ContainerId, string? ContainerName, string? OwnerGroup, bool Hidden,
    bool EmployeeGrantCoversCallersSeen, IReadOnlyList<string> OpenPoints, IReadOnlyList<ClassReadReader> Readers);

/// <summary>Who counts as an employee: numbers only.</summary>
public sealed record ClassReadAudience(int EmployeeGroups, int TrustedTenants, int TrustedApplications);

/// <param name="Complete">False when tables are left out because this caller may not see them.</param>
public sealed record ClassReadReportPage(IReadOnlyList<ClassReadTable> Items, string? NextCursor, DateOnly From, bool Complete, ClassReadAudience Audience)
    : Page<ClassReadTable>(Items, NextCursor)
{
    /// <summary>The first day with stored counts: null before the first count, never older than the retention of the usage accounting.</summary>
    public DateOnly? CountsSince { get; init; }

    /// <summary>What the class opens and the counts leave out (<see cref="ProtectionClassReadReport.NotCounted"/>).</summary>
    public IReadOnlyList<string> NotCounted { get; init; } = ProtectionClassReadReport.NotCounted;

    /// <summary>All class reads by kind of caller, also on tables that are gone; only on the first page of a complete report.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ClassReadReader>? Totals { get; init; }

    /// <summary>Reads counted without their table because a replica held too many series; next to <see cref="Totals"/>.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ReadsWithoutTable { get; init; }
}

/// <summary>
/// The tables that their protection class opens (<c>PUBLIC</c> or <c>INTERNAL</c>), who reads them by the class, and what a grant to the employee
/// groups would not cover. One page reads one page of the catalog. The database sums the counts for the tables of the page, but it has to read
/// all class reads of the period for that, so a long period costs more. A data product adds a lookup unless its protection is cached. An
/// administrator view sees every table; everybody else sees the tables the catalog shows, without hidden ones.
/// </summary>
public sealed class ProtectionClassReadReport(
    ITableMetadataRepository tables,
    ICatalogVisibilityService visibility,
    IProtectionSnapshotProvider protections,
    IGovernanceDomainRepository domains,
    IAccessPolicySettingsProvider accessPolicy,
    IClassReadStore reads,
    IOptions<UsageAccountingOptions> usage,
    TimeProvider time)
{
    public const int DefaultDays = 30;
    public const int MaxDays = 366;

    /// <summary>What opens by the class and is not counted: values in the column statistics of the catalog.</summary>
    public static readonly IReadOnlyList<string> NotCounted = ["CATALOG_STATISTICS"];

    /// <param name="after">The inner cursor of the previous page (<see cref="CatalogTableCursor"/>).</param>
    /// <remarks>A page can hold fewer tables than <paramref name="limit"/>, even none: tables that the class does not open are skipped.</remarks>
    public async Task<ClassReadReportPage> ReadAsync(CatalogCaller caller, int days, string? after, int limit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        var today = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime);
        var from = today.AddDays(1 - days);
        var stored = today.AddDays(-usage.Value.RetentionDays);
        var first = await reads.GetFirstDayAsync(ct).ConfigureAwait(false);
        var policy = (await accessPolicy.GetEffectiveAsync(ct).ConfigureAwait(false)).Internal;
        var audience = new ClassReadAudience(policy.EmployeeGroupSids.Count, policy.TrustedIssuerTenantIds.Count, policy.TrustedServicePrincipalClientIds.Count);

        var complete = CallerScopeResolver.IsAdminView(CallerScopeResolver.Resolve(caller.Principal));
        var page = complete
            ? await tables.QueryTablesAsync(new CatalogTableQuery(After: after, Limit: limit), ct).ConfigureAwait(false)
            : await VisiblePageAsync(caller, after, limit, ct).ConfigureAwait(false);
        var open = await OpenByClassAsync(CatalogVisibility.DropForeignVirtualTables(page.Items), ct).ConfigureAwait(false);
        var counts = open.Count == 0 ? [] : await reads.GetByTableAsync([.. open.Select(static t => StoredId(t.Table))], from, ct).ConfigureAwait(false);
        var byTable = counts.ToLookup(static c => c.TableId, StringComparer.OrdinalIgnoreCase);
        var names = await DomainNamesAsync(open.Select(static t => t.Protection.Container), ct).ConfigureAwait(false);
        var items = open.Select(t => Describe(t.Table, t.Class, t.Protection, audience, names, ReadersOf(byTable[StoredId(t.Table)]))).ToList();
        var report = new ClassReadReportPage(items, page.NextAfter, from, complete, audience)
        {
            CountsSince = first < stored ? stored : first
        };

        // The totals name no table, but they would tell a caller with a partial view that there are reads it cannot see.
        return !complete || after is not null ? report : report with
        {
            Totals = ReadersOf(await reads.GetTotalsAsync(from, ct).ConfigureAwait(false)),
            ReadsWithoutTable = (await reads.GetByTableAsync([UsageAggregator.OtherTable], from, ct).ConfigureAwait(false)).Sum(static c => c.Reads)
        };
    }

    private async Task<Dictionary<Guid, string>> DomainNamesAsync(IEnumerable<ContainerRef> containers, CancellationToken ct)
    {
        var wanted = containers.Where(static c => c.Kind == ContainerKind.Domain && c.Id != Guid.Empty).Select(static c => c.Id).ToHashSet();
        var listed = wanted.Count == 0 ? [] : await domains.ListAsync(IGovernanceDomainRepository.MaxPageSize, ct: ct).ConfigureAwait(false);
        var names = listed.ToDictionary(static d => d.Id, static d => d.Name);
        foreach (var id in wanted.Where(id => !names.ContainsKey(id)))
        {
            if (await domains.GetAsync(id, ct).ConfigureAwait(false) is { } domain)
            {
                names[id] = domain.Name;
            }
        }

        return names;
    }

    private async Task<CatalogTablePage> VisiblePageAsync(CatalogCaller caller, string? after, int limit, CancellationToken ct)
    {
        var visible = await visibility.GetVisibleAsync(caller, ct: ct).ConfigureAwait(false);
        TableIdentifier? last = after is null ? null : CatalogTableCursor.DecodeOrThrow(after);
        var rows = visible.Tables
            .Where(t => !t.Table.DiscoveryHidden && (last is not { } id || CatalogTableCursor.Compare(t.Identifier, id) > 0))
            .OrderBy(static t => t.Identifier, Comparer<TableIdentifier>.Create(CatalogTableCursor.Compare))
            .Take(limit + 1)
            .ToList();
        return rows.Count > limit ? new(rows[..limit], CatalogTableCursor.Encode(rows[limit - 1].Identifier)) : new(rows, null);
    }

    private async Task<List<(TableMetadata Table, ProtectionClass Class, EffectiveProtection Protection)>> OpenByClassAsync(IReadOnlyList<TableMetadata> page, CancellationToken ct)
    {
        var resolved = await protections.ResolveManyAsync(page, ct).ConfigureAwait(false);
        var open = new List<(TableMetadata, ProtectionClass, EffectiveProtection)>();
        foreach (var table in page)
        {
            var protection = resolved.GetValueOrDefault(table.Identifier) ?? await protections.GetAsync(table.Identifier, ct).ConfigureAwait(false);
            var tableClass = TableAccessPolicy.RollupEffectiveTableClass(protection);
            if (!tableClass.IsStricterThan(ProtectionClass.Internal))
            {
                open.Add((table, tableClass, protection));
            }
        }

        return open;
    }

    private static ClassReadTable Describe(
        TableMetadata table, ProtectionClass tableClass, EffectiveProtection protection, ClassReadAudience audience, Dictionary<Guid, string> names, List<ClassReadReader> readers)
    {
        var container = protection.Container;
        var assigned = container.Id != Guid.Empty;
        string[] openPoints =
        [
            .. new (bool Applies, ClassReadOpenPoint Point)[]
            {
                (audience.EmployeeGroups == 0, ClassReadOpenPoint.NoEmployeeGroup),
                (table.Table.DiscoveryHidden, ClassReadOpenPoint.HiddenTable),
                (!assigned, ClassReadOpenPoint.NoContainer),
                (readers.Any(static r => r.Caller != ProtectionClassReads.NameOf(ClassReadCaller.EmployeeGroup)), ClassReadOpenPoint.OtherCallers)
            }.Where(static p => p.Applies).Select(static p => p.Point.ToWire())
        ];
        return new ClassReadTable(
            table.Identifier.ToString(), tableClass.ToCanonicalName(), container.Kind.ToWire(), assigned ? container.Id : null, names.GetValueOrDefault(container.Id),
            protection.OwnerGroupSid, table.Table.DiscoveryHidden, openPoints.Length == 0, openPoints, readers);
    }

    private static List<ClassReadReader> ReadersOf(IEnumerable<ClassReadCount> counts) =>
        [.. from count in counts
            let known = ProtectionClassReads.TryGetSeries(count.GrantId, out var series) ? series : (ClassReadSeries?)null
            where known is not null
            group (count.Reads, count.LastDay, known.Value.Channel) by known.Value.Caller into kind
            orderby kind.Key
            select new ClassReadReader(
                ProtectionClassReads.NameOf(kind.Key), [.. kind.Select(static c => c.Channel).Distinct().Order(StringComparer.Ordinal)],
                kind.Sum(static c => c.Reads), kind.Max(static c => c.LastDay))];

    private static string StoredId(TableMetadata table) => UsageAttribution.BoundIdentifier(table.Identifier.ToString());
}
