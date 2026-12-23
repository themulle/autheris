using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Common.Interfaces;

/// <summary>A table explicitly assigned to a governance domain.</summary>
public sealed record DomainTableRef(Guid TableId, TableIdentifier Identifier);

/// <summary>A domain table whose owner grants disagree with the stored owner of its domain.</summary>
public sealed record OwnerGrantCandidate(Guid TableId, TableIdentifier Identifier, Guid DomainId);

public enum GovernanceDomainWriteStatus { Created = 0, Updated = 1, Conflict = 2, NotFound = 3 }

public sealed record GovernanceDomainUpsertResult(GovernanceDomainWriteStatus Status, GovernanceDomain? Domain = null)
{
    public bool Succeeded => Status is GovernanceDomainWriteStatus.Created or GovernanceDomainWriteStatus.Updated;
}

/// <summary>Persistence for governance domains, domain table assignments, and object protection metadata.</summary>
public interface IGovernanceDomainRepository
{
    public const int MaxPageSize = 500;
    public const int MaxBatchAssignCount = 1000;

    Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default);
    Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default);
    Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default);
    Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default);
    Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default);
    Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default);
    Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default);
    Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default);

    /// <summary>
    /// True when an object protection row names <paramref name="category"/> as its mask category. A store without the check throws, so
    /// the caller refuses (fail closed).
    /// </summary>
    Task<bool> IsMaskCategoryReferencedAsync(string category, CancellationToken ct = default) =>
        throw new NotSupportedException("The mask category reference check is not available.");

    /// <summary>
    /// <see cref="GetProtectionAsync"/> for several tables (every requested id is present in the result). Implementations
    /// read set-based; the default reads table by table.
    /// </summary>
    async Task<IReadOnlyDictionary<Guid, (ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)>> GetProtectionBatchAsync(
        IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tableIds);
        var result = new Dictionary<Guid, (ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)>(tableIds.Count);
        foreach (var id in tableIds)
        {
            result[id] = await GetProtectionAsync(id, ct).ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>
    /// <see cref="GetContainerForTableAsync"/> for several tables (every requested id is present in the result). Implementations
    /// read set-based; the default reads table by table.
    /// </summary>
    async Task<IReadOnlyDictionary<Guid, ContainerDefaults>> GetContainersForTablesAsync(
        IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tableIds);
        var result = new Dictionary<Guid, ContainerDefaults>(tableIds.Count);
        foreach (var id in tableIds)
        {
            result[id] = await GetContainerForTableAsync(id, ct).ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>Table ids explicitly assigned to <paramref name="domainId"/>, ordered by id and bounded by <paramref name="limit"/> (clamped to <see cref="MaxPageSize"/> * 10).</summary>
    Task<IReadOnlyList<Guid>> ListDomainTableIdsAsync(Guid domainId, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Guid>>([]);

    /// <summary>
    /// One page of the tables explicitly assigned to <paramref name="domainId"/>, ordered by table id and starting after <paramref name="afterTableId"/>
    /// (null: the first page); a page shorter than <paramref name="limit"/> is the last. A store without keyset paging answers everything in
    /// the first page with empty table ids.
    /// </summary>
    async Task<IReadOnlyList<DomainTableRef>> ListDomainTablesPageAsync(Guid domainId, Guid? afterTableId, int limit, CancellationToken ct = default)
    {
        if (afterTableId is not null)
        {
            return [];
        }

        var tables = await ListDomainTablesAsync(domainId, limit, ct).ConfigureAwait(false);
        return tables.Select(static t => new DomainTableRef(Guid.Empty, t)).ToList();
    }

    /// <summary>
    /// One page, ordered by table id after <paramref name="afterTableId"/>, of the domain tables whose active owner grants differ from the
    /// stored owner of their domain, or lack it; data product tables are left out, and an owner grant that was revoked on purpose counts as
    /// present. A store without the set-based query returns every table of every domain (the caller converges each one anyway).
    /// </summary>
    async Task<IReadOnlyList<OwnerGrantCandidate>> ListOwnerGrantMismatchedTablesAsync(Guid? afterTableId, int limit, CancellationToken ct = default)
    {
        var found = new List<OwnerGrantCandidate>();
        if (afterTableId is not null)
        {
            return found;
        }

        for (var offset = 0; ; offset += MaxPageSize)
        {
            var domains = await ListAsync(MaxPageSize, offset, ct).ConfigureAwait(false);
            foreach (var domain in domains)
            {
                Guid? after = null;
                while (true)
                {
                    var page = await ListDomainTablesPageAsync(domain.Id, after, MaxPageSize, ct).ConfigureAwait(false);
                    found.AddRange(page.Select(t => new OwnerGrantCandidate(t.TableId, t.Identifier, domain.Id)));
                    if (page.Count < MaxPageSize || page[^1].TableId == Guid.Empty)
                    {
                        break;
                    }

                    after = page[^1].TableId;
                }
            }

            if (domains.Count < MaxPageSize)
            {
                return found;
            }
        }
    }

    /// <summary>Identifiers of the tables explicitly assigned to <paramref name="domainId"/>, ordered by table id and bounded like <see cref="ListDomainTableIdsAsync"/>.</summary>
    Task<IReadOnlyList<TableIdentifier>> ListDomainTablesAsync(Guid domainId, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<TableIdentifier>>([]);
}

/// <summary>
/// Optional transaction coordinator for governance domain stores, allowing multi-step protection writes and required WORM audit
/// calls to commit or roll back together atomically.
/// </summary>
public interface IAtomicGovernanceDomainRepository
{
    Task ExecuteInTransactionAsync(Func<CancellationToken, Task> action, CancellationToken ct = default);
}
