namespace Autheris.Application.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>Outcome of one reconcile sweep over all governance domains and data products.</summary>
public sealed record OwnerGrantSweepResult(int Containers, int Failed, int ChangedGrants);

/// <summary>
/// Converges the owner grants of whole containers (governance domains and data products) to their stored owner, through
/// <see cref="OwnerGrantSynchronizer"/>. It always compares every table of the container with the current owner, whether or not the owner
/// changed, so a call after an interrupted change finishes it. The tables of a domain are read page by page without an upper bound.
/// A product-backed table is decided by its data product and is never touched by a domain reconcile; the product reconcile owns it.
/// </summary>
public sealed class ContainerOwnerGrantReconciler
{
    /// <summary>The actor recorded for grants the periodic reconcile revokes or creates.</summary>
    public static readonly Sid SystemActor = new("system:owner-grant-reconcile");

    private const int TablePageSize = 200;

    private readonly OwnerGrantSynchronizer _grants;
    private readonly IGovernanceDomainRepository _domains;
    private readonly ITableMetadataRepository _tables;
    private readonly TableContainerResolver _containers;
    private readonly IDataProductRepository? _products;
    private readonly IAuditWriter _audit;
    private readonly ILogger<ContainerOwnerGrantReconciler> _logger;

    /// <summary>A reconciler of governance domains only (no data products exist).</summary>
    public ContainerOwnerGrantReconciler(
        OwnerGrantSynchronizer grants,
        IGovernanceDomainRepository domains,
        ITableMetadataRepository tables,
        TableContainerResolver containers,
        IAuditWriter audit,
        ILogger<ContainerOwnerGrantReconciler> logger,
        TimeProvider? timeProvider = null)
    {
        _grants = grants ?? throw new ArgumentNullException(nameof(grants));
        _domains = domains ?? throw new ArgumentNullException(nameof(domains));
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _containers = containers ?? throw new ArgumentNullException(nameof(containers));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>A reconciler of governance domains and data products.</summary>
    public ContainerOwnerGrantReconciler(
        OwnerGrantSynchronizer grants,
        IGovernanceDomainRepository domains,
        ITableMetadataRepository tables,
        TableContainerResolver containers,
        IDataProductRepository products,
        IAuditWriter audit,
        ILogger<ContainerOwnerGrantReconciler> logger,
        TimeProvider? timeProvider = null)
        : this(grants, domains, tables, containers, audit, logger, timeProvider)
    {
        _products = products ?? throw new ArgumentNullException(nameof(products));
    }

    private readonly TimeProvider _time;

    /// <summary>
    /// Converges every table assigned to <paramref name="domain"/> to <paramref name="desiredOwner"/> (null: no owner). A table that is no
    /// longer assigned to the domain, or that a data product decides, is left alone.
    /// </summary>
    /// <returns>The number of grants revoked or created.</returns>
    public Task<int> ReconcileDomainAsync(
        GovernanceDomain domain,
        Sid? desiredOwner,
        Sid actor,
        OwnerGrantCreation creation,
        string revokeReason,
        CancellationToken ct) =>
        ReconcileDomainAsync(domain, desiredOwner, actor, creation, revokeReason, 0, ct);

    private async Task<int> ReconcileDomainAsync(
        GovernanceDomain domain,
        Sid? desiredOwner,
        Sid actor,
        OwnerGrantCreation creation,
        string revokeReason,
        int attempt,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(domain);
        var description = OwnerGrantSynchronizer.BuildDomainGrantDescription(domain.Name);
        var changed = 0;
        var tableCount = 0;
        Guid? after = null;
        while (true)
        {
            var page = await _domains.ListDomainTablesPageAsync(domain.Id, after, TablePageSize, ct).ConfigureAwait(false);
            foreach (var table in page)
            {
                tableCount++;
                changed += await ConvergeDomainTableAsync(domain.Id, table.Identifier, desiredOwner, actor, description, revokeReason, creation, ct)
                    .ConfigureAwait(false);
            }

            if (page.Count < TablePageSize || page[^1].TableId == Guid.Empty)
            {
                break;
            }

            after = page[^1].TableId;
        }

        await RecordAsync("domain", domain.Id, domain.Name, desiredOwner, tableCount, changed, actor, ct).ConfigureAwait(false);

        // An owner change that committed while the tables were converged is applied once more (the domain is read again after the pass).
        var current = await _domains.GetAsync(domain.Id, ct).ConfigureAwait(false);
        if (current is not null && attempt < 2 && !OwnerGrantSynchronizer.SameOwner(EffectiveOwner(current), desiredOwner))
        {
            changed += await ReconcileDomainAsync(
                current, EffectiveOwner(current), actor, OwnerGrantCreation.Always, OwnerGrantSynchronizer.OwnershipChangedReason, attempt + 1, ct).ConfigureAwait(false);
        }

        return changed;
    }

    /// <summary>
    /// Converges the given tables, just assigned to the domain <paramref name="domainId"/>, to the owner the domain has now (it is read
    /// again, so a concurrent owner change is never applied with a stale owner).
    /// </summary>
    public async Task<int> ReconcileAssignedTablesAsync(
        Guid domainId,
        IReadOnlyList<TableMetadata> assigned,
        Sid actor,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(assigned);
        if (assigned.Count == 0)
        {
            return 0;
        }

        var domain = await _domains.GetAsync(domainId, ct).ConfigureAwait(false);
        var desired = domain is null || domain.IsSystemUnassigned ? null : domain.OwnerGroupSid;
        var description = OwnerGrantSynchronizer.BuildDomainGrantDescription(domain?.Name ?? string.Empty);
        var reason = desired is null ? OwnerGrantSynchronizer.OwnershipRemovedReason : OwnerGrantSynchronizer.OwnershipChangedReason;
        var changed = 0;
        foreach (var meta in assigned)
        {
            changed += await ConvergeDomainTableAsync(
                domainId, meta.Identifier, desired, actor, description, reason, OwnerGrantCreation.UnlessRevokedOnPurpose, ct).ConfigureAwait(false);
        }

        await RecordAsync("domain", domainId, domain?.Name ?? string.Empty, desired, assigned.Count, changed, actor, ct).ConfigureAwait(false);
        return changed;
    }

    /// <summary>Converges one data product to its stored state (a retired product keeps no owner grant).</summary>
    public async Task<int> ReconcileProductAsync(DataProduct product, Sid actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(product);
        var changed = await _grants.ReconcileProductOwnerGrantsAsync(product, actor, ct: ct).ConfigureAwait(false);
        await RecordAsync(
            "product", product.Id, $"{product.Schema}.{product.Name}",
            product.Status == DataProductStatus.Retired ? null : product.OwnerGroupSid, 1, changed, actor, ct).ConfigureAwait(false);
        return changed;
    }

    /// <summary>
    /// One sweep over all governance domains and data products. The stores find the mismatching objects with one set-based, paged query per
    /// container kind, and only those are converged, so a sweep with nothing to repair costs a small, table-count-independent number of
    /// statements. A failing object does not stop the others.
    /// </summary>
    public async Task<OwnerGrantSweepResult> ReconcileAllAsync(Sid actor, CancellationToken ct)
    {
        var containersSeen = 0;
        var failed = 0;
        var changed = 0;
        var domainCache = new Dictionary<Guid, GovernanceDomain?>();
        var perDomain = new Dictionary<Guid, (int Tables, int Changed)>();
        Guid? after = null;
        while (true)
        {
            var page = await _domains.ListOwnerGrantMismatchedTablesAsync(after, TablePageSize, ct).ConfigureAwait(false);
            foreach (var candidate in page)
            {
                containersSeen++;
                try
                {
                    // The owner is read right before the table is converged and compared again afterwards, so a transfer that commits in
                    // between is applied to this table too and never undone by a stale owner.
                    GovernanceDomain? domain;
                    var done = 0;
                    Sid? owner;
                    for (var attempt = 0; ; attempt++)
                    {
                        domain = await _domains.GetAsync(candidate.DomainId, ct).ConfigureAwait(false);
                        domainCache[candidate.DomainId] = domain;
                        owner = EffectiveOwner(domain);
                        var reason = owner is null ? OwnerGrantSynchronizer.OwnershipRemovedReason : OwnerGrantSynchronizer.OwnershipChangedReason;
                        done += await ConvergeDomainTableAsync(
                            candidate.DomainId, candidate.Identifier, owner, actor,
                            OwnerGrantSynchronizer.BuildDomainGrantDescription(domain?.Name ?? string.Empty), reason, OwnerGrantCreation.UnlessRevokedOnPurpose, ct).ConfigureAwait(false);
                        var current = await _domains.GetAsync(candidate.DomainId, ct).ConfigureAwait(false);
                        if (OwnerGrantSynchronizer.SameOwner(owner, EffectiveOwner(current)) || attempt == 2)
                        {
                            break;
                        }
                    }

                    changed += done;
                    perDomain.TryGetValue(candidate.DomainId, out var sum);
                    perDomain[candidate.DomainId] = (sum.Tables + 1, sum.Changed + done);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    failed++;
                    _logger.LogWarning("Owner grant reconcile of a domain table failed ({ExceptionType}).", ex.GetType().Name);
                }
            }

            if (page.Count < TablePageSize || page[^1].TableId == Guid.Empty)
            {
                break;
            }

            after = page[^1].TableId;
        }

        foreach (var (domainId, sum) in perDomain)
        {
            var domain = domainCache[domainId];
            await RecordAsync(
                "domain", domainId, domain?.Name ?? string.Empty, EffectiveOwner(domain),
                sum.Tables, sum.Changed, actor, ct).ConfigureAwait(false);
        }

        if (_products is not null)
        {
            Guid? afterProduct = null;
            while (true)
            {
                var page = await _products.ListOwnerGrantMismatchesAsync(afterProduct, TablePageSize, ct).ConfigureAwait(false);
                foreach (var product in page)
                {
                    containersSeen++;
                    try
                    {
                        changed += await ReconcileProductAsync(product, actor, ct).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        failed++;
                        _logger.LogWarning("Owner grant reconcile of a data product failed ({ExceptionType}).", ex.GetType().Name);
                    }
                }

                if (page.Count < TablePageSize)
                {
                    break;
                }

                afterProduct = page[^1].Id;
            }
        }

        return new OwnerGrantSweepResult(containersSeen, failed, changed);
    }

    private static Sid? EffectiveOwner(GovernanceDomain? domain) => domain is null || domain.IsSystemUnassigned ? null : domain.OwnerGroupSid;

    /// <summary>The identifiers of all tables assigned to <paramref name="domainId"/>.</summary>
    public async Task<IReadOnlyList<TableIdentifier>> ListTablesAsync(Guid domainId, CancellationToken ct)
    {
        var all = new List<TableIdentifier>();
        Guid? after = null;
        while (true)
        {
            var page = await _domains.ListDomainTablesPageAsync(domainId, after, TablePageSize, ct).ConfigureAwait(false);
            all.AddRange(page.Select(static t => t.Identifier));
            if (page.Count < TablePageSize || page[^1].TableId == Guid.Empty)
            {
                return all;
            }

            after = page[^1].TableId;
        }
    }

    /// <summary>Removes the owner grants of tables that just lost their domain; a table that has a container again is left to it.</summary>
    public async Task<int> ReconcileDetachedTablesAsync(IReadOnlyList<TableIdentifier> detached, Sid actor, string revokeReason, CancellationToken ct)
    {
        var changed = 0;
        foreach (var table in detached)
        {
            changed += await ConvergeDomainTableAsync(
                Guid.Empty, table, null, actor, string.Empty, revokeReason, OwnerGrantCreation.UnlessRevokedOnPurpose, ct).ConfigureAwait(false);
        }

        return changed;
    }

    private async Task<int> ConvergeDomainTableAsync(
        Guid domainId,
        TableIdentifier identifier,
        Sid? desiredOwner,
        Sid actor,
        string description,
        string revokeReason,
        OwnerGrantCreation creation,
        CancellationToken ct)
    {
        var meta = await _tables.GetTableMetadataAsync(identifier, ct).ConfigureAwait(false);
        if (meta is null)
        {
            return 0;
        }

        // The assignment is judged at this moment: a table that moved to another container is that container's to converge.
        var current = await _containers.ResolveAsync(meta, ct).ConfigureAwait(false);
        if (current.Container.Kind != ContainerKind.Domain || current.Container.Id != domainId)
        {
            return 0;
        }

        return await _grants.ConvergeObjectAsync(
            meta.Table.Id, meta.Identifier, desiredOwner, actor, description, revokeReason, creation, progress: null, ct).ConfigureAwait(false);
    }

    private async Task RecordAsync(string kind, Guid id, string name, Sid? owner, int objects, int changed, Sid actor, CancellationToken ct)
    {
        if (changed == 0)
        {
            return;
        }

        await _audit.RecordBestEffortAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.OwnerGrantsReconciled,
            ActorSid = actor,
            TargetTable = $"{kind}:{id:D}",
            Decision = "OK",
            DetailsJson = JsonSerializer.Serialize(new
            {
                containerKind = kind,
                containerId = id,
                containerName = name,
                ownerGroupSid = owner?.Value,
                objects,
                changedGrants = changed
            }),
            OccurredAt = _time.GetUtcNow()
        }, ct).ConfigureAwait(false);
    }
}
