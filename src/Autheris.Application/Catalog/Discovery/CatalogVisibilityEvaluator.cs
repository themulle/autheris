namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;

/// <summary>Resolved hidden-object and hidden-column visibility for an interactive or delegated caller.</summary>
public readonly record struct UserHiddenVisibility(
    CallerScope Scope, bool AllHiddenAllowed, IReadOnlySet<TableIdentifier> OwnedHiddenTables)
{
    public bool CanViewHiddenTable(TableMetadata table) => !table.Table.DiscoveryHidden || CanViewHiddenColumns(table);
    public bool CanViewHiddenColumns(TableMetadata table) => AllHiddenAllowed || OwnedHiddenTables.Contains(table.Identifier);
}

/// <summary>Shared catalog tenant-scope, hidden-object visibility, and snapshot-first table loading rules.</summary>
public interface ICatalogVisibilityEvaluator
{
    ValueTask<IReadOnlySet<TableIdentifier>> GetTenantConsentTablesAsync(
        IConsentRepository? consentRepository, CancellationToken ct = default);
    ValueTask<IReadOnlyList<TableMetadata>> FilterInScopeAsync(
        IReadOnlyList<TableMetadata> candidates, IConsentRepository? consentRepository, CancellationToken ct = default);
    ValueTask<bool> IsInScopeAsync(
        TableMetadata table, IConsentRepository? consentRepository, CancellationToken ct = default);
    ValueTask<UserHiddenVisibility> EvaluateUserHiddenVisibilityAsync(
        ClaimsPrincipal user, IReadOnlyList<TableMetadata> candidates, bool includeHiddenColumns,
        Autheris.Application.Governance.Ownership.IContainerOwnership? ownershipRepository, CancellationToken ct = default);
    Task<IReadOnlyList<TableMetadata>> LoadActiveTablesAsync(
        ITableMetadataRepository metadataRepository, ICatalogSnapshotProvider? snapshotProvider,
        string? domainFilter = null, string? schemaFilter = null, CancellationToken ct = default);
}

public sealed class CatalogVisibilityEvaluator : ICatalogVisibilityEvaluator
{
    private static readonly IReadOnlySet<TableIdentifier> EmptyTableSet = new HashSet<TableIdentifier>();
    private readonly GatewayOptions _gatewayOptions;
    private readonly TimeProvider _timeProvider;

    public CatalogVisibilityEvaluator(
        IOptions<GatewayOptions> gatewayOptions,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        _gatewayOptions = gatewayOptions.Value ?? throw new ArgumentNullException(nameof(gatewayOptions));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public ValueTask<IReadOnlySet<TableIdentifier>> GetTenantConsentTablesAsync(
        IConsentRepository? consentRepository, CancellationToken ct = default) =>
        ValueTask.FromResult(EmptyTableSet);

    public ValueTask<IReadOnlyList<TableMetadata>> FilterInScopeAsync(
        IReadOnlyList<TableMetadata> candidates, IConsentRepository? consentRepository, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        IReadOnlyList<TableMetadata> inScope = candidates.Where(t => t.Table.IsActive && DiscoveryScope.IsInScope(t)).ToList();
        return ValueTask.FromResult(inScope);
    }

    public ValueTask<bool> IsInScopeAsync(
        TableMetadata table, IConsentRepository? consentRepository, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(table);
        return ValueTask.FromResult(DiscoveryScope.IsInScope(table));
    }

    public async ValueTask<UserHiddenVisibility> EvaluateUserHiddenVisibilityAsync(
        ClaimsPrincipal user, IReadOnlyList<TableMetadata> candidates, bool includeHiddenColumns,
        Autheris.Application.Governance.Ownership.IContainerOwnership? ownershipRepository, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(candidates);
        var callerScope = CallerScopeResolver.Resolve(user);
        var allHiddenAllowed = callerScope is CallerScope.Global or CallerScope.CatalogOwner;
        if (allHiddenAllowed || candidates.Count == 0 || ownershipRepository is null || user.GetUserSid() is not { } sid)
            return new UserHiddenVisibility(callerScope, allHiddenAllowed, EmptyTableSet);

        var hiddenIds = candidates
            .Where(t => t.Table.IsActive && (t.Table.DiscoveryHidden || (includeHiddenColumns && t.Columns.Any(static c => c.DiscoveryHidden))))
            .Select(static t => t.Identifier)
            .ToList();
        if (hiddenIds.Count == 0) return new UserHiddenVisibility(callerScope, false, EmptyTableSet);

        var owned = await ownershipRepository.GetOwnedOrDelegatedTablesAsync(sid, hiddenIds, _timeProvider.GetUtcNow(), ct).ConfigureAwait(false);
        return new UserHiddenVisibility(callerScope, false, owned);
    }

    public async Task<IReadOnlyList<TableMetadata>> LoadActiveTablesAsync(
        ITableMetadataRepository metadataRepository, ICatalogSnapshotProvider? snapshotProvider,
        string? domainFilter = null, string? schemaFilter = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(metadataRepository);
        if (snapshotProvider is null) return await ReadAllTablesFallbackAsync(metadataRepository, domainFilter, schemaFilter, ct).ConfigureAwait(false);

        var snapshot = await snapshotProvider.GetSnapshotAsync(ct).ConfigureAwait(false);
        var d = string.IsNullOrWhiteSpace(domainFilter) ? null : domainFilter.Trim();
        var s = string.IsNullOrWhiteSpace(schemaFilter) ? null : schemaFilter.Trim();
        return snapshot.Tables.Where(t => t.Table.IsActive
            && (d is null || string.Equals(t.Identifier.Domain, d, StringComparison.OrdinalIgnoreCase))
            && (s is null || string.Equals(t.Identifier.Schema, s, StringComparison.OrdinalIgnoreCase))).ToList();
    }

    /// <summary>Explicit fallback used only when no <see cref="ICatalogSnapshotProvider"/> is registered in the host.</summary>
    private static Task<IReadOnlyList<TableMetadata>> ReadAllTablesFallbackAsync(
        ITableMetadataRepository metadataRepository, string? domainFilter, string? schemaFilter, CancellationToken ct)
    {
        var query = string.IsNullOrWhiteSpace(domainFilter) && string.IsNullOrWhiteSpace(schemaFilter)
            ? new CatalogTableQuery(IncludeInactive: false)
            : new CatalogTableQuery(
                DataSource: string.IsNullOrWhiteSpace(domainFilter) ? null : domainFilter.Trim(),
                Schema: string.IsNullOrWhiteSpace(schemaFilter) ? null : schemaFilter.Trim(),
                IncludeInactive: false);
        return CatalogTablePageReader.ReadAllAsync(metadataRepository, query, static t => t.Table.IsActive, ct: ct);
    }
}
