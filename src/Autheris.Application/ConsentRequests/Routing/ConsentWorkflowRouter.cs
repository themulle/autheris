namespace Autheris.Application.ConsentRequests.Routing;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Deterministic workflow router resolving <c>DOMAIN -&gt; GLOBAL -&gt; Internal</c>. A route whose scope kind was removed
/// (data owner, data source) or is unknown is inert: it never matches, never auto-approves and is never a wildcard.
/// </summary>
public sealed class ConsentWorkflowRouter(
    IAuditLogRepository auditRepository,
    IConsentWorkflowAdminRepository adminRepository,
    ILogger<ConsentWorkflowRouter>? logger = null,
    TimeProvider? timeProvider = null,
    IProtectionSnapshotProvider? protectionProvider = null) : IConsentWorkflowRouter
{
    /// <summary>
    /// Route maximum when no route configures one: there is no compiled-in ceiling, so the route imposes no limit
    /// (<see cref="int.MaxValue"/> days) and <c>Gateway:Governance:Grants:MaxDuration</c> alone bounds the grant.
    /// </summary>
    public const int FallbackMaxDurationDays = int.MaxValue;
    public const int FallbackRequestTimeoutDays = 30;

    private readonly IAuditLogRepository _auditRepository = auditRepository ?? throw new ArgumentNullException(nameof(auditRepository));
    private readonly IConsentWorkflowAdminRepository _adminRepository = adminRepository ?? throw new ArgumentNullException(nameof(adminRepository));
    private readonly ILogger<ConsentWorkflowRouter>? _logger = logger;
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    public async Task<ConsentWorkflowRouteResolution> ResolveForTableAsync(
        TableIdentifier table,
        CancellationToken ct = default)
    {
        var inputs = await _adminRepository.GetRoutingInputsForTableAsync(table, ct).ConfigureAwait(false);
        return await EvaluateAsync(table, inputs.DomainRoutes, ct).ConfigureAwait(false);
    }

    public async Task<ConsentWorkflowRouteResolution> ResolveForTablesAsync(
        IReadOnlyList<TableIdentifier> tables,
        CancellationToken ct = default)
    {
        if (tables == null || tables.Count == 0)
        {
            return DefaultInternal();
        }

        var routes = await _adminRepository.ListWorkflowRoutesAsync(ct).ConfigureAwait(false);
        var domainRoute = await TryMatchDomainRouteAsync(tables, routes, ct).ConfigureAwait(false);
        if (domainRoute is not null)
        {
            return FromRoute(domainRoute);
        }

        var globalRoute = routes.FirstOrDefault(r => r.ScopeKind == WorkflowRouteScopeKind.Global);
        return globalRoute is not null ? FromRoute(globalRoute) : DefaultInternal();
    }

    private async Task<ConsentWorkflowRouteResolution> EvaluateAsync(
        TableIdentifier table,
        IReadOnlyList<ConsentWorkflowRoute> routes,
        CancellationToken ct)
    {
        var domainRoute = await TryMatchDomainRouteAsync([table], routes, ct).ConfigureAwait(false);
        if (domainRoute is not null)
        {
            return FromRoute(domainRoute);
        }

        var globalRoute = routes.FirstOrDefault(r => r.ScopeKind == WorkflowRouteScopeKind.Global);
        return globalRoute is not null ? FromRoute(globalRoute) : DefaultInternal();
    }

    /// <summary>Matches a domain route only when every entry names a table and every table resolves to the same governance domain; anything else (unknown scope kinds included) never matches.</summary>
    private async Task<ConsentWorkflowRoute?> TryMatchDomainRouteAsync(
        IReadOnlyList<TableIdentifier> tables,
        IReadOnlyList<ConsentWorkflowRoute> routes,
        CancellationToken ct)
    {
        if (protectionProvider is null || !routes.Any(r => r.ScopeKind == WorkflowRouteScopeKind.Domain))
        {
            return null;
        }

        Guid? domainId = null;
        foreach (var table in tables)
        {
            // A catalog or profile request names no table, so no domain route applies to it.
            if (string.IsNullOrWhiteSpace(table.TableName))
            {
                return null;
            }

            var protection = await protectionProvider.GetAsync(table, ct).ConfigureAwait(false);
            if (protection.Container is not { Kind: ContainerKind.Domain } container || container.Id == Guid.Empty)
            {
                return null;
            }

            if (domainId.HasValue && domainId.Value != container.Id)
            {
                return null;
            }

            domainId = container.Id;
        }

        return domainId is { } id
            ? routes.FirstOrDefault(r => r.ScopeKind == WorkflowRouteScopeKind.Domain &&
                string.Equals(r.ScopeRef, id.ToString("D"), StringComparison.OrdinalIgnoreCase))
            : null;
    }

    private static ConsentWorkflowRouteResolution FromRoute(ConsentWorkflowRoute route) =>
        new(
            route.Mode,
            route.Mode == ConsentWorkflowMode.External ? route.ExternalSystemId : null,
            route.MaxDurationDays > 0 ? route.MaxDurationDays : FallbackMaxDurationDays,
            route.RequestTimeoutDays > 0 ? route.RequestTimeoutDays : FallbackRequestTimeoutDays,
            route.RequireResolvableApprover,
            route.ScopeKind);

    private static ConsentWorkflowRouteResolution DefaultInternal() =>
        new(
            ConsentWorkflowMode.Internal,
            null,
            FallbackMaxDurationDays,
            FallbackRequestTimeoutDays,
            true,
            MatchedScopeKind: null);
}
