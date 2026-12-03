namespace Autheris.Application.DataSources.Connectors.CrossDomain;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>
/// DuckDB OLAP access decision. Validates the caller and delegates to the DI-configured
/// <see cref="IAccessDecisionPoint"/> using <see cref="AccessTransport.Olap"/>.
/// </summary>
public sealed class DefaultCrossDomainAccessResolver : ICrossDomainAccessResolver
{
    private readonly IAccessDecisionPoint _pdp;
    private readonly GatewayOptions _options;

    [ActivatorUtilitiesConstructor]
    public DefaultCrossDomainAccessResolver(
        IAccessDecisionPoint accessDecisionPoint,
        IOptions<GatewayOptions>? options = null)
    {
        _pdp = accessDecisionPoint ?? throw new ArgumentNullException(nameof(accessDecisionPoint));
        _options = options?.Value ?? new GatewayOptions();
    }

    public Task<TableAccessDecision> ResolveAccessAsync(
        ClaimsPrincipal principal,
        TableIdentifier table,
        TableMetadata metadata,
        TenantId? tenant,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(metadata);

        if (principal.Identity?.IsAuthenticated == true)
        {
            if (principal.GetUserSid() == null)
            {
                throw new GatewayUnauthorizedException("No valid user SID in the authentication token.");
            }
        }
        else if (!_options.IsConsentBypassed)
        {
            throw new GatewayUnauthorizedException("Authentication is required to query tables.");
        }

        var tenantId = tenant ?? principal.GetTenantId();
        var secContext = SecurityPrincipalContext.FromPrincipal(principal, tenantId);
        var request = new AccessRequest(
            secContext,
            metadata,
            AccessOperation.Read,
            AccessTransport.Olap);
        return _pdp.DecideAsync(request, ct).AsTask();
    }
}
