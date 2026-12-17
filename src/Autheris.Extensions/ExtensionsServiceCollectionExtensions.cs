namespace Autheris.Extensions;

using System;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

/// <summary>
/// Single entry point used by the gateway core (<c>AddGatewayInfrastructure</c>) to register the shared services that
/// outbound connectors depend on. Registration is idempotent and only depends on core services resolved lazily via DI,
/// so the call order relative to the core registrations does not matter.
/// </summary>
public static class ExtensionsServiceCollectionExtensions
{
    public static IServiceCollection AddGatewayExtensions(
        this IServiceCollection services,
        GatewayOptions gatewayOptions,
        IHostEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(gatewayOptions);

        // SEC HIGH-03 / EX-12: shared SSRF handler for all outbound HttpClients of the extensions.
        services.TryAddTransient<SsrfProtectionHandler>();

        return services;
    }
}
