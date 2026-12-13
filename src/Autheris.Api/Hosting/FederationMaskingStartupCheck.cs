namespace Autheris.Api.Hosting;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

/// <summary>
/// GHSA-xpw9-4m63-69pf: Federation masking startup check. Also refuses governed subgraph type mappings that name no valid catalog table.
/// </summary>
public sealed class FederationMaskingStartupCheck(
    IOptions<FederationOptions> options,
    IServiceProvider services) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        Validate(options.Value, services);
        return Task.CompletedTask;
    }

    public static void Validate(FederationOptions options, IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(services);

        foreach (var (typeName, mapping) in options.TypeMappings)
        {
            if (string.IsNullOrWhiteSpace(typeName) || mapping is null || !SubgraphResultAuthorizer.TryParseTable(mapping.Table, out _))
            {
                throw new InvalidOperationException(
                    $"Federation:TypeMappings entry '{typeName}' must name a catalog table as 'domain.schema.table'.");
            }
        }

        if (options.Enabled && options.TypeMappings.Count > 0 &&
            services.GetService<IServiceProviderIsService>()?.IsService(typeof(ISubgraphResultAuthorizer)) != true)
        {
            throw new InvalidOperationException("Security violation: Federation:TypeMappings is configured, but no ISubgraphResultAuthorizer is registered in the service provider.");
        }

        if (options.Enabled && options.EnableResultMasking)
        {
            var masker = services.GetService<ISubgraphResultMasker>();
            if (masker == null)
            {
                throw new InvalidOperationException("Security violation: Federation result masking is enabled (Federation:EnableResultMasking = true), but no ISubgraphResultMasker is registered in the service provider.");
            }
        }
    }

    public static void Validate(GatewayOptions options, IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(options);
        Validate(options.Federation, services);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
