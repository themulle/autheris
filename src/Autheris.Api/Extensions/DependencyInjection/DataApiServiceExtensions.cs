namespace Autheris.Api.Extensions.DependencyInjection;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Registers the Governed REST Data API services and virtual system tables.
/// </summary>
public static class DataApiServiceExtensions
{
    public static IServiceCollection AddAutherisDataApi(this IServiceCollection services)
    {
        services.AddGatewayAnalyticsServices();
        services.AddScoped<IGovernedDataQueryService, GovernedDataQueryService>();
        services.TryAddSingleton<Autheris.Application.DataSources.Relations.ICrossSourceRowReader, Autheris.Application.DataSources.Relations.GovernedCrossSourceRowReader>();
        services.TryAddSingleton<Autheris.Application.DataSources.ISourceColumnProbe, Autheris.Application.DataSources.SourceColumnProbe>();
        services.TryAddScoped<Autheris.Application.DataSources.Relations.ICrossSourceRelationResolver, Autheris.Application.DataSources.Relations.CrossSourceRelationResolver>();
        services.TryAddSingleton<Autheris.Application.DataSources.Changes.IChangeVersionProvider, Autheris.Application.DataSources.Changes.NoChangeLogVersionProvider>();
        // The key every other cursor is derived from, so a token of one replica is valid on all of them and after a restart.
        services.AddOptions<Autheris.Application.DataSources.Changes.ChangeDetectionOptions>()
            .Configure<Microsoft.Extensions.Options.IOptions<GatewayOptions>, IHostEnvironment>(static (options, gateway, environment) =>
                options.SigningSecret = Convert.ToBase64String(Autheris.Application.Common.Paging.CursorSigningKeyResolver.DeriveSubKey(
                    Autheris.Application.Common.Paging.CursorSigningKeyResolver.Resolve(gateway.Value, environment), "autheris-change-detection-v1")));
        services.TryAddScoped<Autheris.Application.DataSources.Changes.IGovernedChangeDetectionService, Autheris.Application.DataSources.Changes.GovernedChangeDetectionService>();
        services.TryAddSingleton<IKeysetCursorEncoder, KeysetCursorEncoder>();
        services.TryAddSingleton<Autheris.Application.Common.Paging.IListCursorCodec, Autheris.Application.Common.Paging.ListCursorCodec>();
        services.AddHostedService<VirtualSystemTablesHostedService>();
        return services;
    }
}

/// <summary>
/// Registers the virtual system tables into the metadata repository on gateway host startup.
/// </summary>
public sealed class VirtualSystemTablesHostedService : IHostedService
{
    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<VirtualSystemTablesHostedService> _logger;

    public VirtualSystemTablesHostedService(
        IServiceProvider serviceProvider,
        ILogger<VirtualSystemTablesHostedService> logger)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var repository = scope.ServiceProvider.GetService<ITableMetadataRepository>();
            if (repository != null)
            {
                var writeScopeFactory = scope.ServiceProvider.GetService<Autheris.Application.Catalog.ICatalogWriteScopeFactory>();
                await VirtualSystemTables.RegisterSystemTablesAsync(repository, writeScopeFactory, cancellationToken).ConfigureAwait(false);
                _logger.LogInformation("Successfully registered virtual system tables (governance.system.*) in metadata repository.");

                var gatewayOptions = scope.ServiceProvider.GetService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>()?.Value;
                if (gatewayOptions != null)
                {
                    var healed = await Autheris.Application.Catalog.Services.CatalogLegacySourceTypeHealer.HealConfiguredSqlTablesAsync(
                        repository,
                        gatewayOptions,
                        writeScopeFactory,
                        _logger,
                        cancellationToken).ConfigureAwait(false);
                    if (healed > 0 && scope.ServiceProvider.GetService<Autheris.Application.Catalog.ICatalogSnapshotProvider>() is { } snapshotProvider)
                    {
                        await snapshotProvider.RefreshAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to register virtual system tables in metadata repository during startup.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
