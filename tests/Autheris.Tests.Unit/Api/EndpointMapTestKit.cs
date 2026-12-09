namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

/// <summary>Maps endpoints into a plain route builder (no host is created) so tests can inspect them.</summary>
internal sealed class EndpointMapTestKit : IEndpointRouteBuilder
{
    private EndpointMapTestKit(IServiceProvider serviceProvider) => ServiceProvider = serviceProvider;

    public IServiceProvider ServiceProvider { get; }

    public ICollection<EndpointDataSource> DataSources { get; } = [];

    public IApplicationBuilder CreateApplicationBuilder() => new ApplicationBuilder(ServiceProvider);

    public IReadOnlyList<RouteEndpoint> Endpoints =>
        DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();

    public static EndpointMapTestKit Create(Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddRouting();
        services.AddLogging();
        services.AddAuthorization();
        configure?.Invoke(services);
        return new EndpointMapTestKit(new ServiceRecognizingProvider(services.BuildServiceProvider()));
    }

    // Handlers take concrete services; every type that is not an inferable body counts as a service here.
    private sealed class ServiceRecognizingProvider(IServiceProvider inner) : IServiceProvider, IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) =>
            serviceType.IsInterface ||
            (serviceType.IsClass && serviceType.Name.EndsWith("Service", StringComparison.Ordinal)) ||
            serviceType == typeof(TimeProvider) ||
            serviceType == typeof(Autheris.Api.Endpoints.AdminOpenApiDocumentCache) ||
            inner.GetService(serviceType) != null;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => false;
    }
}
