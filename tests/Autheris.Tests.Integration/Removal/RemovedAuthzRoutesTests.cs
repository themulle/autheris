namespace Autheris.Tests.Integration.Removal;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

/// <summary>
/// Verifies at ASP.NET Core route-table level that removed authorization models register zero endpoints.
/// </summary>
[Trait("Category", "Security")]
public sealed class RemovedAuthzRoutesTests
{
    [Fact]
    public void RebacRoutes_AreNotMappedInEndpointRouting()
    {
        var mappedRoutes = EnumerateMappedRoutes();
        mappedRoutes.ShouldNotBeEmpty();
        mappedRoutes.ShouldNotContain(pattern => pattern.Contains("/rebac", StringComparison.OrdinalIgnoreCase));
    }

    private static List<string> EnumerateMappedRoutes()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Development
        });

        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = "Host=localhost;Port=5432;Database=autheris_unit;Username=autheris;Password=test",
            ["Gateway:OData:Enabled"] = "true",
            ["Gateway:DuckDbOlap:Enabled"] = "true",
            ["Gateway:Mcp:Enabled"] = "true",
            ["Gateway:SqlEndpoints:Enabled"] = "false",
            ["Gateway:Plugins:Directory"] = string.Empty
        });

        using var bootstrapLoggerFactory = LoggerFactory.Create(static _ => { });
        var (gatewayOptions, _) = builder.AddAutherisGateway(new GatewayCompositionOptions { BootstrapLoggerFactory = bootstrapLoggerFactory });

        using var app = builder.Build();
        app.UseGatewayPipeline(gatewayOptions);
        app.MapGatewayEndpoints(gatewayOptions);

        return ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Select(ep => ep.RoutePattern.RawText ?? string.Empty)
            .ToList();
    }
}
