namespace Autheris.Tests.Unit.DependencyInjection;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Every section of <see cref="GatewayConfigurationSchema.SideBound"/> is accepted by the unknown-key guard, so an operator may set it.
/// It must also be bound: either a property of <see cref="GatewayOptions"/> at the same path, or an options registration of the
/// composed host. A section that is only listed in the schema silently ignores every configured value.
/// </summary>
public sealed class SideBoundSectionsBindingTests
{
    /// <summary>Sections read by a dedicated bind outside the options system, each with the reason.</summary>
    private static readonly Dictionary<Type, string> BoundOutsideOptions = new()
    {
        [typeof(Autheris.Application.Governance.Grants.Records.GrantRecordSigningSettings)] =
            "bound directly from configuration by the grant record key startup check",
        [typeof(Autheris.Domain.Options.TableCache.TableCacheOptions)] =
            "bound only when the table cache is enabled (the registration is opt-in)",
        [typeof(CustomQueryPollerOptions)] =
            "bound by AddCustomQueryPoller, which no host composition calls"
    };

    [Fact]
    public void EverySideBoundSection_IsBound()
    {
        var environment = Substitute.For<IHostEnvironment>();
        environment.EnvironmentName.Returns(Environments.Development);
        environment.ContentRootPath.Returns(System.IO.Path.GetTempPath());
        var configuration = new ConfigurationManager();
        configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql,
        });
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddAutherisGateway(configuration, environment);

        var configured = services
            .Select(d => d.ServiceType)
            .Where(t => t.IsGenericType && t.GetGenericTypeDefinition() == typeof(IConfigureOptions<>))
            .Select(t => t.GetGenericArguments()[0])
            .ToHashSet();

        var unbound = GatewayConfigurationSchema.SideBound
            .Where(s => !configured.Contains(s.Type) && !IsRootProperty(s.Path, s.Type) && !BoundOutsideOptions.ContainsKey(s.Type))
            .Select(s => $"{s.Path} ({s.Type.Name})")
            .ToList();

        unbound.ShouldBeEmpty($"Side-bound sections without a binding: {string.Join(", ", unbound)}");
    }

    private static bool IsRootProperty(string path, Type type)
    {
        var segments = path.Split(':').Skip(1).ToArray();
        var current = typeof(GatewayOptions);
        foreach (var segment in segments)
        {
            var property = current.GetProperty(segment, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property is null)
            {
                return false;
            }

            current = property.PropertyType;
        }

        return current == type;
    }
}
