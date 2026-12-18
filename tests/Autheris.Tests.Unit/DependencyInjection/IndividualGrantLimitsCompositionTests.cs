namespace Autheris.Tests.Unit.DependencyInjection;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1703: the read-time clamp of individual grants is host-owned. Every grant reader of the composed gateway must hold the
/// host's <see cref="IIndividualGrantLimits"/> singleton; a DI factory that drops it would silently fall back to
/// <see cref="IndividualGrantLimits.Unbounded"/> and widen grant validity.
/// </summary>
[Trait("Category", "Security")]
public sealed class IndividualGrantLimitsCompositionTests
{
    private const int MaxDepth = 8;

    /// <summary>Readers that must be reached from the composed services (guards the walk itself against silently checking nothing).</summary>
    private static readonly string[] RequiredReaders =
    [
        "Autheris.Application.Policy.Pdp.AccessDecisionPoint",
        "Autheris.Application.Policy.TableAccessPolicy",
        "Autheris.Application.Services.ConsentResolutionService",
        "Autheris.Infrastructure.Persistence.GovernanceRepository",
        "Autheris.Application.Policy.Protection.UnmaskGrantResolver",
        "Autheris.Application.Catalog.Visibility.ContainerVisibilitySnapshotProvider",
        "Autheris.Application.Catalog.Discovery.DiscoveryService",
        "Autheris.Application.Catalog.External.ExternalCatalogReader",
        "Autheris.Application.Policy.WriteGrants.WriteGrantEvaluator",
        "Autheris.Application.Governance.Domains.GovernanceDomainService",
        "Autheris.Application.Governance.Requests.PermissionRequestEngine",
        "Autheris.Infrastructure.Persistence.PermissionRequestStore",
        "Autheris.Application.Governance.Services.DeclarativeConsentApplyService",
        "Autheris.Application.Streaming.Services.StreamRlsPolicyEnforcer",
        "Autheris.Application.Identity.GovernanceGroupDenyInspector",
        "Autheris.Application.Policy.Pdp.EffectiveAccessService",
        "Autheris.Application.Governance.Services.EffectiveAccessExplanationService",
    ];

    /// <summary>Readers this walk cannot reach, each covered elsewhere.</summary>
    private static readonly HashSet<string> NotComposedHere = new(StringComparer.Ordinal)
    {
        // created lazily by GovernanceRepository from its own limits (reached above)
        "Autheris.Infrastructure.Persistence.AccessProfileStore",
        // per-call values built from the limits of their (reached) owner
        "Autheris.Application.Policy.ConsentBatchPrefetch",
        "Autheris.Application.Sql.Services.TrinoMetadataVisibility",
        // test/dev repository, never composed by the gateway
        "Autheris.Infrastructure.Persistence.InMemoryAccessProfileRepository",
        // analytics composition (AddAutherisAnalytics) is outside this host slice; type-activated (no factory)
        "Autheris.Application.Analytics.SemanticMetricQueryService",
        // per-call value built from the limits of its (reached) owner: DiscoveryService or SemanticMetricQueryService
        "Autheris.Application.Analytics.SemanticModelAccessDecider",
    };

    [Fact]
    public async Task SEC_1703_07_EveryGrantReaderOfTheComposedHost_HoldsTheHostLimits()
    {
        var services = BuildGateway();
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var hostLimits = provider.GetRequiredService<IIndividualGrantLimits>();
        hostLimits.ShouldNotBeSameAs(IndividualGrantLimits.Unbounded);

        var readers = new Dictionary<string, List<object?>>(StringComparer.Ordinal);
        var visited = new HashSet<object>(ReferenceEqualityComparer.Instance);
        foreach (var serviceType in ResolvableServiceTypes(services))
        {
            object? instance;
            try
            {
                instance = scope.ServiceProvider.GetService(serviceType);
            }
            catch (InvalidOperationException)
            {
                // services whose dependencies this host slice does not compose are outside this walk
                continue;
            }

            Walk(instance, 0, visited, readers);
        }

        foreach (var required in RequiredReaders)
        {
            readers.ShouldContainKey(required, $"{required} was not reached from the composed services");
        }

        var unreached = ProductionGrantReaders().Where(t => !readers.ContainsKey(t) && !NotComposedHere.Contains(t)).ToList();
        unreached.ShouldBeEmpty("a new grant reader is not reached from the composed services; compose it here or list it in NotComposedHere with the reason");

        var dropped = readers
            .Where(r => r.Value.Any(v => !ReferenceEquals(v, hostLimits)))
            .Select(r => r.Key)
            .ToList();
        dropped.ShouldBeEmpty("these grant readers do not hold the host's IIndividualGrantLimits (a DI factory dropped it)");
    }

    private static IServiceCollection BuildGateway()
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Governance:IndividualGrants:RegularMaxDays"] = "30",
                ["Gateway:Governance:Grants:MaxDuration"] = "P5Y",
                ["Gateway:Governance:Grants:DefaultDuration"] = "P2W",
            })
            .Build());
        services.AddLogging();
        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql }
        };
        services.AddSingleton(Options.Create(options));
        services.AddAutherisStorage(options, env);
        services.AddAutherisProvisioning();
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);
        services.AddAutherisCatalog();
        services.AddAutherisMcp(options);
        services.AddGatewayGraphQL(options);
        services.AddSingleton<Autheris.Application.DataSources.IDataSourceTransportGate>(Autheris.Tests.Unit.TestDoubles.AllowAllTransportGate.Instance);
        return services;
    }

    private static IEnumerable<string> ProductionGrantReaders() =>
        new[] { "Autheris.Domain", "Autheris.Application", "Autheris.Infrastructure", "Autheris.GraphQL", "Autheris.Api" }
            .Select(Assembly.Load)
            .SelectMany(a => a.GetTypes())
            .Where(t => !t.IsDefined(typeof(CompilerGeneratedAttribute)) &&
                        t.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly)
                            .Any(f => f.FieldType == typeof(IIndividualGrantLimits)))
            .Select(t => t.FullName!)
            .Distinct();

    private static IEnumerable<Type> ResolvableServiceTypes(IServiceCollection services) =>
        services
            .Where(d => !d.ServiceType.IsGenericTypeDefinition && !d.IsKeyedService && IsAutheris(d.ServiceType))
            .Select(d => d.ServiceType)
            .Distinct()
            .ToList();

    private static bool IsAutheris(Type type) =>
        type.Namespace?.StartsWith("Autheris.", StringComparison.Ordinal) == true &&
        !type.Namespace.StartsWith("Autheris.Tests", StringComparison.Ordinal);

    private static void Walk(object? node, int depth, HashSet<object> visited, Dictionary<string, List<object?>> readers)
    {
        if (node is null || depth > MaxDepth || node is Type || node is Delegate || !visited.Add(node))
        {
            return;
        }

        var type = node.GetType();
        if (node is IEnumerable sequence && type.IsArray)
        {
            foreach (var item in sequence)
            {
                Walk(item, depth + 1, visited, readers);
            }

            return;
        }

        if (!IsAutheris(type) || type.IsValueType)
        {
            return;
        }

        for (var t = type; t is not null && IsAutheris(t); t = t.BaseType)
        {
            foreach (var field in t.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                if (field.FieldType == typeof(IIndividualGrantLimits))
                {
                    var owner = t.IsDefined(typeof(CompilerGeneratedAttribute)) ? type.FullName! : t.FullName!;
                    if (!readers.TryGetValue(owner, out var values))
                    {
                        readers[owner] = values = [];
                    }

                    values.Add(field.GetValue(node));
                    continue;
                }

                if (!field.FieldType.IsValueType && field.FieldType != typeof(string))
                {
                    Walk(field.GetValue(node), depth + 1, visited, readers);
                }
            }
        }
    }
}
