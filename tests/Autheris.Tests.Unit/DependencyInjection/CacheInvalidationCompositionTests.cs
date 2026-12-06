namespace Autheris.Tests.Unit.DependencyInjection;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Identity.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Cache;
using Autheris.Tests.Common;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1553: one invalidation path per cache in the composition root. The consent decision cache has its own memory cache and is
/// driven once per governance event; the role resolver cache reacts to identity events only.
/// </summary>
[Trait("Category", "Security")]
public sealed class CacheInvalidationCompositionTests
{
    private static readonly string Tenant = "tenant-a";

    private static ServiceProvider Build() => Services().BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });

    private static ServiceCollection Services()
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql }
        };
        services.AddSingleton(Options.Create(options));
        services.AddAutherisStorage(options, env);
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        return services;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernanceEvent_ReachesConsentCacheAndInvalidationLog_ThroughTheComposedHostedService()
    {
        // The consent cache has no subscription of its own and no longer bumps table epochs: without this hosted service a governance
        // change would neither drop it nor reach the caches stamped with the table invalidation log.
        var services = Services();
        services.Count(d => d.ServiceType == typeof(IHostedService) && d.ImplementationType == typeof(GovernanceCacheInvalidationHostedService))
            .ShouldBe(1);

        // No governance database in this test: a fixed catalog version stands in for the database-backed provider.
        services.AddSingleton<ICatalogVersionProvider>(new FixedCatalogVersionProvider(new CatalogVersion(1, 1)));

        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var hosted = ActivatorUtilities.CreateInstance<GovernanceCacheInvalidationHostedService>(provider);
        await hosted.StartAsync(CancellationToken.None);
        var consent = provider.GetRequiredService<ConsentCacheService>();
        var tenant = new TenantId(Tenant);
        var user = new Sid("S-1-5-21-1553-2-2-1001");
        var table = new TableIdentifier("prod", "sales", "orders");
        var allow = TableAccessDecision.Allowed(
            table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        var epochs = provider.GetRequiredService<Autheris.Application.Common.Interfaces.IEpochValidationService>();

        await consent.SetCachedDecisionAsync(tenant, user, table, allow, TimeSpan.FromMinutes(10));
        (await consent.GetCachedDecisionAsync(tenant, user, table)).ShouldNotBeNull();
        var generation = epochs.InvalidationGeneration.ShouldNotBeNull();

        await provider.GetRequiredService<IGovernanceChangeNotifier>().NotifyAsync(new GovernanceChangeEvent(Tenant, 7, null, DateTimeOffset.UtcNow));
        (await consent.GetCachedDecisionAsync(tenant, user, table)).ShouldBeNull();
        // No table epoch moved, yet the caches stamped with the invalidation log (result cache, materializations, access views)
        // must not reuse anything from before the tenant-wide change.
        epochs.GetInvalidatedSince(generation).ShouldBeNull();

        await hosted.StopAsync(CancellationToken.None);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConsentCache_HasItsOwnMemoryCache_AndIsAGovernanceInvalidatorExactlyOnce()
    {
        await using var provider = Build();
        var consent = provider.GetRequiredService<ConsentCacheService>();
        var shared = provider.GetRequiredService<IMemoryCache>();

        var own = typeof(ConsentCacheService).GetField("_memoryCache", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(consent);
        own.ShouldBeOfType<ConsentDecisionMemoryCache>();
        own.ShouldNotBeSameAs(shared);

        var invalidators = provider.GetServices<IGovernanceCacheInvalidator>().ToList();
        invalidators.Count(i => ReferenceEquals(i, consent)).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RoleResolverCache_IsNotAGenericGovernanceInvalidator()
    {
        await using var provider = Build();
        var roleCache = provider.GetRequiredService<RoleResolverCache>();

        provider.GetServices<IGovernanceCacheInvalidator>().ShouldNotContain(i => ReferenceEquals(i, roleCache));
        typeof(IGovernanceCacheInvalidator).IsAssignableFrom(typeof(RoleResolverCache)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TenantEventWithoutIdentityKeys_KeepsResolution_IdentityAndFullEventsStillEvict()
    {
        await using var provider = Build();
        var notifier = provider.GetRequiredService<IGovernanceChangeNotifier>();
        var roleCache = provider.GetRequiredService<RoleResolverCache>();
        // The hosted service of the composition, driven by the composed invalidators.
        using var hosted = new GovernanceCacheInvalidationHostedService(notifier, provider.GetServices<IGovernanceCacheInvalidator>());
        await hosted.StartAsync(CancellationToken.None);
        var key = $"role:t{Tenant}:e3:alice";
        var now = DateTimeOffset.UtcNow;

        await roleCache.SetAsync("realm", key, Resolution());
        await notifier.NotifyAsync(new GovernanceChangeEvent(Tenant, 7, null, now));
        (await roleCache.GetAsync("realm", key)).ShouldNotBeNull("a consent or policy write does not change group resolutions");

        await notifier.NotifyAsync(GovernanceChangeEvent.ForIdentity(Tenant, "realm", now, subjectKey: "alice"));
        (await roleCache.GetAsync("realm", key)).ShouldBeNull();

        await roleCache.SetAsync("realm", key, Resolution());
        await notifier.NotifyAsync(GovernanceChangeEvent.ForIdentity(Tenant, "realm", now, groupId: "grp-1"));
        (await roleCache.GetAsync("realm", key)).ShouldBeNull();

        await roleCache.SetAsync("realm", key, Resolution());
        await notifier.NotifyAsync(GovernanceChangeEvent.All(now));
        (await roleCache.GetAsync("realm", key)).ShouldBeNull();

        await hosted.StopAsync(CancellationToken.None);
    }

    private static RoleResolution Resolution() =>
        new(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "realm:realm:grp-1" },
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddMinutes(5),
            "test");

    private sealed class FixedCatalogVersionProvider(CatalogVersion version) : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(version);

        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult(version.Formatted);
    }
}
