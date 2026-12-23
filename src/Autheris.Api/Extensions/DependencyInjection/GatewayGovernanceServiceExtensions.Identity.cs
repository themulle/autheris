namespace Autheris.Api.Extensions.DependencyInjection;

using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Policy.Interfaces;
using Autheris.Application.Policy.Services;
using Autheris.Application.Security;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Application.Webhooks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Lineage;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Security;
using Autheris.Infrastructure.Streaming;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

public static partial class GatewayGovernanceServiceExtensions
{
    private static void AddIdentityAndAccessGovernance(IServiceCollection services)
    {
        // Wave 2: Identity & Access Governance
        // The registry is filled from Authentication:Realms once, on first use (DT-A-11); without Initialize no realm is registered
        // and realm-bound principals resolve Invalid.
        services.AddSingleton<Autheris.Application.Identity.IIdentityRealmRegistry>(sp =>
        {
            var registry = new Autheris.Application.Identity.IdentityRealmRegistry();
            registry.Initialize(sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.Security.IdentityRealmsOptions>>().Value);
            Autheris.Application.Identity.SubjectRoleStartupLog.Write(
                sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>().CreateLogger("Autheris.Identity.SubjectRoles"),
                registry.GetAllRealms());
            return registry;
        });
        // The node-local cache plus its broadcasting decorator: invalidations also go out on IEventBus (best effort; the TTL is the backstop).
        // It subscribes to identity governance events itself; it is not a generic governance cache invalidator (a consent or policy
        // write does not change group resolutions).
        services.AddSingleton<Autheris.Application.Identity.Caching.RoleResolverCache>();
        services.AddSingleton<Autheris.Application.Identity.Caching.IRoleResolverCache, Autheris.Application.Identity.Caching.BroadcastingRoleResolverCache>();
        services.AddHostedService<Autheris.Application.Identity.Caching.IdentityGroupsChangedSubscriber>();
        // The provider chain the group resolution relies on. No production Graph or LDAP adapter ships yet: without one the
        // Graph and LDAPS providers answer "failed" and the resolution is degraded (never an empty group set).
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider, Autheris.Application.Identity.Providers.ScimStoreRoleProvider>();
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider, Autheris.Application.Identity.Providers.StaticMappingRoleProvider>();
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider, Autheris.Application.Identity.Providers.SubjectRoleProvider>();
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider, Autheris.Application.Identity.Providers.EntraAppRoleProvider>();
        services.TryAddSingleton<Autheris.Application.Identity.Providers.IGraphClientAdapter, Autheris.Application.Identity.Providers.UnconfiguredGraphClientAdapter>();
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider>(sp => new Autheris.Application.Identity.Providers.GraphRoleProvider(
            sp.GetRequiredService<Autheris.Application.Identity.Providers.IGraphClientAdapter>(),
            maxGroups: sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value.Authentication.MaxGroupSidsPerCaller));
        services.AddSingleton<Autheris.Application.Identity.IRoleProvider>(sp => new Autheris.Application.Identity.Providers.LdapsRoleProvider(
            sp.GetService<Autheris.Application.Identity.Providers.ILdapDirectoryAdapter>(),
            maxGroups: sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value.Authentication.MaxGroupSidsPerCaller));
        services.AddSingleton<Autheris.Domain.Interfaces.IScimUserStore>(sp =>
            sp.GetRequiredService<Autheris.Domain.Interfaces.IIdentityStoreRepository>());
        services.AddSingleton<Autheris.Domain.Interfaces.IScimGroupStore>(sp =>
            sp.GetRequiredService<Autheris.Domain.Interfaces.IIdentityStoreRepository>());
        services.AddSingleton<Autheris.Domain.Interfaces.IScimProvisioningStore>(sp =>
            sp.GetRequiredService<Autheris.Domain.Interfaces.IIdentityStoreRepository>());
        services.AddSingleton<Autheris.Application.Identity.IScimIdentityCorrelator, Autheris.Application.Identity.ScimIdentityCorrelator>();
        services.AddSingleton<Autheris.Application.Identity.IGroupDenyInspector, Autheris.Application.Identity.GovernanceGroupDenyInspector>();
        services.AddSingleton<Autheris.Application.Identity.Services.IScimSyncStateTracker, Autheris.Application.Identity.Services.ScimSyncStateTracker>();
        services.AddSingleton<Autheris.Application.Identity.IGroupSidResolver, Autheris.Application.Identity.GroupSidResolver>();
        services.AddSingleton<Autheris.Application.Identity.IRoleResolver, Autheris.Application.Identity.RoleResolver>();
        services.AddSingleton<Autheris.Application.Identity.Services.IRedisLockPubSubChannel, Autheris.Infrastructure.Identity.Locks.RedisLockPubSubChannel>();
        services.AddHostedService<Autheris.Application.Identity.Services.LockRoleCacheInvalidationHostedService>();
        services.AddSingleton<Autheris.Application.Identity.Services.IIdentityDeprovisioningService, Autheris.Application.Identity.Services.IdentityDeprovisioningService>();
        services.TryAddSingleton<Autheris.Application.Identity.Services.IEmployeeGroupLookup, Autheris.Application.Identity.Services.AccessPolicyEmployeeGroupLookup>();
        services.TryAddSingleton<Autheris.Application.Governance.Notifications.GovernanceNotificationDispatcher>();
        services.TryAddSingleton<Autheris.Application.Governance.Notifications.IGovernanceNotificationDispatcher>(sp =>
            sp.GetRequiredService<Autheris.Application.Governance.Notifications.GovernanceNotificationDispatcher>());
        services.AddSingleton<Autheris.Application.Identity.Services.PrivilegedGroupChangeAuditor>(sp =>
            new Autheris.Application.Identity.Services.PrivilegedGroupChangeAuditor(
                sp.GetRequiredService<IAuditWriter>(),
                sp.GetService<Autheris.Application.Common.Interfaces.IGovernanceDomainRepository>(),
                sp.GetService<IFunctionalRightRepository>(),
                sp.GetService<Autheris.Application.Identity.Services.IEmployeeGroupLookup>(),
                sp.GetService<Autheris.Application.Governance.Notifications.IGovernanceNotificationDispatcher>(),
                productRepository: sp.GetService<Autheris.Application.Products.IDataProductRepository>()));
        services.AddSingleton<Autheris.Application.Identity.Services.ScimGroupMembershipValidator>(sp =>
            new Autheris.Application.Identity.Services.ScimGroupMembershipValidator(
                sp.GetRequiredService<IAuditWriter>(),
                sp.GetRequiredService<Autheris.Application.State.IDistributedClusterStateProvider>(),
                sp.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Autheris.Domain.Options.Security.IdentityRealmsOptions>>(),
                sp.GetService<IFunctionalRightRepository>(),
                domainRepository: sp.GetService<Autheris.Application.Common.Interfaces.IGovernanceDomainRepository>(),
                employeeGroupLookup: sp.GetService<Autheris.Application.Identity.Services.IEmployeeGroupLookup>(),
                changeNotifier: sp.GetService<Autheris.Application.Governance.Caching.IGovernanceChangeNotifier>(),
                timeProvider: sp.GetService<TimeProvider>(),
                productRepository: sp.GetService<Autheris.Application.Products.IDataProductRepository>()));
        services.AddSingleton<Autheris.Application.Identity.Services.ScimMassChangeGuard>();
        services.AddSingleton<Autheris.Application.Identity.Services.IScimService, Autheris.Application.Identity.Services.ScimService>();
        services.AddSingleton<Autheris.Application.Governance.Rights.IFunctionalRightMapper, Autheris.Application.Governance.Rights.FunctionalRightMapper>();
        services.AddHostedService<Autheris.Api.Hosting.GatewayRoleRightAssignmentReport>();
        services.AddSingleton<Autheris.Application.Governance.Policies.IPolicyEpochService, Autheris.Application.Governance.Policies.PolicyEpochService>();
        services.AddSingleton<IGovernanceCapabilities, GovernanceCapabilities>();
    }
}
