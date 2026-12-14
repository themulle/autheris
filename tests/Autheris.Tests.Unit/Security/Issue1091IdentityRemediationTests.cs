namespace Autheris.Tests.Unit.Security;

using System.Security.Claims;
using System.Threading.Channels;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Identity;
using Autheris.Application.Identity.Caching;
using Autheris.Application.Identity.Providers;
using Autheris.Application.Identity.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Governance;
using Autheris.Tests.Unit.Products;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class Issue1091IdentityRemediationTests
{
    private const string SharedRealmId = "shared-realm";
    private const string WindowsAdSidA = "S-1-5-21-100-200-300-1001";
    private const string WindowsAdSidB = "S-1-5-21-100-200-300-2002";
    private static readonly string EntraOidA = Guid.Parse("11111111-1111-1111-1111-111111111111").ToString("D");

    [Fact]
    public async Task RoleResolverCache_Handles_MaxKeyLengths_And_LiteralEpochPrefixUserKeys()
    {
        using var cache = new RoleResolverCache();
        var maxUserKey = new string('u', 256);
        var overUserKey = new string('u', 257);
        var validScoped = $"scim:e9999999999999999999:{maxUserKey}";
        var overScoped = $"role:{overUserKey}";
        var literalEpochUserKey = "e0:literal-user";
        var literalCacheKey = $"role:{literalEpochUserKey}";

        var sample = ResolutionWith("realm:r:ok");
        await cache.SetAsync(SharedRealmId, validScoped, sample);
        await cache.SetAsync(SharedRealmId, overScoped, sample);
        await cache.SetAsync(SharedRealmId, literalCacheKey, sample);

        (await cache.GetAsync(SharedRealmId, validScoped)).ShouldNotBeNull();
        (await cache.GetAsync(SharedRealmId, overScoped)).ShouldBeNull();
        (await cache.GetAsync(SharedRealmId, literalCacheKey)).ShouldNotBeNull();

        cache.Invalidate(SharedRealmId, literalEpochUserKey);
        (await cache.GetAsync(SharedRealmId, literalCacheKey)).ShouldBeNull();
    }

    [Fact]
    public async Task RoleResolverCache_GovernanceEvents_Evict_The_Changed_Subject_And_Group_Entries()
    {
        var notifier = new TestGovernanceChangeNotifier();
        using var cache = new RoleResolverCache(changeNotifier: notifier);

        var resolution = ResolutionWith("realm:r:a");

        await cache.SetAsync(SharedRealmId, "role:e3:alice", resolution);
        await cache.SetAsync(SharedRealmId, "role:e3:bob", resolution);
        await cache.SetAsync(SharedRealmId, "scim:e1:scim-alice", resolution);

        // A subject change evicts only that subject's entries.
        await notifier.EmitAsync(new GovernanceChangeEvent(1, null, DateTimeOffset.UtcNow, SubjectKey: "alice", RealmId: SharedRealmId));
        (await cache.GetAsync(SharedRealmId, "role:e3:alice")).ShouldBeNull();
        (await cache.GetAsync(SharedRealmId, "role:e3:bob")).ShouldNotBeNull();
        (await cache.GetAsync(SharedRealmId, "scim:e1:scim-alice")).ShouldNotBeNull();

        // A group change evicts every entry, since group membership feeds every resolution.
        await notifier.EmitAsync(new GovernanceChangeEvent(2, null, DateTimeOffset.UtcNow, GroupId: "grp-1"));
        (await cache.GetAsync(SharedRealmId, "role:e3:bob")).ShouldBeNull();
        (await cache.GetAsync(SharedRealmId, "scim:e1:scim-alice")).ShouldBeNull();

        await cache.SetAsync(SharedRealmId, "role:alice", resolution);
        cache.InvalidateAll();
        (await cache.GetAsync(SharedRealmId, "role:alice")).ShouldBeNull();
    }

    [Theory]
    [InlineData(IdentityRealmKind.Customer)]
    [InlineData(IdentityRealmKind.GenericOidc)]
    [InlineData(IdentityRealmKind.EntraExternalId)]
    [InlineData(IdentityRealmKind.Basic)]
    [InlineData(IdentityRealmKind.ForwardAuth)]
    [InlineData(IdentityRealmKind.Pat)]
    public async Task NonWorkforce_Realms_Reject_WindowsAdDomainSids_And_Degrade(IdentityRealmKind realmKind)
    {
        var oidcProvider = new StubRoleProvider("oidc", (_, _) => Task.FromResult(new ProviderRoleResult(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { WindowsAdSidA },
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase))));

        using var cache = new RoleResolverCache();
        var roleResolver = new RoleResolver([oidcProvider], cache);
        var sidResolver = new GroupSidResolver(roleResolver, [oidcProvider], Options.Create(new GatewayOptions()));
        var realm = CreateRealm(
            "non-wf-realm",
            realmKind,
            groupSource: RealmGroupSource.Resolver,
            resolverChain: ["oidc"]);

        var roleResult = await roleResolver.ResolveAsync(CreateIdentity("alice", realm.Id), realm);
        roleResult.IsDegraded.ShouldBeTrue();
        roleResult.Groups.ShouldBeEmpty();

        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "alice")], "Test"));
        var groupResult = await sidResolver.ResolveAsync(principal, realm, "Bearer", CancellationToken.None);
        groupResult.Status.ShouldBe(GroupResolutionStatus.Degraded);
        groupResult.GroupSids.ShouldBeEmpty();
    }

    [Fact]
    public async Task GraphRoleProvider_Rejects_WindowsAdDomainSids_On_EntraExternalId_While_Allowing_On_EntraWorkforce()
    {
        var adapter = new StubGraphClientAdapter([WindowsAdSidA, EntraOidA]);
        var provider = new GraphRoleProvider(adapter);
        var issuer = "https://login.microsoftonline.com/33333333-3333-3333-3333-333333333333/v2.0";

        var externalRealm = CreateRealm("ext", IdentityRealmKind.EntraExternalId, issuers: [issuer]);
        var externalIdentity = new ResolvedIdentity(
            "user-oid",
            null,
            null,
            null,
            externalRealm.Id,
            [new Claim("iss", issuer), new Claim("tid", "33333333-3333-3333-3333-333333333333")]);

        var extResult = await provider.GetRolesAsync(externalIdentity, externalRealm);
        extResult.Failed.ShouldBeTrue();
        extResult.Groups.ShouldNotContain(WindowsAdSidA);

        var wfRealm = CreateRealm("wf", IdentityRealmKind.EntraWorkforce, issuers: [issuer]);
        var wfIdentity = externalIdentity with { RealmId = wfRealm.Id };
        var wfResult = await provider.GetRolesAsync(wfIdentity, wfRealm);
        wfResult.Failed.ShouldBeFalse();
        wfResult.Groups.ShouldContain(WindowsAdSidA);
    }

    [Fact]
    public async Task Auditor_And_Validator_Detect_DataProduct_OwnerGroups_Across_Pagination_And_Async_EmployeeGroups_Via_DI()
    {
        var products = new InMemoryDataProductRepository();
        const string productOwnerGroupId = "g-product-owner";
        const string productOwnerSid = "realm:scim-realm:" + productOwnerGroupId;
        const string employeeGroupId = "g-employee-only";
        var employeeSid = WindowsAdSidB;

        for (var i = 0; i < 205; i++)
        {
            var productId = Guid.NewGuid();
            var owner = i == 203 ? new Sid(productOwnerSid) : new Sid($"realm:scim-realm:other-{i}");
            var created = await products.CreateProductAsync(
                new DataProduct(
                    productId,
                    "sales",
                    $"product_{i:D3}",
                    DataProductKind.View,
                    "SELECT 1",
                    "hash",
                    [],
                    [],
                    new Sid("realm:scim-realm:creator"),
                    ProductCreatorAuthority.DataProductAdmin,
                    DataProductStatus.Active,
                    null,
                    LoadSettings.Default,
                    ProductLimits.Default,
                    null,
                    OwnerGroupSid: owner),
                new DataProductVersion(productId, 1, "hash", "SELECT 1", new Sid("realm:scim-realm:creator"), ProductCreatorAuthority.DataProductAdmin, DateTimeOffset.UtcNow));
            created.Status.ShouldBe(ProductWriteStatus.Created);
        }

        var settingsProvider = new StubAccessPolicySettingsProvider(
            employeeGroupSids: [employeeSid]);
        var auditWriter = new RecordingAuditWriter();

        await using var sp = BuildDiWithOverrides(settingsProvider, products, auditWriter);

        var lookup = sp.GetRequiredService<IEmployeeGroupLookup>();
        lookup.ShouldBeOfType<AccessPolicyEmployeeGroupLookup>();

        var fallbackOnly = new AccessPolicyEmployeeGroupLookup(
            fallbackOptions: Options.Create(new AccessPolicyOptions
            {
                Internal = new InternalAccessPolicySettings { EmployeeGroupSids = [WindowsAdSidA] }
            }));
        (await fallbackOnly.GetEmployeeGroupSidsAsync()).ShouldBe([WindowsAdSidA]);

        var auditor = sp.GetRequiredService<PrivilegedGroupChangeAuditor>();
        var validator = sp.GetRequiredService<ScimGroupMembershipValidator>();

        var prodClassification = await auditor.ClassifyGroupAsync("scim-realm", productOwnerGroupId);
        prodClassification.IsPrivileged.ShouldBeTrue();
        prodClassification.Categories.ShouldContain(c => c.Contains("owner_group", StringComparison.Ordinal));

        var empClassification = await auditor.ClassifyGroupAsync("scim-realm", employeeGroupId, groupObjectSid: employeeSid);
        empClassification.IsPrivileged.ShouldBeTrue();
        empClassification.Categories.ShouldContain("employee_group");

        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() =>
            validator.ValidateMembershipChangeAsync("scim-realm", productOwnerGroupId, currentMemberCount: 10, membersBeingRemovedCount: 5, groupObjectSid: null));

        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() =>
            validator.ValidateMembershipChangeAsync("scim-realm", employeeGroupId, currentMemberCount: 10, membersBeingRemovedCount: 5, groupObjectSid: employeeSid));

        auditWriter.Entries.ShouldContain(e => e.EventType == "SECURITY_MASS_MEMBERSHIP_REVOCATION_BLOCKED");
    }

    private static ServiceProvider BuildDiWithOverrides(
        IAccessPolicySettingsProvider settingsProvider,
        IDataProductRepository productRepository,
        IAuditWriter auditWriter)
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        var options = new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions
            {
                Provider = "PostgreSql",
                ConnectionString = GovernanceTestConnectionStrings.NonConnectingPostgreSql
            }
        };
        services.AddSingleton(Options.Create(options));
        services.AddSingleton<IOptionsMonitor<GatewayOptions>>(new StaticOptionsMonitor<GatewayOptions>(options));
        services.AddSingleton(Options.Create(new IdentityRealmsOptions()));
        services.AddAutherisStorage(options, env);
        services.AddAutherisGovernance(options);
        services.AddAutherisSecurity(options, env);
        services.AddAutherisSqlEngine(options);
        services.AddAutherisExecution(options, env);
        services.AddAutherisCatalog();

        services.AddSingleton(settingsProvider);
        services.AddSingleton(productRepository);
        services.AddSingleton(auditWriter);
        services.AddSingleton<IGovernanceDomainRepository>(new StubGovernanceDomainRepository());
        services.AddSingleton<IFunctionalRightRepository>(new StubFunctionalRightRepository());

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
    }

    private static IdentityRealm CreateRealm(
        string id,
        IdentityRealmKind kind,
        RealmGroupSource groupSource = RealmGroupSource.Resolver,
        RealmProvisioningMode provisioning = RealmProvisioningMode.Jit,
        IReadOnlyList<string>? resolverChain = null,
        IReadOnlyList<string>? issuers = null) =>
        new(
            Id: id,
            Kind: kind,
            Issuers: issuers ?? ["https://issuer.example"],
            MetadataAddress: null,
            Audiences: ["api://autheris"],
            AllowedClientIds: null,
            UserKeyClaim: "sub",
            UpnClaim: "upn",
            GroupSource: groupSource,
            ResolverChain: resolverChain ?? ["oidc"],
            Provisioning: provisioning,
            AllowedGatewayRoles: new HashSet<GatewayRole> { GatewayRole.Consumer });

    private static ResolvedIdentity CreateIdentity(string userKey, string realmId) =>
        new(userKey, null, null, null, realmId, []);

    private static RoleResolution ResolutionWith(string group) =>
        new(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { group },
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddMinutes(5),
            "test");

    private sealed class StubRoleProvider(
        string providerId,
        Func<ResolvedIdentity, IdentityRealm, Task<ProviderRoleResult>> handler) : IRoleProvider
    {
        public string ProviderId => providerId;
        public Task<ProviderRoleResult> GetRolesAsync(ResolvedIdentity identity, IdentityRealm realm, CancellationToken cancellationToken = default) =>
            handler(identity, realm);
    }

    private sealed class StubGraphClientAdapter(IReadOnlyList<string> groups) : IGraphClientAdapter
    {
        public Task<IReadOnlyList<string>> GetTransitiveMemberOfAsync(string userKey, CancellationToken ct = default) =>
            Task.FromResult(groups);

        public Task<IReadOnlyList<string>> GetAppRoleAssignmentsAsync(string userKey, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>([]);
    }

    private sealed class StubAccessPolicySettingsProvider(IReadOnlyList<string> employeeGroupSids) : IAccessPolicySettingsProvider
    {
        public Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default)
        {
            var opts = new AccessPolicyOptions();
            opts.Internal.EmployeeGroupSids.AddRange(employeeGroupSids);

            return Task.FromResult(AccessPolicy.FromDeploymentDefaults(opts));
        }

        public Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubGovernanceDomainRepository : IGovernanceDomainRepository
    {
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>([]);
        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) => Task.FromResult<GovernanceDomain?>(null);
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetProtectionAsync(Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class StubFunctionalRightRepository : IFunctionalRightRepository
    {
        public Task<IReadOnlyList<FunctionalRightMapping>> GetMappingsAsync(string realmId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<FunctionalRightMapping>>([]);
        public Task<IReadOnlyList<FunctionalRightMapping>> GetApprovedMappingsForGroupsAndRolesAsync(string realmId, IReadOnlyCollection<string> groupsAndRoles, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<FunctionalRightMapping>>([]);
        public Task<FunctionalRightMapping?> GetMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) =>
            Task.FromResult<FunctionalRightMapping?>(null);
        public Task CreateMappingAsync(FunctionalRightMapping mapping, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ApproveMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, string approvedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task DeleteMappingAsync(string realmId, string groupOrRole, FunctionalRight functionalRight, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class TestGovernanceChangeNotifier : IGovernanceChangeNotifier
    {
        private readonly List<Action<GovernanceChangeEvent>> _handlers = [];

        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default) => EmitAsync(change);

        public Task EmitAsync(GovernanceChangeEvent change)
        {
            foreach (var h in _handlers)
            {
                h(change);
            }

            return Task.CompletedTask;
        }

        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler)
        {
            _handlers.Add(handler);
            return new Subscription(_handlers, handler);
        }

        private sealed class Subscription(List<Action<GovernanceChangeEvent>> handlers, Action<GovernanceChangeEvent> handler) : IDisposable
        {
            public void Dispose() => handlers.Remove(handler);
        }
    }
}
