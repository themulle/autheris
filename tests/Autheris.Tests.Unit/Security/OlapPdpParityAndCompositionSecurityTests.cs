namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Identity;
using Autheris.Application.Olap;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Policy.Services;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class OlapPdpParityAndCompositionSecurityTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Sid UserSid = new("S-1-5-21-1001");
    private static readonly TableIdentifier OrdersId = new("sales", "public", "orders");

    private static ClaimsPrincipal AuthenticatedUser() =>
        PipelinePrincipals.MarkComplete(
            new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, UserSid.Value),
                new Claim("sub", UserSid.Value),
                new Claim("tenant_id", Tenant.Value)
            ], "Bearer")));

    private static TableMetadata OrdersMetadataWithoutColumnClassifications() => new()
    {
        Identifier = OrdersId,
        Table = new Table
        {
            Id = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            SourceName = "sales",
            SchemaName = "public",
            TableName = "orders",
            SourceType = "PostgreSql",
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "ssn", DataType = "varchar" }
        ]
    };

    private static ServiceProvider BuildFullDiProvider(params Type[] omittedServices)
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Development);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        services.AddHttpContextAccessor();

        var options = new GatewayOptions
        {
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } },
            GovernanceDb = new GovernanceDbOptions
            {
                Provider = "PostgreSql",
                ConnectionString = Autheris.Tests.Common.Governance.GovernanceTestConnectionStrings.NonConnectingPostgreSql
            }
        };
        services.AddSingleton(Options.Create(options));
        services.AddGatewayInfrastructure(options, env);

        foreach (var omitted in omittedServices)
        {
            services.RemoveAll(omitted);
        }

        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
    }

    private static object? FieldValue(object instance, Type fieldType) =>
        instance.GetType()
            .GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .FirstOrDefault(f => f.FieldType == fieldType)
            ?.GetValue(instance);

    [Fact]
    public async Task ICrossDomainAccessResolver_InDiContainer_ResolvesFullPdpWithProtectionAndPolicies()
    {
        await using var provider = BuildFullDiProvider();
        await using var scope = provider.CreateAsyncScope();

        var expectedPdp = scope.ServiceProvider.GetRequiredService<IAccessDecisionPoint>();
        var resolver = scope.ServiceProvider.GetRequiredService<ICrossDomainAccessResolver>();

        var resolverPdp = FieldValue(resolver, typeof(IAccessDecisionPoint));
        resolverPdp.ShouldBeSameAs(expectedPdp);

        FieldValue(expectedPdp, typeof(IProtectionSnapshotProvider)).ShouldNotBeNull();
        FieldValue(expectedPdp, typeof(IAccessPolicySettingsProvider)).ShouldNotBeNull();
        FieldValue(expectedPdp, typeof(IIdentityRealmRegistry)).ShouldNotBeNull();
        FieldValue(expectedPdp, typeof(IContainerOwnership)).ShouldNotBeNull();
        FieldValue(expectedPdp, typeof(IDataProductRepository)).ShouldNotBeNull();
        FieldValue(expectedPdp, typeof(IUnmaskGrantResolver)).ShouldNotBeNull();
    }

    [Theory]
    [InlineData(typeof(ICrossDomainAccessResolver))]
    [InlineData(typeof(IGatewayExecutionService))]
    [InlineData(typeof(IFederatedQueryExecutionService))]
    [InlineData(typeof(IGovernedSqlExecutionService))]
    [InlineData(typeof(IProcedureExecutionService))]
    public async Task DiComposition_WithoutAccessDecisionPoint_FailsClosedForAllPdpConsumers(Type consumerType)
    {
        await using var provider = BuildFullDiProvider(typeof(IAccessDecisionPoint));
        await using var scope = provider.CreateAsyncScope();

        Should.Throw<InvalidOperationException>(() => scope.ServiceProvider.GetRequiredService(consumerType));
    }

    [Fact]
    public async Task OlapAndWebSql_SecretTableAndPiiProtectionSnapshot_YieldIdenticalDecisions()
    {
        var meta = OrdersMetadataWithoutColumnClassifications();
        var domainId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var domainRepo = new InMemoryProtectionDomainRepository();
        var now = DateTimeOffset.UtcNow;
        await domainRepo.SeedAsync(new GovernanceDomain(
            domainId, Tenant, "SecretSales", null, null, null,
            ProtectionClass.Secret, CatalogVisibilityMode.OnRequest, false, 1, now, now));
        await domainRepo.AssignTablesAsync(Tenant, domainId, [meta.Table.Id], UserSid);
        await domainRepo.SetProtectionAsync(Tenant, meta.Table.Id, "ssn", new ObjectProtection(ProtectionClass.Secret, ClassificationScopes.PiiCode), UserSid);

        var tableRepo = new InMemoryTableMetadataRepository(meta);
        var consentRepo = new InMemoryConsentRepository();
        var profileRepo = new InMemoryAccessProfileRepository();
        var options = Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sales" } });
        using var epochProvider = new GovernanceEpochProvider(domainRepo);
        using var protectionProvider = new ProtectionSnapshotProvider(tableRepo, domainRepo, epochProvider, StaticCatalogVersionProvider.Instance);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(options);
        services.AddSingleton<ITableMetadataRepository>(tableRepo);
        services.AddSingleton<IConsentRepository>(consentRepo);
        services.AddSingleton<IConsentResolutionService>(new ConsentResolutionService(new RowFilterSqlBuilder()));
        services.AddSingleton<IConsentCacheService>(NullConsentCacheService.Instance);
        services.AddSingleton<IAccessProfileRepository>(profileRepo);
        services.AddSingleton<IProtectionSnapshotProvider>(protectionProvider);
        services.AddSingleton(GovernedTestSupport.TypedPolicies(options));
        services.AddScoped<IAccessDecisionPoint, AccessDecisionPoint>();
        services.AddScoped<ICrossDomainAccessResolver, DefaultCrossDomainAccessResolver>();

        await using var sp = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        await using var scope = sp.CreateAsyncScope();

        var pdp = scope.ServiceProvider.GetRequiredService<IAccessDecisionPoint>();
        var olapResolver = scope.ServiceProvider.GetRequiredService<ICrossDomainAccessResolver>();
        var rewriter = new GovernedSqlRewriter(
            options,
            tableRepository: tableRepo,
            policyFactory: GovernedTestSupport.PolicyFactory(tableRepo, options),
            accessDecisionPoint: pdp);

        var user = AuthenticatedUser();
        var secCtx = SecurityPrincipalContext.FromPrincipal(user, Tenant);

        // 1. Secret table without consent: both OLAP and WebSQL deny.
        var olapDenied = await olapResolver.ResolveAccessAsync(user, OrdersId, meta, Tenant);
        var webSqlDenied = await pdp.DecideAsync(new AccessRequest(secCtx, meta, AccessOperation.Read, AccessTransport.WebSql));
        olapDenied.IsAllowed.ShouldBeFalse();
        webSqlDenied.IsAllowed.ShouldBeFalse();
        await Should.ThrowAsync<WebSqlPolicyException>(() => rewriter.CompileAsync("SELECT id, region, ssn FROM orders", user, Tenant));

        // 2. Secret table with ordinary user Allow consent and PII column from ProtectionSnapshotProvider:
        // both OLAP and WebSQL allow, and both mask 'ssn'.
        consentRepo.Add(new Consent
        {
            TableIdentifier = OrdersId,
            TenantId = Tenant,
            GranteeType = GranteeType.User,
            GranteeSid = UserSid,
            Effect = ConsentEffect.Allow,
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(1)
        });

        var olapAllowed = await olapResolver.ResolveAccessAsync(user, OrdersId, meta, Tenant);
        var webSqlAllowed = await pdp.DecideAsync(new AccessRequest(secCtx, meta, AccessOperation.Read, AccessTransport.WebSql));

        olapAllowed.IsAllowed.ShouldBeTrue();
        webSqlAllowed.IsAllowed.ShouldBeTrue();
        olapAllowed.GetEffectiveColumnAccess("ssn", meta).ShouldBe(ColumnAccessLevel.Mask);
        webSqlAllowed.GetEffectiveColumnAccess("ssn", meta).ShouldBe(ColumnAccessLevel.Mask);
        MaskedColumnSet.For(meta, olapAllowed).ShouldContain("ssn");
        MaskedColumnSet.For(meta, webSqlAllowed).ShouldContain("ssn");

        // 3. Unmasked profile on a Secret table for non-owner: Secret keeps 'ssn' masked on both OLAP and WebSQL.
        await profileRepo.UpsertProfileAsync(new AccessProfile
        {
            ProfileId = "prof-unmasked-secret",
            Name = "Unmasked",
            TenantId = Tenant,
            MaskingMode = MaskingPolicyMode.Unmasked,
            TargetTables = ["public.orders"],
            Assignments = TestAssign.Users(UserSid.Value),
            ValidTo = now.AddDays(1)
        });

        var olapProfiled = await olapResolver.ResolveAccessAsync(user, OrdersId, meta, Tenant);
        var webSqlProfiled = await pdp.DecideAsync(new AccessRequest(secCtx, meta, AccessOperation.Read, AccessTransport.WebSql));
        olapProfiled.GetEffectiveColumnAccess("ssn", meta).ShouldBe(ColumnAccessLevel.Mask);
        webSqlProfiled.GetEffectiveColumnAccess("ssn", meta).ShouldBe(ColumnAccessLevel.Mask);

        // 4. Public table without explicit consent: baseline access is allowed on both OLAP and WebSQL.
        var publicTable = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "public", "catalog_items"),
            Table = new Table
            {
                Id = Guid.Parse("bbbbbbbb-cccc-dddd-eeee-ffffffffffff"),
                SourceName = "sales",
                SchemaName = "public",
                TableName = "catalog_items",
                SourceType = "PostgreSql",
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };
        tableRepo.Add(publicTable);
        var publicDomainId = Guid.Parse("22222222-3333-4444-5555-666666666666");
        await domainRepo.SeedAsync(new GovernanceDomain(
            publicDomainId, Tenant, "PublicCatalog", null, null, null,
            ProtectionClass.Public, CatalogVisibilityMode.Open, false, 1, now, now));
        await domainRepo.AssignTablesAsync(Tenant, publicDomainId, [publicTable.Table.Id], UserSid);

        var olapPublic = await olapResolver.ResolveAccessAsync(user, publicTable.Identifier, publicTable, Tenant);
        var webSqlPublic = await pdp.DecideAsync(new AccessRequest(secCtx, publicTable, AccessOperation.Read, AccessTransport.WebSql));
        olapPublic.IsAllowed.ShouldBeTrue();
        webSqlPublic.IsAllowed.ShouldBeTrue();
    }

    // Helper types placed after all [Fact]/[Theory] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class InMemoryProtectionDomainRepository : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<(TenantId, Guid), GovernanceDomain> _domains = [];
        private readonly Dictionary<(TenantId, Guid), Guid> _tableToDomain = [];
        private readonly Dictionary<(TenantId, Guid), ObjectProtection> _tableProtections = [];
        private readonly Dictionary<(TenantId, Guid), Dictionary<string, ObjectProtection>> _columnProtections = [];

        public Task SeedAsync(GovernanceDomain domain)
        {
            _domains[(domain.Tenant, domain.Id)] = domain;
            return Task.CompletedTask;
        }

        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(2L);
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Where(d => d.Tenant == tenant).Skip(offset).Take(limit).ToList());
        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.GetValueOrDefault((tenant, domainId)));
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var tableId in tableIds)
            {
                _tableToDomain[(tenant, tableId)] = domainId;
            }
            return Task.CompletedTask;
        }

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(
            TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            _tableProtections.TryGetValue((tenant, tableId), out var tbl);
            IReadOnlyDictionary<string, ObjectProtection> cols = _columnProtections.TryGetValue((tenant, tableId), out var map)
                ? map
                : new Dictionary<string, ObjectProtection>(StringComparer.OrdinalIgnoreCase);
            return Task.FromResult((tbl, cols));
        }

        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default)
        {
            if (!_columnProtections.TryGetValue((tenant, tableId), out var map))
            {
                map = new Dictionary<string, ObjectProtection>(StringComparer.OrdinalIgnoreCase);
                _columnProtections[(tenant, tableId)] = map;
            }
            map[column] = protection;
            return Task.CompletedTask;
        }

        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default)
        {
            _tableProtections[(tenant, tableId)] = protection;
            return Task.CompletedTask;
        }

        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            if (_tableToDomain.TryGetValue((tenant, tableId), out var domainId) &&
                _domains.TryGetValue((tenant, domainId), out var dom))
            {
                return Task.FromResult(new ContainerDefaults(
                    new ContainerRef(ContainerKind.Domain, dom.Id),
                    dom.OwnerGroupSid,
                    dom.DefaultClass,
                    dom.Visibility,
                    IsValid: !dom.IsSystemUnassigned));
            }
            return Task.FromResult(ContainerDefaults.Unassigned);
        }
    }
}
