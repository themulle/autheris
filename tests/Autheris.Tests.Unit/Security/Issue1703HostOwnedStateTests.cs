using Autheris.Application.Governance.Grants;
using Autheris.Application.Services;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using Autheris.Tests.Common.Fakes;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>
/// Issue #1703: the grant clamp, the GraphQL cost inputs (relation registry, table metadata lookup) and the usage aggregator are
/// owned by each host (DI), never process-global. Two hosts in one process must not see each other's limits, catalog or accounting,
/// whatever order they are built in.
/// </summary>
[Trait("Category", "Security")]
public sealed class Issue1703HostOwnedStateTests
{
    private static readonly TableIdentifier Orders = new("crm", "dbo", "orders");

    private static ServiceProvider GrantHost(int? regularMaxDays)
    {
        var services = new ServiceCollection();
        services.Configure<IndividualGrantOptions>(o => o.RegularMaxDays = regularMaxDays);
        services.AddIndividualGrantPolicy();
        services.AddSingleton<ConsentResolutionService>();
        return services.BuildServiceProvider();
    }

    private static Consent LegacyUserGrant(DateTimeOffset now) => new()
    {
        TenantId = Autheris.Tests.Common.TestTenants.Default,
        TableIdentifier = Orders,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-ALICE"),
        Effect = ConsentEffect.Allow,
        ValidFrom = now.AddDays(-60),
        ValidTo = now.AddYears(1)
    };

    [Fact]
    public void SEC_1703_01_TwoHosts_KeepTheirOwnIndividualGrantClamp_RegardlessOfBuildOrder()
    {
        using var limited = GrantHost(30);
        using var unlimited = GrantHost(null);
        using var builtLast = GrantHost(7);
        var now = DateTimeOffset.UtcNow;
        var grant = LegacyUserGrant(now);

        // Resolved after every host started: a last-writer-wins global would hand all three the 7-day limit.
        var limitedLimits = limited.GetRequiredService<IIndividualGrantLimits>();
        var unlimitedLimits = unlimited.GetRequiredService<IIndividualGrantLimits>();
        limitedLimits.ShouldNotBeSameAs(unlimitedLimits);

        grant.EffectiveValidTo(limitedLimits).ShouldBe(grant.ValidFrom.AddDays(30));
        grant.IsActive(now, limitedLimits).ShouldBeFalse("the 30-day host clamps the 60-day-old grant");
        grant.EffectiveValidTo(unlimitedLimits).ShouldBe(grant.ValidTo);
        grant.IsActive(now, unlimitedLimits).ShouldBeTrue("the host without a limit never clamps");
        grant.EffectiveValidTo(builtLast.GetRequiredService<IIndividualGrantLimits>()).ShouldBe(grant.ValidFrom.AddDays(7));
    }

    [Fact]
    public void SEC_1703_02_TheDecisionOfEachHost_UsesItsInjectedLimits()
    {
        using var limited = GrantHost(30);
        using var unlimited = GrantHost(null);
        var now = DateTimeOffset.UtcNow;
        var grant = LegacyUserGrant(now);

        Decide(unlimited).IsAllowed.ShouldBeTrue();
        Decide(limited).IsAllowed.ShouldBeFalse("the clamped grant expired 30 days after it started (fail closed)");
        Decide(unlimited).IsAllowed.ShouldBeTrue("deciding in the limited host changed nothing in the other host");

        TableAccessDecision Decide(IServiceProvider host) =>
            host.GetRequiredService<ConsentResolutionService>().ResolveAccess(
                grant.GranteeSid!.Value, new HashSet<Sid>(), new HashSet<string>(), Orders, [grant]);
    }

    [Fact]
    public void SEC_1703_03_EachHostServiceProvider_ResolvesItsOwnLimits_ForEndpointsAndWorkers()
    {
        using var limited = GrantHost(30);
        using var unlimited = GrantHost(null);

        limited.GetIndividualGrantLimits().RegularMax.ShouldBe(TimeSpan.FromDays(30));
        unlimited.GetIndividualGrantLimits().RegularMax.ShouldBeNull();
        new ServiceCollection().BuildServiceProvider().GetIndividualGrantLimits().ShouldBeSameAs(IndividualGrantLimits.Unbounded);
    }

    [Fact]
    public async Task SEC_1703_04_TwoHosts_PriceRelationsWithTheirOwnRegistry()
    {
        var schema = (await new ServiceCollection().AddGraphQLServer().AddQueryType<CostQuery>().BuildRequestExecutorAsync()).Schema;
        var document = Utf8GraphQLParser.Parse("{ orders(first: 10) { customer { id } } }");
        var hostA = new DefaultCatalogRelationRegistry();
        var hostB = new DefaultCatalogRelationRegistry();
        hostA.Register("Order", "customer", RelationCardinality.ManyToOne);

        var costA = QueryCostAnalyzerRule.CalculateCost(document, schema, relationRegistry: hostA);
        var costB = QueryCostAnalyzerRule.CalculateCost(document, schema, relationRegistry: hostB);
        var costWithout = QueryCostAnalyzerRule.CalculateCost(document, schema);

        costA.ShouldBeLessThan(costB, "host A knows the N:1 relation");
        costB.ShouldBe(costWithout, "host B never sees host A's registration and prices the relation as a list (fail closed)");
    }

    [Fact]
    public void SEC_1703_05_EachCatalogModule_RegistersIntoItsHostRegistry_AndExposesItsOwnLookup()
    {
        var registryA = new DefaultCatalogRelationRegistry();
        using var moduleA = new CatalogGraphQlTypeModule(new InMemoryTableMetadataRepository(), new InMemoryTableRelationRepository(), relationRegistry: registryA);
        using var moduleB = new CatalogGraphQlTypeModule(new InMemoryTableMetadataRepository(), new InMemoryTableRelationRepository());
        using var moduleC = new CatalogGraphQlTypeModule(new InMemoryTableMetadataRepository(), new InMemoryTableRelationRepository());

        moduleA.RelationRegistry.ShouldBeSameAs(registryA);
        moduleB.RelationRegistry.ShouldNotBeSameAs(moduleC.RelationRegistry);

        var metaA = new TableMetadata { Identifier = Orders };
        using var spA = new ServiceCollection().AddSingleton<ICatalogTableMetadataLookup>(new FixedLookup("orders", metaA)).BuildServiceProvider();
        using var spB = new ServiceCollection().AddSingleton<ICatalogTableMetadataLookup>(new FixedLookup("orders", null)).BuildServiceProvider();
        using var spNone = new ServiceCollection().BuildServiceProvider();

        CostAndQuotaMiddleware.ResolveTableMetadataLookup(spA)!.Invoke("orders").ShouldBeSameAs(metaA);
        CostAndQuotaMiddleware.ResolveTableMetadataLookup(spB)!.Invoke("orders").ShouldBeNull();
        CostAndQuotaMiddleware.ResolveTableMetadataLookup(spNone).ShouldBeNull();
    }

    [Fact]
    public void SEC_1703_06_AUsageScopeWithoutAggregator_NeverRecordsIntoAnotherHostsAggregator()
    {
        var otherHost = new UsageAggregator();
        _ = new UsageRecorder(otherHost); // formerly installed itself as the process-wide default aggregator
        var identity = new UsageIdentity(new TenantId("t1703"), new Sid("S-1-5-21-1703"), new HashSet<Sid>());

        using (var scope = UsageRequestScope.Begin(identity, DataSourceTransportFlags.Rest, caller: null, aggregator: null))
        {
            scope.Complete(durationMs: 5, bytes: 10, statusCode: 200);
        }

        otherHost.Swap().Series.ShouldBeEmpty();
    }

    private sealed class FixedLookup(string field, TableMetadata? metadata) : ICatalogTableMetadataLookup
    {
        public TableMetadata? GetTableMetadataForField(string fieldName) =>
            string.Equals(fieldName, field, StringComparison.Ordinal) ? metadata : null;
    }

    public sealed class Customer
    {
        public string Id { get; set; } = "c1";
    }

    public sealed class Order
    {
        public Customer Customer { get; set; } = new();
    }

    public sealed class CostQuery
    {
        public List<Order> GetOrders(int first = 10) => [new()];
    }
}
