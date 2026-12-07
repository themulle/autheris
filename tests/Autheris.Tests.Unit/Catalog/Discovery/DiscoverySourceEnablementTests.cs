namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.DataSources;
using Autheris.Tests.Unit.DataSources;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Issue #1640 (SEC-1640-06): the discovery listing and the single read hide a table whose source is not enabled, like a table that does not exist.</summary>
[Trait("Category", "Security")]
public sealed class DiscoverySourceEnablementTests
{
    private static DiscoveryService Create(FakeDiscoveryTableRepository repo, IDataSourceOptionsResolver? resolver) => new(
        repo,
        FakeAccessDecisionPoint.AllowAll(),
        new FakeDiscoveryConsentRepository(),
        new FakeDiscoveryApprovalRepository(),
        new FakeDiscoveryOwnershipRepository(),
        new FakeDiscoveryArtifactStore(),
        new FakeAuditWriter(),
        Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
        Options.Create(new CatalogDiscoveryOptions()),
        sourceResolver: resolver);

    private static (FakeDiscoveryTableRepository Repo, Autheris.Domain.Model.TableMetadata Open, Autheris.Domain.Model.TableMetadata Hidden) Seed()
    {
        var open = DiscoveryTestBuilder.MakeTable("open_src", "t_open", ownerTenantId: "tenant-a");
        var hidden = DiscoveryTestBuilder.MakeTable("off_src", "t_off", ownerTenantId: "tenant-a");
        var repo = new FakeDiscoveryTableRepository();
        repo.Tables.AddRange([open, hidden]);
        return (repo, open, hidden);
    }

    private static IDataSourceOptionsResolver Resolver(params string[] enabled) =>
        new HierarchicalDataSourceOptionsResolver(
            new DataSourceTransportGateTests.FixedMonitor<Autheris.Domain.Options.DataSources.DataSourceConfigurationOptions>(new()),
            DataSourceTransportGateTests.EnablingMonitor(enabled));

    [Fact]
    public async Task List_HidesTablesOfSourcesThatAreNotEnabled()
    {
        var (repo, open, hidden) = Seed();
        var service = Create(repo, Resolver("open_src"));
        var caller = DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.User("S-USER", "tenant-a"));

        var page = await service.ListAsync(new DiscoveryQuery(First: 50), caller);

        page.Items.Select(i => i.Name).ShouldContain(open.Identifier.TableName);
        page.Items.Select(i => i.Name).ShouldNotContain(hidden.Identifier.TableName);
        (await service.GetAsync(hidden.Identifier, caller)).ShouldBeNull();
    }
}
