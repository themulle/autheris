namespace Autheris.Tests.Unit.Catalog;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// WP-0 (PLAN-GOV-111 A-0.1, A-0.3): REST list/detail/search and data sources go through the consent-based catalog visibility.
/// T-W0-1 (detail part), T-W0-7, T-W0-8.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogDiscoveryConsentVisibilityTests
{
    private static readonly TableMetadata OrdersA = Wp0.Table("sales", "orders_a", "Orders A", ["id", "amount", "secret_note"], baseUrl: "https://a.internal/api");
    private static readonly TableMetadata InvoicesB = Wp0.Table("sales", "invoices_b", "Invoices B", ["id", "total"], baseUrl: "https://b.internal/api");
    private static readonly TableMetadata Countries = Wp0.Table("ref", "countries", "Shared reference data", ["code"]);

    private static (CatalogDiscoveryServiceTestHandle Svc, IConsentRepository Consents) Create(
        GatewayOptions? options = null, Consent[]? consents = null)
    {
        var repo = Wp0.Consents(consents ?? []);
        options?.DataSources.Allowlist.AddRange(["sales", "ref"]);
        return (new CatalogDiscoveryServiceTestHandle(Wp0.Service(Wp0.Tables(OrdersA, InvoicesB, Countries), repo, options)), repo);
    }

    private static string[] Names(IEnumerable<CatalogDatasetSummary> list) => list.Select(d => d.Table).OrderBy(n => n).ToArray();

    [Fact]
    public async Task List_CallerWithoutConsent_SeesNothing()
    {
        var (svc, _) = Create();
        var user = Wp0.User("S-B-USER");

        (await svc.Inner.ListDatasetsAsync(Wp0.Context(user))).ShouldBeEmpty();
    }

    [Fact]
    public async Task List_ConsentedCaller_SeesOnlyConsentedTables()
    {
        var (svc, _) = Create(consents: [Wp0.Allow(OrdersA.Identifier, "S-A-USER")]);
        var user = Wp0.User("S-A-USER");

        Names(await svc.Inner.ListDatasetsAsync(Wp0.Context(user))).ShouldBe(["orders_a"]);
    }

    [Fact]
    public async Task List_AnonymousOrUnauthenticatedContext_SeesNothing_NeverTheOldUnfilteredCatalog()
    {
        var (svc, _) = Create(consents: [Wp0.Allow(OrdersA.Identifier, "S-A-USER")]);

        (await svc.Inner.ListDatasetsAsync(new RequestContext())).ShouldBeEmpty();
        (await svc.Inner.ListDatasetsAsync(new RequestContext(new Sid("S-A-USER"), ["GovernanceAdmin", "GatewayAdmin"]))).ShouldBeEmpty();
    }

    [Fact]
    public async Task List_GatewayAdminAndGovernanceAdmin_SeeEverything()
    {
        var (svc, _) = Create(Wp0.Options());

        Names(await svc.Inner.ListDatasetsAsync(Wp0.Context(Wp0.User("root", ["GatewayAdmin"])))).Length.ShouldBe(3);
        Names(await svc.Inner.ListDatasetsAsync(Wp0.Context(Wp0.User("gov", ["GovernanceAdmin"])))).Length.ShouldBe(3);
    }

    [Fact]
    public async Task Datasources_NonAdminAndAnonymous_AreEmpty_GatewayAdminAndGovernanceAdminSeeAll()
    {
        var (svc, _) = Create(Wp0.Options());

        (await svc.Inner.ListDatasourcesAsync(Wp0.Context(Wp0.User("S-USER")))).ShouldBeEmpty();
        (await svc.Inner.ListDatasourcesAsync(new RequestContext())).ShouldBeEmpty();
        (await svc.Inner.ListDatasourcesAsync(Wp0.Context(Wp0.User("root", ["GatewayAdmin"])))).Select(s => s.BaseUrl)
            .ShouldContain("https://a.internal/api");
        (await svc.Inner.ListDatasourcesAsync(Wp0.Context(Wp0.User("S-ADM", ["GovernanceAdmin"])))).Count.ShouldBeGreaterThan(0);
    }

    // T-W0-1 (detail part): a column-level consent shows only the consented columns.
    [Fact]
    public async Task Detail_ColumnLevelConsent_ReportsOnlyConsentedColumns()
    {
        var (svc, _) = Create(consents: [Wp0.Allow(OrdersA.Identifier, "S-A-USER", "id", "amount")]);
        var user = Wp0.Context(Wp0.User("S-A-USER"));

        var detail = await svc.Inner.GetDatasetDetailAsync(OrdersA.Identifier, user);

        detail.ShouldNotBeNull();
        detail.Columns.Select(c => c.Name).ShouldBe(["id", "amount"]);
        System.Text.Json.JsonSerializer.Serialize(detail).ShouldNotContain("secret_note");
    }

    // T-W0-8
    [Fact]
    public async Task Detail_UnknownUnconsentedAndInactiveUnconsentedDataset_AreAllNull()
    {
        var inactive = Wp0.Table("sales", "retired", "Retired", active: false);
        var repo = Wp0.Consents(Wp0.Allow(OrdersA.Identifier, "S-A-USER"));
        var svc = Wp0.Service(Wp0.Tables(OrdersA, inactive), repo);
        var user = Wp0.Context(Wp0.User("S-A-USER"));

        (await svc.GetDatasetDetailAsync(new TableIdentifier("sales", "dbo", "does_not_exist"), user)).ShouldBeNull();
        (await svc.GetDatasetDetailAsync(inactive.Identifier, user)).ShouldBeNull();
        (await svc.GetDatasetDetailAsync(InvoicesB.Identifier, user)).ShouldBeNull();
        (await svc.GetDatasetDetailAsync(OrdersA.Identifier, user)).ShouldNotBeNull();
    }

    // T-W0-7
    [Fact]
    public async Task ThrowingConsentRepository_YieldsEmptyAndNull_NeverTheUnfilteredCatalog()
    {
        var consents = Substitute.For<IConsentRepository>();
        consents.GetAllActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns<IReadOnlyList<Consent>>(_ => throw new InvalidOperationException("store down"));
        var svc = Wp0.Service(Wp0.Tables(OrdersA), consents);
        var user = Wp0.Context(Wp0.User("S-A-USER"));

        (await svc.ListDatasetsAsync(user)).ShouldBeEmpty();
        (await svc.GetDatasetDetailAsync(OrdersA.Identifier, user)).ShouldBeNull();
        (await svc.SearchCatalogAsync("orders", null, user)).ShouldBeEmpty();
    }

    // Thin holder so the tuple stays readable.
    internal sealed record CatalogDiscoveryServiceTestHandle(Autheris.Application.Catalog.Services.CatalogDiscoveryService Inner);
}
