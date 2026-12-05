namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Tests.Unit.Catalog;
using Shouldly;
using TrinoSqlEngine.Functions;
using Xunit;
using static FunctionReferenceFixtures;

public sealed class WebSqlFunctionReferenceServiceTests
{
    private static readonly TableMetadataSet Crm = new();

    private sealed class TableMetadataSet
    {
        public Autheris.Domain.Model.TableMetadata Pg { get; } = SqlTable("crm", "orders");
        public Autheris.Domain.Model.TableMetadata MsSql { get; } = SqlTable("erp", "invoices", "SqlServer");
        public Autheris.Domain.Model.TableMetadata Http { get; } = HttpTable("web", "pages");
        public Autheris.Domain.Model.TableMetadata Secret { get; } = SqlTable("hr", "salaries");
        public Autheris.Domain.Model.TableMetadata Foreign { get; } = SqlTable("other", "secrets");
    }

    private static (Autheris.Application.Sql.Functions.WebSqlFunctionReferenceService Service, MutableMonitor Monitor) Rig() =>
        Create([Crm.Pg, Crm.MsSql, Crm.Http, Crm.Secret, Crm.Foreign], [Crm.Pg, Crm.MsSql, Crm.Http]);

    private static async Task<string> DenialAsync(string[] sources)
    {
        var (service, _) = Rig();
        var ex = await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ResolveAsync(sources, User(), Tenant, default));
        return ex.Message;
    }

    [Fact]
    public async Task NoSources_ReturnsCoreOnly()
    {
        var (service, _) = Rig();
        var set = await service.ResolveAsync([], User(), Tenant, default);
        set.Functions.ShouldNotBeEmpty();
        set.Functions.ShouldAllBe(f => f.Scope == SqlFunctionScope.Core);
    }

    [Fact]
    public async Task SingleSqlSource_ListsDialectFunctions()
    {
        var (service, _) = Rig();
        var set = await service.ResolveAsync(["erp"], User(), Tenant, default);
        set.Functions.ShouldContain(f => f.Name == "dateadd" && f.Scope == SqlFunctionScope.Source);
    }

    [Fact]
    public async Task TwoSources_AreFederated_NoDialectOnlyFunction()
    {
        var (service, _) = Rig();
        var set = await service.ResolveAsync(["erp", "crm"], User(), Tenant, default);
        set.Functions.ShouldNotContain(f => f.Name == "dateadd");
    }

    [Fact]
    public async Task NonSqlSource_ListsFederatedSet()
    {
        var (service, _) = Rig();
        var set = await service.ResolveAsync(["web"], User(), Tenant, default);
        set.Functions.ShouldNotContain(f => f.Name == "dateadd");
        set.Functions.ShouldAllBe(f => f.Federated);
    }

    [Fact]
    public async Task OptionsReload_ChangesTheETag()
    {
        var (service, monitor) = Rig();
        var before = await service.ResolveAsync(["erp"], User(), Tenant, default);
        monitor.CurrentValue = Options("strpos");
        var after = await service.ResolveAsync(["erp"], User(), Tenant, default);
        after.ETag.ShouldNotBe(before.ETag);
        after.Functions.ShouldContain(f => f.Name == "strpos" && f.Instance);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownInvisibleAndPartiallyInvisibleSources_ThrowIdenticalException()
    {
        var unknown = await DenialAsync(["nonexistent"]);
        var invisible = await DenialAsync(["hr"]);
        var partial = await DenialAsync(["crm", "hr"]);
        var malformed = await DenialAsync(["a.b"]);

        new[] { invisible, partial, malformed }.ShouldAllBe(m => m == unknown);
        unknown.ShouldBe(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
        unknown.ShouldNotContain("hr");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OtherTenantSource_IsIndistinguishableFromUnknown()
    {
        var unknown = await DenialAsync(["nonexistent"]);
        var other = await DenialAsync(["other"]);
        other.ShouldBe(unknown);

        // A consent of another tenant does not make the source visible.
        var catalog = new[] { Crm.Foreign };
        var repo = Wp0.Tables(catalog);
        var consents = Wp0.Consents(Wp0.Allow(Crm.Foreign.Identifier, "S-1-5-21-USER", Wp0.TenantB, "id"));
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(catalog);
        var service = new Autheris.Application.Sql.Functions.WebSqlFunctionReferenceService(
            repo, visibility.Discovery, visibility.DecisionPoint, new MutableMonitor(Options()), consents);
        var ex = await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ResolveAsync(["other"], User(), Tenant, default));
        ex.Message.ShouldBe(unknown);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SourceOutsideDataSourceAllowlist_IsDenied()
    {
        // Consent exists but discovery (the allowlist and policy filter) does not list the source.
        var (service, _) = Create([Crm.Secret], [Crm.Secret], discovered: []);
        var ex = await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ResolveAsync(["hr"], User(), Tenant, default));
        ex.Message.ShouldBe(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OverLimitSourcesOrNames_UseSameDenial()
    {
        var expected = TrinoMetadataQueryHandler.FunctionSourceDeniedMessage;
        (await DenialAsync([.. Enumerable.Range(0, 17).Select(i => "s" + i)])).ShouldBe(expected);
        (await DenialAsync([new string('a', 129)])).ShouldBe(expected);
        (await DenialAsync([""])).ShouldBe(expected);
        (await DenialAsync(["crm;drop"])).ShouldBe(expected);
        (await DenialAsync(["crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm", "crm"])).ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TwoUsersSameSources_GetIdenticalSetAndEtag()
    {
        var (service, _) = Rig();
        var a = await service.ResolveAsync(["crm", "erp"], User(), Tenant, default);
        var b = await service.ResolveAsync(["ERP", "crm"], User(), Tenant, default);
        b.ETag.ShouldBe(a.ETag);
        b.Functions.Select(f => f.Name).ShouldBe(a.Functions.Select(f => f.Name));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShowAsync_UsesTheSameVisibilityAndRows()
    {
        var (service, _) = Rig();
        var result = await service.ShowAsync("SHOW FUNCTIONS FROM erp LIKE 'dateadd'", User(), Tenant, null, default);
        result.Rows.ShouldNotBeEmpty();
        result.Rows.ShouldAllBe(r => (string)r["Function"]! == "dateadd" && (string)r["Scope"]! == "source");
        await Should.ThrowAsync<WebSqlTableDeniedException>(() => service.ShowAsync("SHOW FUNCTIONS FROM hr", User(), Tenant, null, default));
    }
}
