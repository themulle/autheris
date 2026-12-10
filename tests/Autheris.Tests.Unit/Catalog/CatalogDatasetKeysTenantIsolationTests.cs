namespace Autheris.Tests.Unit.Catalog;

using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>A key or required-filter change (through PATCH catalog-settings) reaches only a table of the request tenant; foreign and unknown tables answer alike.</summary>
[Trait("Category", "Security")]
public sealed class CatalogDatasetKeysTenantIsolationTests
{
    private static readonly TableIdentifier Own = new("sales", "dbo", "orders");
    private static readonly TableIdentifier Foreign = new("hr", "dbo", "salaries");
    private static readonly TableIdentifier Shared = new("ref", "dbo", "countries");

    private readonly ITableMetadataRepository _tables = Substitute.For<ITableMetadataRepository>();
    private readonly InMemoryAuditWriter _audit = new();
    private readonly DatasetSettingsFakeStore _own = new(Own) { OwnerTenantId = "tenant-a", Columns = ["id"] };
    private readonly DatasetSettingsFakeStore _foreign = new(Foreign) { OwnerTenantId = "tenant-b", Columns = ["id"] };
    private readonly DatasetSettingsFakeStore _shared = new(Shared) { Columns = ["id"] };
    private readonly DatasetSettingsHarness.GovernanceStub _caps = new();

    public CatalogDatasetKeysTenantIsolationTests()
    {
        DatasetSettingsFakeStore.InstallAll(_tables, _own, _foreign, _shared);
        _tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>() is var id && (id.Equals(Own) || id.Equals(Foreign) || id.Equals(Shared)) ? id : (TableIdentifier?)null);
        _tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => new TableMetadata
            {
                Identifier = ci.Arg<TableIdentifier>(),
                Table = new Table { Id = Guid.NewGuid(), SourceName = ci.Arg<TableIdentifier>().Domain, SchemaName = ci.Arg<TableIdentifier>().Schema, TableName = ci.Arg<TableIdentifier>().TableName },
                Columns = [new TableColumn { ColumnName = "id" }]
            });
    }

    private static ClaimsPrincipal Governance() => Wp0.User("S-tgov", "tenant-a", ["GovernanceAdmin"]);

    private static ClaimsPrincipal ClusterAdmin() => Wp0.User("S-root", "tenant-a", ["ClusterAdmin"]);

    private async Task<(int Status, string Body)> PatchAsync(string id, string json, ClaimsPrincipal user, string query = "")
    {
        // A tenant administrator manages a dataset through ownership; the tenant rule of structural changes applies on top of it.
        var service = new DatasetCatalogAdminService(
            _tables, new OwnsEverything(), _audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Tenancy = TenancyShape.Multi.Options(), Catalog = new DataCatalogOptions { MaxTagsPerDataset = 32 } }),
            TimeProvider.System, null, _caps, null);
        var http = new DefaultHttpContext { User = user, RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        http.Request.QueryString = new QueryString(query);
        http.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(json));
        http.Features.Set(new Autheris.Domain.Audit.AuditContext());
        http.Request.Headers.IfMatch = "*";
        http.Response.Body = new MemoryStream();
        var result = await CatalogApiEndpoints.PatchDatasetCatalogSettingsHandler(id, http, service, CancellationToken.None);
        var response = new DefaultHttpContext { RequestServices = http.RequestServices };
        response.Response.Body = new MemoryStream();
        await result.ExecuteAsync(response);
        response.Response.Body.Position = 0;
        var body = await new StreamReader(response.Response.Body).ReadToEndAsync();
        body = System.Text.RegularExpressions.Regex.Replace(body, "\"(correlationId|traceId)\":\"[^\"]*\"", "\"$1\":\"x\"");
        return (response.Response.StatusCode, body);
    }

    private const string Keys = """{"keys":{"primaryKey":["id"]}}""";
    private const string Filters = """{"requiredFilters":{"requiredFilterColumns":["id"]}}""";

    [Theory]
    [InlineData(Keys)]
    [InlineData(Filters)]
    [InlineData("""{"state":"quarantined"}""")]
    public async Task Structural_ForeignTenantTable_Returns404LikeUnknown(string json)
    {
        var foreign = await PatchAsync("hr.dbo.salaries", json, Governance());
        var unknown = await PatchAsync("hr.dbo.nothere", json, Governance());

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.ShouldBe(unknown);
        _foreign.Commits.ShouldBe(0);
        _audit.Entries.ShouldNotContain(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.AdminSetDatasetState
            || e.EventType == Autheris.Domain.Audit.AuditEventTypes.CatalogKeyDefinitionChanged
            || e.EventType == Autheris.Domain.Audit.AuditEventTypes.CatalogRequiredFiltersChanged);
    }

    [Theory]
    [InlineData("""{"state":"quarantined"}""", "")]
    [InlineData("""{"tags":["x"],"state":"quarantined"}""", "")]
    [InlineData("""{"keys":{"primaryKey":["id"]}}""", "?dryRun=true")]
    [InlineData("""{"tags":["x"],"requiredFilters":{"requiredFilterColumns":["id"]}}""", "?dryRun=true")]
    public async Task Patch_StructuralFields_ByTenantAdminOnForeignTable_404_BodyIdenticalToUnknown(string json, string query)
    {
        var foreign = await PatchAsync("hr.dbo.salaries", json, Governance(), query);
        var unknown = await PatchAsync("hr.dbo.nothere", json, Governance(), query);

        foreign.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreign.Status.ShouldBe(unknown.Status);
        Encoding.UTF8.GetBytes(foreign.Body).ShouldBe(Encoding.UTF8.GetBytes(unknown.Body));
        _foreign.Commits.ShouldBe(0);
        _foreign.State.Catalog.Tags.ShouldBeEmpty();
    }

    [Fact]
    public async Task SetKeys_OwnTenantTable_Succeeds()
    {
        var result = await PatchAsync("sales.dbo.orders", Keys, Governance());

        result.Status.ShouldBe(StatusCodes.Status200OK, result.Body);
        _own.Commits.ShouldBe(1);
        _own.State.Keys.PrimaryKey.ShouldBe(["id"]);
    }

    [Fact]
    public async Task SetKeys_SharedTable_TenantBoundAdmin_Returns404LikeUnknown()
    {
        var shared = await PatchAsync("ref.dbo.countries", Keys, Governance());
        var unknown = await PatchAsync("ref.dbo.nothere", Keys, Governance());

        shared.Status.ShouldBe(StatusCodes.Status404NotFound);
        shared.ShouldBe(unknown);
        _shared.Commits.ShouldBe(0);
    }

    [Fact]
    public async Task SetKeys_SharedTable_ClusterAdmin_Succeeds()
    {
        var result = await PatchAsync("ref.dbo.countries", Keys, ClusterAdmin());

        result.Status.ShouldBe(StatusCodes.Status200OK);
        _shared.Commits.ShouldBe(1);
    }

    [Fact]
    public async Task SetKeys_ForeignTenantTable_ClusterAdminWithoutTenantSelection_Returns404()
    {
        var result = await PatchAsync("hr.dbo.salaries", Keys, ClusterAdmin());

        result.Status.ShouldBe(StatusCodes.Status404NotFound);
        _foreign.Commits.ShouldBe(0);
    }

    private sealed class OwnsEverything : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) => Task.FromResult(true);
    }
}
