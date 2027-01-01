namespace Autheris.Tests.Unit.Catalog;

using Autheris.Tests.Common;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// #138 INC-1 P2: REST and MCP discovery run through one <see cref="ICatalogVisibilityService"/> (SEC-CAT138-03, -06, -07, -09, -13, -14,
/// -15, -16; T-CAT138-06..08, -10..12).
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogChannelMigrationTests
{
    private static readonly TableMetadata Ok = Wp0.Table("sales", "ok_t", "Visible", ["id", "amount"]);
    private static readonly TableMetadata Inactive = Wp0.Table("sales", "inactive_t", "Inactive", ["id"], active: false);
    private static readonly TableMetadata Foreign = Wp0.Table("sales", "foreign_t", "Other tenant", ["id"]);

    private static GatewayOptions Opts() => new()
    {
    };

    private static IConsentRepository ConsentsFor(string sid, params TableMetadata[] tables) =>
        Wp0.Consents(tables.Select(t => Wp0.Allow(t.Identifier, sid, "id")).ToArray());

    private static (McpDatasetCatalog Mcp, CatalogDiscoveryService RestService, ICatalogVisibilityService Service) Channels(
        ITableMetadataRepository tables, IConsentRepository consents, GatewayOptions options,
        IGraphQlCatalogMap? graphQl = null, ICatalogVisibilityService? serviceOverride = null)
    {
        var service = serviceOverride ?? CatalogVisibilityTestFactory.Create(tables, consents, options);
        var mcp = new McpDatasetCatalog(
            tables, consents, Substitute.For<IGatewayExecutionService>(), Substitute.For<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            options: Options.Create(options), graphQlMap: graphQl, visibilityService: service);
        var rest = new CatalogDiscoveryService(
            tables, global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(Substitute.For<IAuditLogRepository>()), Options.Create(options), service);
        return (mcp, rest, service);
    }

    private static string Normalise(string message, string name) => message.Replace(name, "X", StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-06 / SEC-CAT138-09
    // ------------------------------------------------------------------------------------------------------------------------------

    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-07 / SEC-CAT138-08
    // ------------------------------------------------------------------------------------------------------------------------------

    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-08 / SEC-CAT138-03
    // ------------------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task RestSubjectDifferentFromPrincipalSid_StricterOfBoth_Empty_T_CAT138_08()
    {
        var tables = Wp0.Tables(Ok);
        var consents = ConsentsFor("S-USER", Ok);
        var (_, rest, _) = Channels(tables, consents, Opts());
        var principal = Wp0.User("S-USER");
        var forged = new RequestContext(new Sid("S-OTHER"), User: principal);

        (await rest.ListDatasetsAsync(forged)).ShouldBeEmpty();
        (await rest.GetDatasetDetailAsync(Ok.Identifier, forged)).ShouldBeNull();
    }

    [Fact]
    public async Task RestDetail_ListsNoDiscoveryHiddenColumn_EvenWhenGranted()
    {
        var withHidden = Ok with
        {
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "fraud_score", DataType = "int", DiscoveryHidden = true }
            ]
        };
        var tables = Wp0.Tables(withHidden);
        var consents = Wp0.Consents(Wp0.Allow(withHidden.Identifier, "S-USER", "id", "fraud_score"));
        var options = Opts();
        // The detail resolves the caller's column levels from the caller's consents: the service needs the consent repository.
        var rest = new CatalogDiscoveryService(
            tables, global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(Substitute.For<IAuditLogRepository>()), Options.Create(options),
            CatalogVisibilityTestFactory.Create(tables, consents, options), consentRepository: consents);

        var granted = await rest.GetDatasetDetailAsync(withHidden.Identifier, new RequestContext(new Sid("S-USER"), User: Wp0.User("S-USER")));
        var admin = await rest.GetDatasetDetailAsync(withHidden.Identifier, new RequestContext(new Sid("S-ADMIN"), User: Wp0.User("S-ADMIN", ["GovernanceAdmin"])));

        granted.ShouldNotBeNull();
        granted.Columns.Select(c => c.Name).ShouldBe(["id"]);
        admin.ShouldNotBeNull();
        admin.Columns.Select(c => c.Name).ShouldBe(["id"]);
    }

    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-10 / SEC-CAT138-15 (Summary: no columns, no samples)
    // ------------------------------------------------------------------------------------------------------------------------------




    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-11
    // ------------------------------------------------------------------------------------------------------------------------------

    // ------------------------------------------------------------------------------------------------------------------------------
    // T-CAT138-12
    // ------------------------------------------------------------------------------------------------------------------------------

    // ------------------------------------------------------------------------------------------------------------------------------
    // SEC-CAT138-14 (REST/MCP part): no SID, nothing visible, nothing read
    // ------------------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("ClusterAdmin")]
    [InlineData("GovernanceAdmin")]
    [InlineData("Subject")]
    public async Task NameOnlyPrincipal_NoSid_Empty_AllChannels(string role)
    {
        var tables = Wp0.Tables(Ok);
        var consents = Wp0.Consents();
        var (mcp, rest, _) = Channels(tables, consents, Opts());
        var nameOnly = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, "alice"), new Claim(ClaimTypes.Role, role), new Claim("tenant_id", "tenant-a")], "Bearer"));
        tables.ClearReceivedCalls();
        consents.ClearReceivedCalls();

        (await rest.ListDatasetsAsync(new RequestContext(nameOnly))).ShouldBeEmpty();
        (await rest.GetDatasetDetailAsync(Ok.Identifier, new RequestContext(nameOnly))).ShouldBeNull();
        (await mcp.ListDatasetsAsync(nameOnly)).Total.ShouldBe(0);
        await Should.ThrowAsync<TableNotFoundException>(() => mcp.DescribeDatasetAsync(nameOnly, "sales.dbo.ok_t"));

        await tables.DidNotReceiveWithAnyArgs().GetAllTablesAsync(default);
        await tables.DidNotReceiveWithAnyArgs().GetTableMetadataAsync(default!, default);
        await consents.DidNotReceiveWithAnyArgs().GetAllActiveConsentsForSubjectsAsync(default!, default, default, default);
    }

    // ------------------------------------------------------------------------------------------------------------------------------
    // Section 5 MCP tests
    // ------------------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task MissingVisibilityService_Empty()
    {
        var tables = Wp0.Tables(Ok);
        var consents = ConsentsFor("S-USER", Ok);
        var mcp = new McpDatasetCatalog(
            tables, consents, Substitute.For<IGatewayExecutionService>(), Substitute.For<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(), options: Options.Create(Opts()));
        var rest = new CatalogDiscoveryService(tables, global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(Substitute.For<IAuditLogRepository>()), Options.Create(Opts()));
        var user = Wp0.User("S-USER");

        (await mcp.ListDatasetsAsync(user)).Total.ShouldBe(0);
        await Should.ThrowAsync<TableNotFoundException>(() => mcp.DescribeDatasetAsync(user, "sales.dbo.ok_t"));
        (await rest.ListDatasetsAsync(Wp0.Context(user))).ShouldBeEmpty();
        (await rest.GetDatasetDetailAsync(Ok.Identifier, Wp0.Context(user))).ShouldBeNull();
    }

    [Fact]
    public async Task AuthBypass_Unchanged_WholeCatalog_ServiceNeverCalled_NoWidenedShaping()
    {
        var unmarked = Wp0.Table("sales", "unmarked_t", "U", ["id"]) with { CatalogView = CatalogView.Unmarked };
        var spy = Substitute.For<ICatalogVisibilityService>();
        var options = new GatewayOptions { Insecure = new InsecureGettingStartedOptions { danger_bypass_mcp_auth = true } };
        var mcp = new McpDatasetCatalog(
            Wp0.Tables(Ok, unmarked), Wp0.Consents(), Substitute.For<IGatewayExecutionService>(), Substitute.For<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            options: Options.Create(options), visibilityService: spy);
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        (await mcp.ListDatasetsAsync(anonymous)).Total.ShouldBe(2);
        (await mcp.DescribeDatasetAsync(anonymous, "sales.dbo.ok_t")).Id.ShouldBe("sales.dbo.ok_t");
        await spy.DidNotReceiveWithAnyArgs().GetVisibleAsync(default!, default, default);
        await spy.DidNotReceiveWithAnyArgs().FindVisibleAsync(default!, default, default);
    }

}
