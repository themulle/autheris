namespace Autheris.Tests.Unit.VirtualFilters.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedServiceHarness;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

/// <summary>
/// F-GOV-14 WI-8 (AC-8.5, ST-25): through the real pipeline the authorized keys reach the connector as the batch
/// argument, a connector that ignores them still yields only authorized rows, and a pushdown argument can never
/// override an argument the gateway already set.
/// </summary>
public sealed class FederatedVirtualFilterPushdownTests
{
    private static readonly TableMetadata Erp = SqlTable("erp", "public", "orders", "id", "customer_id");

    private const string Join = "SELECT c.id, c.name FROM crm_api.public.customers c JOIN erp.public.orders o ON o.customer_id = c.id";

    private static TableMetadata Crm(string param = "ids")
    {
        var table = HttpTable("crm_api", "public", "customers", "id", "name");
        return WithEndpoint(table, new HttpEndpointDescriptor
            {
                BaseUrl = "https://api.example.internal",
                PathTemplate = "/customers",
                BatchType = HttpBatchType.QueryParameterList,
                BatchParamName = param,
                PrimaryKeyField = "id",
                CompleteResponse = true
            });
    }

    private static TableMetadata PathCrm() => WithEndpoint(
        HttpTable("crm_api", "public", "customers", "id", "name"),
        new HttpEndpointDescriptor
        {
            BaseUrl = "https://api.example.internal",
            PathTemplate = "/customers/{id}",
            BatchType = HttpBatchType.ParallelSingleRequests,
            BatchParamName = "ids",
            PrimaryKeyField = "id",
            CompleteResponse = true
        });

    private static (StubTableConnector Crm, Pipeline Pipeline) Setup(string param = "ids", bool path = false)
    {
        var crmTable = path ? PathCrm() : Crm(param);
        var crm = new StubTableConnector("crm_api",
            [Row(("id", "1"), ("name", "A")), Row(("id", "2"), ("name", "B")), Row(("id", "3"), ("name", "C")), Row(("id", "4"), ("name", "D"))]);
        var erp = new StubTableConnector("erp", [Row(("id", "10"), ("customer_id", "1")), Row(("id", "11"), ("customer_id", "2")), Row(("id", "12"), ("customer_id", "3"))]);
        var keys = new FakeKeySetProvider().With("vf_customers", ["1"], ["3"]);
        var pipeline = Build(
            [(crmTable, crm), (Erp, erp)],
            Consents(Allow(crmTable.Identifier), Allow(Erp.Identifier)),
            AliceSnapshot("crm_api.*.*", "crm_api.public.customers"),
            keys);
        return (crm, pipeline);
    }

    [Fact]
    public async Task Scan_ConnectorReceivesTheAuthorizedKeysAsTheBatchArgument_AndAnUpstreamThatIgnoresThemStillYieldsOnlyAuthorizedRows()
    {
        var (crm, pipeline) = Setup();

        var rows = await pipeline.RunAsync(Join);

        rows.Select(r => (string)r["id"]!).OrderBy(i => i, StringComparer.Ordinal).ShouldBe(["1", "3"]);   // the stub returned 1..4
        crm.UpstreamCalls.ShouldBe(1);
        ((IEnumerable<object>)crm.LastSession!.Arguments["ids"]!).Cast<string>().ShouldBe(["1", "3"]);
    }

    [Fact]
    public async Task PointLookupHit_PushesOnlyTheAuthorizedQueriedKey()
    {
        // ST-25: 2 is queried but not authorized and is never sent upstream.
        var (crm, pipeline) = Setup();

        var rows = await pipeline.RunAsync(Join + " WHERE c.id IN ('1', '2')");

        rows.Select(r => (string)r["id"]!).ShouldBe(["1"]);
        ((IEnumerable<object>)crm.LastSession!.Arguments["ids"]!).Cast<string>().ShouldBe(["1"]);
    }

    [Fact]
    public async Task PushdownArgumentThatCollidesWithAGatewayArgument_IsDenied_ConnectorNeverCalled()
    {
        // AC-8.5: 'limit' is set by the gateway; a binding cannot overwrite it through the batch parameter name.
        var (crm, pipeline) = Setup(param: "limit");

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => pipeline.RunAsync(Join));

        ex.ErrorCode.ShouldBe("VF_PUSHDOWN_ARGUMENT_CONFLICT");
        crm.UpstreamCalls.ShouldBe(0);
    }

    [Fact]
    public async Task PathLookup_UpstreamIgnoresTheKey_OneRequestPerKey_ExactlyOneRowPerAuthorizedKey()
    {
        // CR-01: the stub answers every request with all four rows (it ignores the key); the result is still 1 and 3, once each.
        var (crm, pipeline) = Setup(path: true);

        var rows = await pipeline.RunAsync(Join);

        rows.Select(r => (string)r["id"]!).OrderBy(i => i, StringComparer.Ordinal).ShouldBe(["1", "3"]);
        crm.UpstreamCalls.ShouldBe(2);
        crm.LastSession!.Arguments.ShouldNotContainKey("ids");   // the connector never sees the batch argument (it would fan out itself)
    }

    [Fact]
    public async Task PathLookup_FullScan_IsDenied_ConnectorNeverCalled()
    {
        var crmTable = PathCrm();
        var crm = new StubTableConnector("crm_api", [Row(("id", "1"), ("name", "A"))]);
        var erp = new StubTableConnector("erp", [Row(("id", "10"), ("customer_id", "1"))]);
        var pipeline = Build(
            [(crmTable, crm), (Erp, erp)],
            Consents(Allow(crmTable.Identifier), Allow(Erp.Identifier)),
            AliceSnapshot("crm_api.*.*", "crm_api.public.customers"),
            new FakeKeySetProvider().With("vf_customers", ["1"]),
            federation: new VirtualFilterFederationOptions { PushdownEnabled = false });

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => pipeline.RunAsync(Join));

        ex.ErrorCode.ShouldBe("VF_PATH_TEMPLATE_UNFILLABLE");
        crm.UpstreamCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PathLookup_PointLookupOnThePlaceholderColumn_StaysAVirtualFilterLookup_NotAnOperationArgument()
    {
        // The path placeholder {id} is bound to the virtual-filter key; WHERE c.id = '1' must not be claimed as a table
        // argument that then collides with the lookup argument.
        var (crm, pipeline) = Setup(path: true);

        var rows = await pipeline.RunAsync(Join + " WHERE c.id = '1'");

        rows.Select(r => (string)r["id"]!).ShouldBe(["1"]);
        crm.UpstreamCalls.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PathLookup_PointLookupOfAnUnauthorizedKey_IsZeroRows_ConnectorNeverCalled()
    {
        var (crm, pipeline) = Setup(path: true);

        var rows = await pipeline.RunAsync(Join + " WHERE c.id = '2'");

        rows.ShouldBeEmpty();
        crm.UpstreamCalls.ShouldBe(0);
    }

    private static (StubTableConnector Crm, Pipeline Pipeline) SetupQueryParameterTable(params string[] columns)
    {
        var table = WithEndpoint(
            HttpTable("crm_api", "public", "customers", columns),
            new HttpEndpointDescriptor
            {
                BaseUrl = "https://api.example.internal",
                PathTemplate = "/customers",
                BatchType = HttpBatchType.QueryParameterList,
                BatchParamName = "ids",
                PrimaryKeyField = "id",
                CompleteResponse = true,
                Parameters =
                [
                    new HttpEndpointParameter("ids", HttpParameterLocation.Query),
                    new HttpEndpointParameter("region", HttpParameterLocation.Query)
                ]
            });
        var crm = new StubTableConnector("crm_api",
            [
                Row(("id", "1"), ("name", "A"), ("ids", "x")), Row(("id", "2"), ("name", "B"), ("ids", "x")),
                Row(("id", "3"), ("name", "C"), ("ids", "y")), Row(("id", "4"), ("name", "D"), ("ids", "x"))
            ]);
        var erp = new StubTableConnector("erp", [Row(("id", "10"), ("customer_id", "1")), Row(("id", "11"), ("customer_id", "3"))]);
        var pipeline = Build(
            [(table, crm), (Erp, erp)],
            Consents(Allow(table.Identifier), Allow(Erp.Identifier)),
            AliceSnapshot("crm_api.*.*", "crm_api.public.customers"),
            new FakeKeySetProvider().With("vf_customers", ["1"], ["3"]));
        return (crm, pipeline);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OperationArgumentNotBoundByTheVirtualFilter_StillReachesTheConnectorAlongsideTheKeys()
    {
        var (crm, pipeline) = SetupQueryParameterTable("id", "name");

        var rows = await pipeline.RunAsync(Join + " WHERE c.region = 'eu'");

        rows.Select(r => (string)r["id"]!).OrderBy(i => i, StringComparer.Ordinal).ShouldBe(["1", "3"]);
        crm.LastSession!.Arguments["region"].ShouldBe("eu");
        ((IEnumerable<object>)crm.LastSession.Arguments["ids"]!).Cast<string>().ShouldBe(["1", "3"]);
    }
}
