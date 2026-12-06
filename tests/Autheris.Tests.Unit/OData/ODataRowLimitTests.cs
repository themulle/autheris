namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.OData;
using Autheris.Application.Tenancy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>#1556 C3/C4: Gateway:RowLimits:OData bounds $top and a server cap below the requested $top is signalled.</summary>
public sealed class ODataRowLimitTests
{
    private static readonly TableIdentifier Plain = new("erp", "main", "invoices");
    private static readonly Dictionary<string, ColumnAccessLevel> Access = new(System.StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear };

    private static ClaimsPrincipal User() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ANALYST"), new Claim("tenant_id", "erp")], "Test"));

    private static (ODataHandler Handler, StubGatewayExecutionService Execution) Create(int availableRows, ChannelRowLimitOptions? limits)
    {
        var rows = Enumerable.Range(1, availableRows)
            .Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["id"] = i })
            .ToList();
        var execution = StubGatewayExecutionService.WithPage(new TableQueryPage(rows, TableAccessDecision.Allowed(Plain, Access), null, false));
        var handler = new ODataHandler(
            new InMemoryTableMetadataRepository(),
            execution,
            NullLogger<ODataHandler>.Instance,
            new TestHostEnvironment(Environments.Production),
            new MemoryCache(new MemoryCacheOptions { SizeLimit = 10 * 1024 * 1024 }),
            StaticCatalogVersionProvider.Instance,
            new TenantResolver(() => new TenancyOptions(), null, NullLogger<TenantResolver>.Instance),
            PermissiveDataSourceOptionsResolver.Instance,
            new IngressTransportContext(),
            DenyAllODataQueryPolicyEnforcer.Instance)
        {
            RowLimits = limits ?? new ChannelRowLimitOptions()
        };
        return (handler, execution);
    }

    private static Task<ODataQueryResult> Query(ODataHandler handler, int? top) =>
        handler.ExecuteEntitySetQueryAsync(User(), "https://gw/odata/v4", Plain, top: top, skip: null, select: null, includeCount: false, headers: null);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Top_AboveConfiguredMax_IsClamped()
    {
        var (handler, execution) = Create(availableRows: 500, new ChannelRowLimitOptions { MaxAllowedRows = 50 });

        var result = await Query(handler, top: 200);

        result.StatusCode.ShouldBe(200);
        execution.LastPageRequest!.First.ShouldBe(51);
        ((IReadOnlyList<IReadOnlyDictionary<string, object?>>)((IReadOnlyDictionary<string, object?>)result.Payload)["value"]!).Count.ShouldBe(50);
        result.Truncated.ShouldBeTrue();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(0)]
    [InlineData(-5)]
    public async Task RowLimits_NonPositiveMax_FallsBackToDefault(int configured)
    {
        var (handler, execution) = Create(availableRows: 3, new ChannelRowLimitOptions { MaxAllowedRows = configured });

        await Query(handler, top: 50_000);

        execution.LastPageRequest!.First.ShouldBe(1001);
    }

    [Fact]
    public async Task Defaults_KeepTodaysPageSizes()
    {
        var (handler, execution) = Create(availableRows: 3, limits: null);

        await Query(handler, top: null);
        execution.LastPageRequest!.First.ShouldBe(101);

        await Query(handler, top: 5000);
        execution.LastPageRequest!.First.ShouldBe(1001);
    }

    [Fact]
    public async Task ConfiguredDefault_AppliesWithoutTop_AndServerPagingIsNoTruncation()
    {
        var (handler, execution) = Create(availableRows: 500, new ChannelRowLimitOptions { DefaultMaxRows = 20 });

        var result = await Query(handler, top: null);

        execution.LastPageRequest!.First.ShouldBe(21);
        result.Truncated.ShouldBeFalse();
        ((IReadOnlyDictionary<string, object?>)result.Payload).ShouldContainKey("@odata.nextLink");
    }

    [Theory]
    [InlineData(10, 500)]
    [InlineData(200, 5)]
    public async Task NoTruncation_WhenTopFitsOrNoFurtherRowsExist(int top, int available)
    {
        var (handler, _) = Create(available, new ChannelRowLimitOptions { MaxAllowedRows = 50 });

        var result = await Query(handler, top);

        result.Truncated.ShouldBeFalse();
    }
}
