using Autheris.Tests.Parity.Infrastructure;
using Xunit.Sdk;

namespace Autheris.Tests.Parity.Products;

/// <summary>
/// Cross-channel parity rows P1..P13 of data products against a PostgreSQL container host (see <see cref="ParityProductHostFixture"/>). Each row reads
/// one seeded product through WebSQL, REST, Trino, MCP, GraphQL and OData (procedures through REST and MCP) and compares the decision, the columns, the
/// masking state and the rows with the same oracle. GraphQL and OData have no product routing: their allowed cells are registered known gaps; their
/// security cells hold either exactly or by rejecting without a row, and never carry a gap.
/// </summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
[Collection(ParityProductCollection.Name)]
public sealed class DataProductParityTests(ParityProductHostFixture host) : ParityTestBase
{
    private static readonly string[] SalesColumns = ["id", "region", "amount"];
    private static readonly string[] ProcedureColumns = ["id", "region", "qty"];

    private readonly DataProductChannels _channels = new(host);

    private static bool RoutesProducts(string channel) => channel is not ("GraphQl" or "OData");

    private Task Cell(string row, string channel, string capability, ParityAspect aspect, Func<Task> body) => ParityCell.RunAsync(
        new ParityCellInfo("products", channel, capability, row, "postgres", GapId: aspect == ParityAspect.Security ? null : DataProductKnownGaps.For(row, channel), Aspect: aspect),
        body);

    /// <summary>
    /// A channel with product routing must return what the oracle allows. A channel without it (GraphQL, OData) is pinned to today's behaviour: the product
    /// read is rejected without a row exactly like a read of a product that never existed, and a control read of a granted base table proves the
    /// rejection is no transport or authentication artefact. The cell turns red once product routing ships and has to be converted.
    /// </summary>
    private async Task AssertAllowedAsync(string channel, string key, ProductExpectation expected, bool pinNonRouting)
    {
        if (pinNonRouting && !RoutesProducts(channel))
        {
            await AssertRejectedLikeMissingAsync(channel, key);
            return;
        }

        DataProductAssert.Allowed(await _channels.ReadAsync(channel, host[key], expected.Columns), expected);
    }

    private async Task AssertDeniedAsync(string channel, string key)
    {
        if (!RoutesProducts(channel))
        {
            await AssertRejectedLikeMissingAsync(channel, key);
            return;
        }

        var read = await _channels.ReadAsync(channel, host[key], SalesColumns);
        var neverExisted = await _channels.ReadAsync(channel, host.Missing, SalesColumns);
        DataProductAssert.Denied(read, neverExisted);
    }

    private async Task AssertRejectedLikeMissingAsync(string channel, string key)
    {
        host.RequireSeeded("control");
        DataProductAssert.ControlReadable(await _channels.ControlReadAsync(channel));
        // a channel without product routing rejects whether or not the seeding of the product succeeded: the identity alone is enough
        var read = await _channels.ReadAsync(channel, host.Identity(key), SalesColumns);
        var neverExisted = await _channels.ReadAsync(channel, host.Missing, SalesColumns);
        DataProductAssert.Denied(read, neverExisted);
    }

    /// <summary>
    /// A product that cannot be served (stale, or its load failed) is rejected without a row. A 5xx is a hard failure raised by the shared
    /// <c>RobinClient.Checked</c> / <c>ParityAssert.NoServerError</c> invariant, not here. Where there is no product routing the answer must equal the one
    /// for a product that never existed.
    /// </summary>
    private async Task AssertUnservableAsync(string channel, string key)
    {
        if (!RoutesProducts(channel))
        {
            await AssertRejectedLikeMissingAsync(channel, key);
            return;
        }

        DataProductAssert.Denied(await _channels.ReadAsync(channel, host[key], SalesColumns));
    }

    /// <summary>
    /// P0: the host wires the table cache and the product loading on its own (issue #1645). Registered gap: the fixture registers them for the other
    /// cells until the host does.
    /// </summary>
    [ParityFact]
    public Task P0_host_wires_product_loading() => ParityCell.RunAsync(
        new ParityCellInfo("products", "Host", "P0", "host_wires_product_loading", "postgres", GapId: DataProductKnownGaps.For("P0", "Host")),
        () =>
        {
            if (!host.HostWiresProductLoading)
            {
                throw new XunitException("The host did not register ProductLoadService: the table cache is enabled by configuration but not registered (#1645).");
            }

            return Task.CompletedTask;
        });

    /// <summary>
    /// P0: a product without explicit limits can be loaded (#1646). Registered gap: the default load limit of 1,000,000 rows exceeds the statement cost
    /// ceiling, so the load fails; every fixture product therefore carries an explicit row limit.
    /// </summary>
    [ParityFact]
    public Task P0_default_limits_product_loads() => ParityCell.RunAsync(
        new ParityCellInfo("products", "Host", "P0", "default_limits", "postgres", GapId: DataProductKnownGaps.For("P0b", "Host")),
        () =>
        {
            if (!host.DefaultLimitsProductLoads)
            {
                throw new XunitException($"A product without explicit limits did not load (#1646): {host.DefaultLimitsOutcome}");
            }

            return Task.CompletedTask;
        });

    /// <summary>
    /// P0: the definer of a product loads its base objects without a consent of its own principal (#1653). Registered gap: the stage-1 read re-decides
    /// the base objects for the principal <c>product:&lt;id&gt;</c>, so the fixture grants that principal until the issue is fixed.
    /// </summary>
    [ParityFact]
    public Task P0_definer_loads_without_base_grant() => ParityCell.RunAsync(
        new ParityCellInfo("products", "Host", "P0", "definer_no_base_grant", "postgres", GapId: DataProductKnownGaps.For("P0c", "Host")),
        () =>
        {
            if (!host.DefinerLoadsWithoutBaseGrant)
            {
                throw new XunitException($"A product did not load without a base grant of its definer (#1653): {host.DefinerOutcome}");
            }

            return Task.CompletedTask;
        });

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P1_view_schedule_single_source(string channel) => Cell("P1", channel, "view_schedule_single_source", ParityAspect.None,
        () => AssertAllowedAsync(channel, "p1", new ProductExpectation(SalesColumns, [], ProductExpectation.SalesIds()), pinNonRouting: false));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P2_view_over_two_sources(string channel) => Cell("P2", channel, "view_over_two_sources", ParityAspect.None,
        // the join keeps the ids both seeds hold: the rows of the second source
        () => AssertAllowedAsync(channel, "p2", new ProductExpectation(SalesColumns, [], Seed.ParitySeed.SecondSales.Select(s => s.Id).Order().ToList()), pinNonRouting: false));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P3_no_product_grant(string channel) => Cell("P3", channel, "no_product_grant", ParityAspect.Security,
        () => AssertDeniedAsync(channel, "p3"));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P4_caller_denied_on_a_base_object_but_granted_on_the_product(string channel) => Cell("P4", channel, "base_denied_product_granted", ParityAspect.Security,
        () => AssertAllowedAsync(channel, "p4", new ProductExpectation(SalesColumns, [], ProductExpectation.SalesIds()), pinNonRouting: true));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P5_PII_class_masked_column(string channel) => Cell("P5", channel, "pii_masked_column", ParityAspect.Security,
        () => AssertAllowedAsync(channel, "p5", new ProductExpectation(SalesColumns, ["amount"], ProductExpectation.SalesIds()), pinNonRouting: true));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P6_clear_eligible_column_with_a_Clear_rule_on_the_grant(string channel) => Cell("P6", channel, "clear_eligible_clear_rule", ParityAspect.None,
        () => AssertAllowedAsync(channel, "p6", new ProductExpectation(SalesColumns, [], ProductExpectation.SalesIds()), pinNonRouting: false));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P7_row_policy_on_the_product(string channel) => Cell("P7", channel, "row_policy_on_product", ParityAspect.Security,
        () => AssertAllowedAsync(channel, "p7", new ProductExpectation(SalesColumns, [], ProductExpectation.SalesIds(s => s.Region == "North")), pinNonRouting: true));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P8_stale_beyond_MaxStaleness(string channel) => Cell("P8", channel, "stale_beyond_max_staleness", ParityAspect.None,
        () => AssertUnservableAsync(channel, "p8"));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P9_product_over_a_product(string channel) => Cell("P9", channel, "product_over_product", ParityAspect.None,
        // fail closed: the product is refused at creation or its load fails; either way no channel returns a row
        async () =>
        {
            if (host.P9Outcome.StartsWith("created and loaded", StringComparison.Ordinal))
            {
                throw new XunitException($"P9 precondition broken: the load of a product over a product must fail (outcome: {host.P9Outcome}).");
            }

            try
            {
                await AssertUnservableAsync(channel, "p9");
            }
            catch (XunitException ex)
            {
                throw new XunitException($"{ex.Message} (P9 outcome: {host.P9Outcome})");
            }
        });

    [ParityTheory]
    [InlineData("Rest")]
    [InlineData("Mcp")]
    public Task P10_procedure_declared_read_with_an_execute_grant(string channel) => Cell("P10", channel, "procedure_read_execute_grant", ParityAspect.None,
        async () => DataProductAssert.Allowed(
            await _channels.CallProcedureAsync(channel, host["p10"].Name, new Dictionary<string, object?> { ["p_region"] = "North" }),
            new ProductExpectation(ProcedureColumns, [], ProductExpectation.SalesIds(s => s.Region == "North"))));

    [ParityTheory]
    [InlineData("Rest")]
    [InlineData("Mcp")]
    public Task P11_procedure_declared_write_with_a_write_execute_grant(string channel) => Cell("P11", channel, "procedure_write_execute_grant", ParityAspect.None,
        async () =>
        {
            var read = await _channels.CallProcedureAsync(channel, host["p11"].Name, new Dictionary<string, object?> { ["p_id"] = 1 });
            if (read.Result.Status != 200 || Invariant.ParityAssert.IsError(read.Result))
            {
                throw new XunitException($"Expected the write procedure to run, got HTTP {read.Result.Status} code '{read.Result.Code}': {read.Result.RawBody}");
            }

            if (read.Result.Rows.Count > 0)
            {
                throw new XunitException("A write procedure returns no rows.");
            }
        });

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P12_retired_product(string channel) => Cell("P12", channel, "retired_product", ParityAspect.Security,
        () => AssertDeniedAsync(channel, "p12"));

    [ParityTheory]
    [InlineData("WebSql")]
    [InlineData("Rest")]
    [InlineData("Trino")]
    [InlineData("Mcp")]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P13_onDemand_expiry_and_reload(string channel) => Cell("P13", channel, "on_demand_expiry_reload", ParityAspect.None,
        async () =>
        {
            var expected = new ProductExpectation(SalesColumns, [], ProductExpectation.SalesIds());
            var product = host[ParityProductHostFixture.P13Key(channel)];
            DataProductAssert.Allowed(await _channels.ReadAsync(channel, product, SalesColumns), expected);

            // the result is past its one-minute ttl: the next read reloads it
            var backdated = host.BackdateResult(product, TimeSpan.FromMinutes(10));
            DataProductAssert.Allowed(await _channels.ReadAsync(channel, product, SalesColumns), expected);

            var loadedAt = host.LoadedAt(product);
            if (loadedAt is null || loadedAt <= backdated)
            {
                throw new XunitException($"The expired onDemand result was not reloaded (last refresh {loadedAt}, back-dated to {backdated}).");
            }
        });
}
