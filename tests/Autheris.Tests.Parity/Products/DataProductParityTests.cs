using Autheris.Application.Products;
using Autheris.Tests.Parity.Infrastructure;
using Xunit.Sdk;

namespace Autheris.Tests.Parity.Products;

/// <summary>
/// Cross-channel parity rows P1..P13 of data products against a PostgreSQL container host (see <see cref="ParityProductHostFixture"/>). Each row reads
/// one seeded product through WebSQL, REST, Trino, MCP, GraphQL and OData (procedures through REST and MCP) and compares the decision, the columns, the
/// masking state and the rows with the same oracle. GraphQL has no product routing: its allowed cells are registered known gaps and its
/// security cells are pinned to today's rejection (never a gap). OData routes products like REST; the product reads of REST, MCP and OData are gapped on
/// #1669 (the cross-source transport allowlist rejects them).
/// </summary>
[Trait("Category", "Parity")]
[Trait("Dialect", "Container")]
[Collection(ParityProductCollection.Name)]
public sealed class DataProductParityTests(ParityProductHostFixture host) : ParityTestBase
{
    private static readonly string[] SalesColumns = ["id", "region", "amount"];
    private static readonly string[] ProcedureColumns = ["id", "region", "qty"];

    private readonly DataProductChannels _channels = new(host);

    private static bool RoutesProducts(string channel) => channel != "GraphQl";

    private Task Cell(string row, string channel, string capability, ParityAspect aspect, Func<Task> body) => ParityCell.RunAsync(
        new ParityCellInfo("products", channel, capability, row, "postgres", GapId: aspect == ParityAspect.Security ? null : DataProductKnownGaps.For(row, channel), Aspect: aspect),
        body);

    /// <summary>
    /// A channel with product routing must return what the oracle allows. A channel without it (GraphQL) is pinned to today's behaviour: the product
    /// read is rejected without a row exactly like a read of a product that never existed, and a control read of a granted base table proves the
    /// rejection is no transport or authentication artefact. The cell turns red once product routing ships and has to be converted.
    /// </summary>
    private async Task AssertAllowedAsync(string channel, string key, ProductExpectation expected, bool pinNonRouting)
    {
        if (pinNonRouting && !RoutesProducts(channel))
        {
            // P4, P5 and P7: the caller holds a grant on the product, so uniformity with a product that never existed is not the oracle
            await AssertRejectedLikeMissingAsync(channel, key, uniformWithMissing: false);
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

    /// <param name="uniformWithMissing">
    /// True for an ungranted or retired product (the existence of the product is secret). False for a product the caller holds a grant on: its existence is
    /// no secret there, so the rejection is only required to carry no row and a stable code.
    /// </param>
    private async Task AssertRejectedLikeMissingAsync(string channel, string key, bool uniformWithMissing = true)
    {
        host.RequireSeeded("control");
        DataProductAssert.ControlReadable(await _channels.ControlReadAsync(channel));
        // a channel without product routing rejects whether or not the seeding of the product succeeded: the identity alone is enough
        var read = await _channels.ReadAsync(channel, host.Identity(key), SalesColumns);
        var neverExisted = uniformWithMissing ? await _channels.ReadAsync(channel, host.Missing, SalesColumns) : null;
        DataProductAssert.Denied(read, neverExisted);
    }

    /// <summary>
    /// P8: a stale product answers 503 with <c>PRODUCT_STALE</c> and no row on every routing channel (WebSQL also with <c>Retry-After: 5</c>, the only
    /// channel whose headers the harness helper exposes). Where there is no product routing the pin applies instead.
    /// </summary>
    private async Task AssertStaleAsync(string channel)
    {
        if (!RoutesProducts(channel))
        {
            await AssertRejectedLikeMissingAsync(channel, "p8", uniformWithMissing: false);
            return;
        }

        var product = host["p8"];
        DataProductAssert.Unavailable(channel, await _channels.ReadAsync(channel, product, SalesColumns), ProductErrorCodes.Stale);
        if (channel == "WebSql")
        {
            var raw = await _channels.WebSqlWithHeadersAsync(product, SalesColumns);
            if (!raw.Headers.TryGetValue("Retry-After", out var retryAfter) || retryAfter != "5")
            {
                throw new XunitException($"Expected 'Retry-After: 5' on the WebSQL answer, got '{(raw.Headers.TryGetValue("Retry-After", out var v) ? v : "(none)")}'.");
            }
        }
    }

    /// <summary>
    /// A product whose load failed (P9) is rejected without a row: a 503 with the product code on the routing channels (tolerated by <c>NoServerError</c>
    /// for the exact product codes only; any other 5xx stays a hard failure). Where there is no product routing the answer must equal the one for a product
    /// that never existed.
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
        () => channel is "GraphQl" or "OData"
            // the security property only: the ungranted product is not readable (the uniformity with a product that never existed is P3u)
            ? AssertRejectedLikeMissingAsync(channel, "p3", uniformWithMissing: false)
            : AssertDeniedAsync(channel, "p3"));

    /// <summary>
    /// P3u: on GraphQL and OData the answer for an ungranted product must equal the answer for a product that never existed. Gapped on #1670: the
    /// existence oracle is in the Development environment, which the parity hosts must use (test auth is Development-only); the Development answers are
    /// not asserted as correct.
    /// </summary>
    [ParityTheory]
    [InlineData("GraphQl")]
    [InlineData("OData")]
    public Task P3u_no_product_grant_uniform(string channel) => Cell("P3u", channel, "no_product_grant_uniform", ParityAspect.None,
        () => AssertRejectedLikeMissingAsync(channel, "p3", uniformWithMissing: true));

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
        () => AssertStaleAsync(channel));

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
