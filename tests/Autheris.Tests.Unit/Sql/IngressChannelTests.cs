using System.Security.Claims;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.VirtualFilters.Federation.FederatedVfPipelineHarness;

namespace Autheris.Tests.Unit.Sql;

/// <summary>#1860 (WP1): the single channel table and the derived transport taxonomies.</summary>
public sealed class IngressChannelTests
{
    [Fact]
    public void Every_channel_has_exactly_one_row()
    {
        IngressChannels.All.Select(r => r.Channel).ShouldBe(Enum.GetValues<IngressChannel>(), ignoreOrder: true);
        foreach (var channel in Enum.GetValues<IngressChannel>())
        {
            IngressChannels.Info(channel).Channel.ShouldBe(channel);
        }
    }

    [Fact]
    public void All_is_derived_from_the_table_and_now_lists_parquet()
    {
        SqlTransports.All.ShouldBe(
            [SqlTransports.WebSql, SqlTransports.Trino, SqlTransports.Rest, SqlTransports.Mcp, SqlTransports.ArrowExport,
             SqlTransports.AsyncJob, SqlTransports.SqlEndpoints, SqlTransports.Olap, SqlTransports.Parquet],
            ignoreOrder: true);
        SqlTransports.All.Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(SqlTransports.All.Count);
    }

    [Theory]
    [InlineData(SqlTransports.WebSql, true)]
    [InlineData(SqlTransports.Trino, true)]
    [InlineData(SqlTransports.Mcp, true)]
    [InlineData(SqlTransports.Parquet, true)]
    [InlineData(SqlTransports.ProductLoad, true)]
    [InlineData(SqlTransports.Rest, false)]
    [InlineData("rest", false)]
    [InlineData(SqlTransports.ArrowExport, false)]
    [InlineData(SqlTransports.SqlEndpoints, false)]
    [InlineData(SqlTransports.AsyncJob, false)]
    [InlineData(SqlTransports.Olap, false)]
    [InlineData("graphql", true)]
    [InlineData("SemanticMetrics", true)]
    [InlineData("", true)]
    [InlineData(null, true)]
    public void Cost_metering_is_unchanged_by_the_table(string? transport, bool metered) =>
        SqlTransports.IsCostMetered(transport).ShouldBe(metered);

    [Theory]
    [InlineData(SqlTransports.Rest, true)]
    [InlineData(SqlTransports.Mcp, true)]
    [InlineData(SqlTransports.ArrowExport, true)]
    [InlineData(SqlTransports.AsyncJob, true)]
    [InlineData(SqlTransports.SqlEndpoints, true)]
    [InlineData(SqlTransports.Olap, true)]
    [InlineData(SqlTransports.WebSql, false)]
    [InlineData(SqlTransports.Trino, false)]
    [InlineData(SqlTransports.Parquet, false)]
    [InlineData(SqlTransports.ProductLoad, false)]
    [InlineData("unknown", false)]
    [InlineData(" ", false)]
    [InlineData(null, false)]
    public void Product_read_exemption_is_unchanged_by_the_table(string? transport, bool exempt) =>
        FederatedTransportPolicy.IsExemptTransport(transport).ShouldBe(exempt);

    [Theory]
    [InlineData(DataSourceTransportFlags.WebSql, SqlTransports.WebSql, IngressChannel.WebSql)]
    [InlineData(DataSourceTransportFlags.Trino, SqlTransports.Trino, IngressChannel.Trino)]
    [InlineData(DataSourceTransportFlags.Mcp, SqlTransports.Mcp, IngressChannel.Mcp)]
    [InlineData(DataSourceTransportFlags.Rest, SqlTransports.Rest, IngressChannel.Rest)]
    [InlineData(DataSourceTransportFlags.GraphQL, SqlTransports.Rest, IngressChannel.GraphQl)]
    [InlineData(DataSourceTransportFlags.OData, SqlTransports.Rest, IngressChannel.OData)]
    public void Ingress_maps_to_its_channel_and_federation_name(DataSourceTransportFlags ingress, string transport, IngressChannel channel)
    {
        IngressChannels.FromIngress(ingress).ShouldBe(channel);
        SqlTransports.ForIngress(ingress).ShouldBe(transport);
    }

    [Theory]
    [InlineData(DataSourceTransportFlags.None)]
    [InlineData(DataSourceTransportFlags.WebSql | DataSourceTransportFlags.Rest)]
    [InlineData(DataSourceTransportFlags.All)]
    public void An_unset_or_multi_bit_ingress_has_no_channel(DataSourceTransportFlags ingress)
    {
        IngressChannels.FromIngress(ingress).ShouldBeNull();
        SqlTransports.ForIngress(ingress).ShouldBeNull();
        IngressChannels.DecisionTransportOf(ingress, AccessTransport.Rest).ShouldBe(AccessTransport.Rest);
    }

    [Theory]
    [InlineData(DataSourceTransportFlags.GraphQL, AccessTransport.GraphQl)]
    [InlineData(DataSourceTransportFlags.OData, AccessTransport.OData)]
    [InlineData(DataSourceTransportFlags.Mcp, AccessTransport.Mcp)]
    [InlineData(DataSourceTransportFlags.Rest, AccessTransport.Rest)]
    public void A_planned_read_is_decided_on_the_stamped_channel(DataSourceTransportFlags ingress, AccessTransport expected) =>
        IngressChannels.DecisionTransportOf(ingress, AccessTransport.Rest).ShouldBe(expected);

    [Fact]
    public void The_canonical_channel_of_a_shared_federation_name_is_rest()
    {
        IngressChannels.FromTransportName("REST").ShouldBe(IngressChannel.Rest);
        IngressChannels.FromTransportName("graphql").ShouldBeNull();
        IngressChannels.FromTransportName(null).ShouldBeNull();
    }

    [Fact]
    public void Audit_name_is_the_stamped_channel_or_unknown()
    {
        IngressChannels.AuditName(new GovernedSqlQueryRequest("SELECT 1", Transport: SqlTransports.Rest) { Channel = IngressChannel.OData }).ShouldBe("OData");
        IngressChannels.AuditName(new GovernedSqlQueryRequest("SELECT 1", Transport: SqlTransports.Trino)).ShouldBe("Trino");
        IngressChannels.AuditName(new GovernedSqlQueryRequest("SELECT 1", Transport: "graphql")).ShouldBe("Unknown");
        IngressChannels.AuditName(new GovernedSqlQueryRequest("SELECT 1")).ShouldBe("Unknown");
    }
}

/// <summary>#1860: SEC-1860-* conditions of the channel table and the planned-read decision pass-through.</summary>
[Trait("Category", "Security")]
public sealed class IngressChannelSecurityTests
{
    private static readonly TableMetadata Orders = SqlTable("default", "public", "orders", "id", "total");

    [Fact]
    public void Security_SEC_1860_1_NoChannelReachesATransportWithSpecialReadSemantics()
    {
        // Read decisions differ only for Procedure; Discovery, Internal and EnvoyExtAuthz belong to other paths. No channel may map there.
        foreach (var row in IngressChannels.All)
        {
            row.DecisionTransport.ShouldNotBeOneOf(AccessTransport.Procedure, AccessTransport.Discovery, AccessTransport.Internal, AccessTransport.EnvoyExtAuthz);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("graphql")]
    [InlineData("SemanticMetrics")]
    public void Security_SEC_1860_2_UnknownTransportFailsClosed(string? transport)
    {
        IngressChannels.DecisionTransportOf(IngressChannels.FromTransportName(transport)).ShouldBe(AccessTransport.WebSql);
        SqlTransports.IsCostMetered(transport).ShouldBeTrue();
        FederatedTransportPolicy.IsExemptTransport(transport).ShouldBeFalse();
        if (transport is not null)
        {
            SqlTransports.All.ShouldNotContain(transport);
        }
    }

    [Fact]
    public void Security_SEC_1860_3_ProductLoadIsNeverAllowListable()
    {
        SqlTransports.All.ShouldNotContain(SqlTransports.ProductLoad);
        IngressChannels.Info(IngressChannel.ProductLoad).AllowListable.ShouldBeFalse();
        IngressChannels.Info(IngressChannel.ProductLoad).ProductReadExempt.ShouldBeFalse();
    }

    [Fact]
    public void Security_SEC_1860_4_AStampedChannelMustMatchTheRequestTransport()
    {
        var forged = new GovernedSqlQueryRequest("SELECT 1", Transport: SqlTransports.WebSql) { Channel = IngressChannel.Rest };
        Should.Throw<InvalidOperationException>(() => IngressChannels.Of(forged));
        Should.Throw<ArgumentOutOfRangeException>(() => IngressChannels.Info((IngressChannel)999));
    }

    [Fact]
    public void Security_SEC_1860_5_OnlyAPdpDecisionOfTheSameTableIsPassedThrough()
    {
        var allowed = Allowed(Orders) with { EvaluatedByPdp = true };
        PlannedReadRequests.DecisionOf(Orders, allowed).ShouldNotBeNull()[Orders.Identifier].ShouldBeSameAs(allowed);

        PlannedReadRequests.DecisionOf(Orders, Allowed(Orders)).ShouldBeNull();
        PlannedReadRequests.DecisionOf(Orders, allowed with { EvaluatedAsProductDefiner = true }).ShouldBeNull();
        PlannedReadRequests.DecisionOf(Orders, TableAccessDecision.Denied(Orders.Identifier, "no") with { EvaluatedByPdp = true }).ShouldBeNull();
        var other = SqlTable("default", "public", "secrets", "id");
        PlannedReadRequests.DecisionOf(Orders, Allowed(other) with { EvaluatedByPdp = true }).ShouldBeNull();
    }

    [Theory]
    [InlineData(SqlTransports.WebSql, AccessTransport.WebSql)]
    [InlineData(SqlTransports.Trino, AccessTransport.Trino)]
    [InlineData(SqlTransports.Mcp, AccessTransport.Mcp)]
    [InlineData(SqlTransports.Rest, AccessTransport.Rest)]
    [InlineData(SqlTransports.ArrowExport, AccessTransport.ArrowExport)]
    [InlineData(SqlTransports.Olap, AccessTransport.Olap)]
    [InlineData(SqlTransports.AsyncJob, AccessTransport.WebSql)]
    [InlineData(null, AccessTransport.WebSql)]
    [InlineData("graphql", AccessTransport.WebSql)]
    public async Task Security_SEC_1860_6_TheRewriterAsksThePdpOnTheRequestChannel(string? transport, AccessTransport expected)
    {
        var (rewriter, pdp) = Build();

        await rewriter.RewriteCoreAsync("SELECT id FROM orders", User(), dataSourceName: null, dmlContext: null, default, transport: transport);

        pdp.Requests.ShouldHaveSingleItem().Transport.ShouldBe(expected);
    }

    [Fact]
    public async Task Security_SEC_1860_7_APlannedReadWithAPdpDecisionIsDecidedOnce()
    {
        var (rewriter, pdp) = Build();
        var decision = Allowed(Orders) with { EvaluatedByPdp = true };

        await rewriter.RewriteCoreAsync("SELECT id FROM orders", User(), dataSourceName: null, dmlContext: null, default,
            plannedTableRead: true, transport: SqlTransports.Rest, plannedTableDecisions: PlannedReadRequests.DecisionOf(Orders, decision));

        pdp.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Security_SEC_1860_7_ClientSqlIsDecidedByThePdpEvenWithAPreDecision()
    {
        var (rewriter, pdp) = Build();
        var decision = Allowed(Orders) with { EvaluatedByPdp = true };

        await rewriter.RewriteCoreAsync("SELECT id FROM orders", User(), dataSourceName: null, dmlContext: null, default,
            plannedTableRead: false, transport: SqlTransports.WebSql, plannedTableDecisions: PlannedReadRequests.DecisionOf(Orders, decision));

        pdp.Requests.ShouldHaveSingleItem();
    }

    private static TableAccessDecision Allowed(TableMetadata table) =>
        TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true);

    private static (GovernedSqlRewriter Rewriter, RecordingPdp Pdp) Build()
    {
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true } };
        var repository = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository([Orders]);
        var pdp = new RecordingPdp();
        var rewriter = new GovernedSqlRewriter(
            Options.Create(options),
            tableRepository: repository,
            policyFactory: GovernedTestSupport.PolicyFactory(repository, Options.Create(options)),
            accessDecisionPoint: pdp);
        return (rewriter, pdp);
    }

    private sealed class RecordingPdp : IAccessDecisionPoint
    {
        private readonly List<AccessRequest> _requests = [];

        public IReadOnlyList<AccessRequest> Requests
        {
            get
            {
                lock (_requests)
                {
                    return _requests.ToList();
                }
            }
        }

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            lock (_requests)
            {
                _requests.Add(request);
            }

            return new(Allowed(request.Object) with { EvaluatedByPdp = true });
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
