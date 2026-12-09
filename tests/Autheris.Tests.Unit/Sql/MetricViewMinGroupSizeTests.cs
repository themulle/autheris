namespace Autheris.Tests.Unit.Sql;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The extracted minimum-group-size resolution gives the same value as the rewriter that delegates to it.</summary>
[Trait("Category", "Security")]
public sealed class MetricViewMinGroupSizeTests
{
    private static readonly TenantId Tenant = new("tenant_a");

    private static TableMetadata MetricView(int? catalogMinGroupSize) => new()
    {
        Identifier = new TableIdentifier("dbx", "analytics", "sales_mv"),
        MinGroupSize = catalogMinGroupSize,
        Table = new Table
        {
            SourceType = "Databricks",
            SourceName = "dbx",
            SchemaName = "analytics",
            TableName = "sales_mv",
            ObjectKind = DiscoveryObjectKind.MetricView,
            IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension }]
    };

    [Theory]
    [InlineData(null, 5, 5)]
    [InlineData(12, 5, 12)]
    [InlineData(null, 8, 8)]
    public async Task ResolveAsync_EqualsRewriterResolution(int? catalog, int operatorDefault, int expected)
    {
        var analytics = new AnalyticsOptions();
        analytics.Privacy.DefaultMinGroupSize = operatorDefault;
        var view = MetricView(catalog);
        var rewriter = new GovernedSqlRewriter(Options.Create(new GatewayOptions()), analyticsOptions: Options.Create(analytics));

        var direct = await MetricViewMinGroupSize.ResolveAsync(view, Tenant, analytics, null, null, CancellationToken.None);

        direct.ShouldBe(expected);
        (await rewriter.ResolveMetricViewMinGroupSizeAsync(view, Tenant, CancellationToken.None)).ShouldBe(direct);
    }

    [Fact]
    public async Task ResolveAsync_CancelledToken_Propagates()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var provider = new ThrowingProvider(cts.Token);

        await Should.ThrowAsync<System.OperationCanceledException>(
            () => MetricViewMinGroupSize.ResolveAsync(MetricView(1), Tenant, new AnalyticsOptions(), provider, null, cts.Token));
    }

    private sealed class ThrowingProvider(CancellationToken token) : Autheris.Application.Common.Interfaces.IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            throw new System.OperationCanceledException(token);
    }
}
