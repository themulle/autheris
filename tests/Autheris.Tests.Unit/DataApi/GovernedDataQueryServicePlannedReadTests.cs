namespace Autheris.Tests.Unit.DataApi;

using Autheris.Application.Policy.Pdp;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using System.Linq;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1860: a planned read carries its channel and the decision made by the service, so the rewriter does not decide again.</summary>
[Trait("Category", "Security")]
public sealed class GovernedDataQueryServicePlannedReadTests
{
    private readonly ITableMetadataRepository _metadataRepo = Substitute.For<ITableMetadataRepository>();
    private readonly IAccessDecisionPoint _pdp = Substitute.For<IAccessDecisionPoint>();
    private readonly IGovernedSqlExecutionService _sqlExecutionService = Substitute.For<IGovernedSqlExecutionService>();
    private readonly IFederatedQueryExecutionService _federatedExecutionService = Substitute.For<IFederatedQueryExecutionService>();
    private readonly IColumnMaskingProvider _maskingProvider = Substitute.For<IColumnMaskingProvider>();
    private readonly TableIdentifier _customerTable = new("sales", "dbo", "customers");

    [Theory]
    [InlineData("Rest", IngressChannel.Rest)]
    [InlineData("Mcp", IngressChannel.Mcp)]
    public async Task Security_SEC_1860_PlannedRead_CarriesTheChannelAndThePdpDecision(string transport, IngressChannel channel)
    {
        var decision = Allowed() with { EvaluatedByPdp = true };
        var captured = await RunAsync(decision, transport);

        captured.PlannedTableRead.ShouldBeTrue();
        captured.Channel.ShouldBe(channel);
        captured.Transport.ShouldBe(transport);
        captured.PlannedTableDecisions.ShouldNotBeNull()[_customerTable].ShouldBeSameAs(decision);
    }

    [Fact]
    public async Task Security_SEC_1860_PlannedRead_WithoutPdpProvenance_PassesNoDecision()
    {
        var captured = await RunAsync(Allowed(), "Rest");

        captured.PlannedTableDecisions.ShouldBeNull();
    }

    private async Task<GovernedSqlQueryRequest> RunAsync(TableAccessDecision decision, string transport)
    {
        _metadataRepo.GetTableMetadataAsync(_customerTable, Arg.Any<CancellationToken>()).Returns(Metadata());
        _pdp.DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>()).Returns(decision);
        GovernedSqlQueryRequest? captured = null;
        _sqlExecutionService.ExecuteQueryBufferedAsync(
                Arg.Do<GovernedSqlQueryRequest>(r => captured = r),
                Arg.Any<ClaimsPrincipal>(), Arg.Any<CancellationToken>())
            .Returns(new GovernedSqlResult("q", new[] { "id", "name" },
                [new Dictionary<string, object?> { ["id"] = 1, ["name"] = "n" }], 1, 1, false));

        var service = new GovernedDataQueryService(_metadataRepo, _pdp, _sqlExecutionService, _federatedExecutionService, _maskingProvider, null, null);
        await service.ExecuteQueryAsync(
            new DatasetQueryRequest(_customerTable, SelectColumns: new[] { "id", "name" }, Limit: 50, Transport: transport),
            new RequestContext(new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "user-123") }, "TestAuth"))));

        return captured.ShouldNotBeNull();
    }

    private TableAccessDecision Allowed() =>
        TableAccessDecision.Allowed(
            _customerTable,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["id"] = ColumnAccessLevel.Clear, ["name"] = ColumnAccessLevel.Clear },
            hasUnconstrainedColumnAllow: true);

    private TableMetadata Metadata() => new()
    {
        Identifier = _customerTable,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = "sales",
            SchemaName = "dbo",
            TableName = "customers",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns = new List<TableColumn>
        {
            new() { ColumnName = "id", DataType = "int" },
            new() { ColumnName = "name", DataType = "varchar" }
        },
        PrimaryKeyColumns = new[] { "id" }
    };
}
