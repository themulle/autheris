using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common.Enforcement;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>
/// A finished statement keeps its result while the caller's own access stays the same, whatever source the table is in, and loses it when that
/// access changes.
/// </summary>
[Trait("Category", "Security")]
public sealed class FinishedStatementAfterGrantWriteTests(FinishedStatementAfterGrantWriteTests.Fixture fixture) : IClassFixture<FinishedStatementAfterGrantWriteTests.Fixture>
{
    private static readonly EnforcementCase Read = EnforcementCases.Fixed.Single(c => c.Name == "scope-text");

    [Theory]
    [InlineData("pg", false)]
    [InlineData("web", false)]
    [InlineData("plug", false)]
    [InlineData("prod", false)]
    [InlineData("prod", true)]
    [InlineData("web", true)]
    public async Task Result_is_served_while_the_access_of_the_caller_is_the_same(string source, bool ownAccessChanges)
    {
        var host = fixture.Host;
        var facts = host.Sources.Single(s => s.Key == source);
        var caller = await host.CreateCallerAsync(Read.Policy);
        var user = caller.Principal;
        var statements = host.Services.GetRequiredService<IWebSqlStatementManager>();
        var finished = await statements.SubmitOrWaitAsync(
            new GovernedSqlQueryRequest($"SELECT id, cat FROM {facts.ClientName(Facts.Table)}", Transport: SqlTransports.Trino), user, caller.Sid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Trino);
        finished.State.ShouldBe("FINISHED", finished.ErrorMessage);

        await WriteAsync(host, facts, ownAccessChanges ? caller.Sid : new Sid("S-1-5-21-930-1"));

        var fetched = await statements.GetStatusOrWaitAsync(finished.StatementId, user, caller.Sid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Trino);
        fetched.State.ShouldBe(ownAccessChanges ? "FAILED" : "FINISHED", fetched.ErrorMessage);
        fetched.Data?.Count.ShouldBe(finished.Data!.Count);
    }

    /// <summary>
    /// The state of a product counts, not only the grant on it: a base column that gets a mask ends the result, although the stored product takes
    /// the mask over only with its next read.
    /// </summary>
    [Fact]
    public async Task Result_over_a_product_ends_when_a_base_column_gets_a_mask()
    {
        var host = fixture.Host;
        var facts = host.Sources.Single(s => s.Key == "prod");
        var caller = await host.CreateCallerAsync(Read.Policy);
        var finished = await SubmitAsync(host, caller.Principal, caller.Sid, $"SELECT id, cat FROM {facts.ClientName(Facts.Table)}");

        using var scope = host.Services.CreateScope();
        var classifications = scope.ServiceProvider.GetRequiredService<IClassificationRepository>();
        var baseTable = new TableIdentifier("pg", EnforcementHost.Schema, Facts.ProductBaseTable);
        var metadata = (await scope.ServiceProvider.GetRequiredService<IGovernanceRepository>().GetTableMetadataAsync(baseTable))!;
        var column = metadata.Columns.Single(c => c.ColumnName == "note").Id.ToString();
        await classifications.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
        {
            Scope = ClassificationScopes.Global, TableColumnId = column, MaskFunction = MaskFunction.Redact, ParamsJson = "{}", UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
        });

        (await PollAsync(host, finished, caller.Principal, caller.Sid)).State.ShouldBe("FAILED");
    }

    [Theory]
    [InlineData("n_pg", true, false)]
    [InlineData("total_pg", true, true)]
    [InlineData("n_pg", false, true)]
    public async Task Result_over_the_semantic_layer_follows_a_deny_on_its_metric(string denied, bool forTheCaller, bool served)
    {
        var host = fixture.Host;
        var caller = await host.CreateCallerAsync(Read.Policy);
        var finished = await SubmitAsync(host, caller.Principal, caller.Sid, MetricSql);

        await WriteMetricAsync(host, denied, forTheCaller ? caller.Sid : new Sid("S-1-5-21-930-2"), ConsentEffect.Deny);

        (await PollAsync(host, finished, caller.Principal, caller.Sid)).State.ShouldBe(served ? "FINISHED" : "FAILED");
    }

    [Fact]
    public async Task Result_over_the_semantic_layer_is_served_to_a_caller_with_a_grant_on_the_metric_only()
    {
        var host = fixture.Host;
        var sid = new Sid("S-1-5-21-930-3");
        var user = EnforcementHost.Principal(sid);
        await WriteMetricAsync(host, "n_pg", sid, ConsentEffect.Allow);
        var finished = await SubmitAsync(host, user, sid, MetricSql);

        // Another write makes the gateway decide again; the backing table alone would refuse this caller.
        await WriteAsync(host, host.Sources.Single(s => s.Key == "pg"), new Sid("S-1-5-21-930-4"));

        var fetched = await PollAsync(host, finished, user, sid);
        fetched.State.ShouldBe("FINISHED", fetched.ErrorMessage);
    }

    private const string MetricSql = "SELECT n_pg FROM semantic.metrics";

    private static async Task<StatementExecutionStatus> SubmitAsync(EnforcementHost host, System.Security.Claims.ClaimsPrincipal user, Sid sid, string sql)
    {
        var finished = await host.Services.GetRequiredService<IWebSqlStatementManager>().SubmitOrWaitAsync(
            new GovernedSqlQueryRequest(sql, Transport: SqlTransports.Trino), user, sid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Trino);
        finished.State.ShouldBe("FINISHED", finished.ErrorMessage);
        return finished;
    }

    private static Task<StatementExecutionStatus> PollAsync(EnforcementHost host, StatementExecutionStatus finished, System.Security.Claims.ClaimsPrincipal user, Sid sid) =>
        host.Services.GetRequiredService<IWebSqlStatementManager>().GetStatusOrWaitAsync(finished.StatementId, user, sid, TimeSpan.FromSeconds(30), DataSourceTransportFlags.Trino);

    private static async Task WriteMetricAsync(EnforcementHost host, string metric, Sid grantee, ConsentEffect effect)
    {
        using var scope = host.Services.CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var name = new TableIdentifier("metric", "default", $"metric:{metric}");
        await repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = name,
            Table = new Table { DisplayName = metric, TableName = name.TableName, SchemaName = name.Schema, SourceName = name.Domain, SourceType = "PostgreSql" },
            Columns = [new TableColumn { ColumnName = "value", DataType = "decimal" }],
        });
        await repository.CreateConsentAsync(EnforcementRecords.New((await repository.GetTableMetadataAsync(name))!, grantee, effect, []));
    }

    private static async Task WriteAsync(EnforcementHost host, FactSource source, Sid grantee)
    {
        using var scope = host.Services.CreateScope();
        var repository = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var metadata = (await repository.GetTableMetadataAsync(source.Id(Facts.Table)))!;
        await repository.CreateConsentAsync(EnforcementRecords.Deny(metadata, grantee, ["cat"]));
    }

    public sealed class Fixture : IAsyncLifetime
    {
        private EnforcementHost? _host;

        public EnforcementHost Host => _host ?? throw new InvalidOperationException("The host did not start.");

        public async Task InitializeAsync() => _host = await EnforcementHost.StartAsync(new EnforcementDatabases(
            static () => GovernanceTestDatabase.CreateAsync("finished"), static () => PostgresDataSource.CreateAsync("finished")), seed: 1);

        public async Task DisposeAsync()
        {
            if (_host is not null)
            {
                await _host.DisposeAsync();
            }
        }
    }
}
