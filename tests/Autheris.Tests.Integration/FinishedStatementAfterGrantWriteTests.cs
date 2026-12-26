using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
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
