namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Usage;
using Autheris.Domain.Options.DataSources;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Usage;
using Autheris.Tests.Common.Fakes;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The commands the usage store sends: the report ORDER BY (valid on SQL Server) and the isolation of a refused row.</summary>
public sealed class UsageStoreTests
{
    private static readonly DateOnly Day = new(2026, 11, 10);

    private sealed class Session
    {
        public IGovernanceDbSession Db { get; }

        public List<string> ReaderCommands { get; } = [];

        public int Commits { get; private set; }

        public int Rollbacks { get; private set; }

        public int UpsertAttempts { get; private set; }

        public Session(IGovernanceSqlDialect dialect, Func<IReadOnlyDictionary<string, object?>, bool>? refuse = null, Func<IReadOnlyDictionary<string, object?>, Exception?>? fault = null)
        {
            Db = Substitute.For<IGovernanceDbSession>();
            Db.Dialect.Returns(dialect);
#pragma warning disable CA2012 // NSubstitute setup of a ValueTask member
            Db.OpenConnectionAsync(Arg.Any<CancellationToken>())
                .Returns(_ => new ValueTask<DbConnection>(new CallbackDbConnection((_, _) => new DataTable().CreateDataReader())));
#pragma warning restore CA2012
            Db.ExecuteReaderAsync(Arg.Any<DbCommand>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
                .Returns(call =>
                {
                    ReaderCommands.Add(call.Arg<DbCommand>().CommandText);
                    return Task.FromResult<DbDataReader>(new DataTable().CreateDataReader());
                });
            Db.ExecuteNonQueryAsync(Arg.Any<DbCommand>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
                .Returns(call =>
                {
                    UpsertAttempts++;
                    var command = call.Arg<DbCommand>();
                    var values = command.Parameters.Cast<DbParameter>().ToDictionary(p => p.ParameterName.TrimStart('@'), p => (object?)p.Value);
                    if (fault?.Invoke(values) is { } failure)
                    {
                        throw failure;
                    }

                    if (refuse?.Invoke(values) == true)
                    {
                        throw new StubDbException("value too long");
                    }

                    return Task.FromResult(1);
                });
            Db.CommitTransactionAsync(Arg.Any<DbTransaction>(), Arg.Any<CancellationToken>()).Returns(_ => { Commits++; return Task.CompletedTask; });
            Db.RollbackTransactionAsync(Arg.Any<DbTransaction>(), Arg.Any<CancellationToken>()).Returns(_ => { Rollbacks++; return Task.CompletedTask; });
        }
    }

    private static UsageGenerationSnapshot Snapshot(params string[] tableIds)
    {
        var series = new Dictionary<UsageSeriesKey, UsageSeriesCounters>();
        var grants = new Dictionary<UsageGrantSeriesKey, UsageGrantSeriesCounters>();
        foreach (var tableId in tableIds)
        {
            var counters = new UsageSeriesCounters();
            counters.Add(1, 1, 5, true, 10, 1, 0, null, null, UsageOutcome.Allow);
            series[new UsageSeriesKey(Day, "u1", "gs", "bg", DataSourceTransportFlags.Rest, "app", "c1", "pg-main", tableId)] = counters;
            var grantCounters = new UsageGrantSeriesCounters();
            grantCounters.Add(1, 1, 5, 10, 0, null, null);
            grants[new UsageGrantSeriesKey(Day, "g1", "pg-main", tableId)] = grantCounters;
        }

        return new UsageGenerationSnapshot(series, grants, new Dictionary<string, IReadOnlyList<Autheris.Domain.Common.Sid>>(), new Dictionary<string, GrantRef>());
    }

    public static IEnumerable<object[]> Dimensions() =>
        from dialect in new[] { "SqlServer", "PostgreSql" }
        from groupBy in Enum.GetValues<UsageGroupBy>()
        select new object[] { dialect, groupBy };

    [Theory]
    [MemberData(nameof(Dimensions))]
    public async Task TariffBreakdownReport_NamesNoColumnTwiceInItsOrderBy(string dialectName, UsageGroupBy groupBy)
    {
        IGovernanceSqlDialect dialect = dialectName == "SqlServer"
            ? new SqlServerGovernanceDialect("Server=unused")
            : new PostgreSqlGovernanceDialect("Host=unused");
        var session = new Session(dialect);

        await UsageStore.QueryAsync(session.Db, new UsageReportQuery(Day, Day, groupBy, IncludeTariffBreakdown: true), CancellationToken.None);

        var sql = session.ReaderCommands.ShouldHaveSingleItem();
        var orderBy = sql[(sql.LastIndexOf("ORDER BY ", StringComparison.Ordinal) + "ORDER BY ".Length)..];
        orderBy = orderBy.Split(" LIMIT ")[0];
        var columns = orderBy.Split(',').Select(c => c.Trim().Replace(" ASC", string.Empty, StringComparison.Ordinal)).Where(c => c.Length > 0 && !c.StartsWith("CASE", StringComparison.Ordinal) && !c.StartsWith("WHEN", StringComparison.Ordinal)).ToList();
        columns.Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(columns.Count, $"ORDER BY {orderBy}");
    }

    [Fact]
    public async Task AccumulateAsync_StoresTheOtherRows_WhenOneRowIsRefused()
    {
        var tooLong = new string('x', 200);
        var session = new Session(new SqlServerGovernanceDialect("Server=unused"), values => values.TryGetValue("table_id", out var id) && id is string s && s.Length > 128);

        await UsageStore.AccumulateAsync(session.Db, Snapshot("sales.dbo.orders", tooLong, "sales.dbo.items"), CancellationToken.None);

        // the shared rows, the two good series rows and the two good grant series rows each committed on their own
        session.Commits.ShouldBe(5);
        session.Rollbacks.ShouldBeGreaterThan(0);
    }

    private sealed class TransientDbException() : DbException("connection lost")
    {
        public override bool IsTransient => true;
    }

    private static bool Names(IReadOnlyDictionary<string, object?> values, string tableId) =>
        values.TryGetValue("table_id", out var id) && id is string s && s == tableId;

    [Fact]
    public async Task AccumulateAsync_KeepsTheWholeSnapshot_WhenTheStoreIsUnavailable()
    {
        var session = new Session(new SqlServerGovernanceDialect("Server=unused"), fault: v => Names(v, "sales.dbo.items") ? new TransientDbException() : null);
        var snapshot = Snapshot("sales.dbo.orders", "sales.dbo.items");

        await Should.ThrowAsync<TransientDbException>(() => UsageStore.AccumulateAsync(session.Db, snapshot, CancellationToken.None));

        session.Commits.ShouldBe(0);
        snapshot.Series.Count.ShouldBe(2);
        snapshot.GrantSeries.Count.ShouldBe(2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AccumulateAsync_HandsBackOnlyTheUnstoredRows_WhenAFaultStopsTheRowByRowPass(bool cancel)
    {
        var tooLong = new string('x', 200);
        var session = new Session(
            new SqlServerGovernanceDialect("Server=unused"),
            values => values.TryGetValue("table_id", out var id) && id is string s && s.Length > 128,
            values => Names(values, "sales.dbo.items") ? (cancel ? new OperationCanceledException() : new TransientDbException()) : null);
        var snapshot = Snapshot("sales.dbo.orders", tooLong, "sales.dbo.items");

        await Should.ThrowAsync<Exception>(() => UsageStore.AccumulateAsync(session.Db, snapshot, CancellationToken.None));

        // the stored row is not handed back, so the retry cannot count it twice
        snapshot.Series.Keys.Select(k => k.TableId).ShouldBe([tooLong, "sales.dbo.items"], ignoreOrder: true);
    }

    [Fact]
    public async Task AccumulateAsync_Throws_WhenNoRowCanBeStored()
    {
        var session = new Session(new SqlServerGovernanceDialect("Server=unused"), _ => true);

        await Should.ThrowAsync<StubDbException>(() => UsageStore.AccumulateAsync(session.Db, Snapshot("sales.dbo.orders"), CancellationToken.None));
    }

    [Fact]
    public async Task AccumulateAsync_WithoutAFailure_UsesOneTransaction()
    {
        var session = new Session(new SqlServerGovernanceDialect("Server=unused"));

        await UsageStore.AccumulateAsync(session.Db, Snapshot("sales.dbo.orders", "sales.dbo.items"), CancellationToken.None);

        session.Commits.ShouldBe(1);
    }
}
