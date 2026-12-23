namespace Autheris.Tests.Integration.Sql;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Tests.Common;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;
using static Autheris.Tests.Integration.Sql.ClientListPgFixture;

/// <summary>
/// Issue #2022 end to end on PostgreSQL: a report is written under the restricted scope of an agent, where amounts are masked, and used under the
/// scope of the person. The text is the same; the restricted scope sees the shape, the person sees the values.
/// </summary>
public sealed class WebSqlMaskedAggregatesIntegrationTests
{
    private const string Report =
        "SELECT status, COUNT(*) AS orders, SUM(amount) AS amount, AVG(amount) AS avg_amount, MAX(created) AS last_order FROM orders GROUP BY status ORDER BY status";

    private static Task<ClientListPgFixture?> FixtureAsync() => ClientListPgFixture.CreateAsync(maskedColumns: ["amount", "created"]);

    private static Task<GovernedSqlResult> RunAsync(ClientListPgFixture f, bool restricted, MaskedAggregateMode mode, SqlPageWindow? page = null, string? next = null) =>
        f.Service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(Report, Transport: SqlTransports.WebSql, Page: page, NextToken: next) { MaskedAggregates = mode },
            User(restricted: restricted));

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OneReport_ShowsTheShapeToTheRestrictedScope_AndTheValuesToThePerson()
    {
        await using var f = await FixtureAsync();
        if (f is null) return;

        await Should.ThrowAsync<MaskedAggregationException>(() => RunAsync(f, restricted: true, MaskedAggregateMode.Refuse));

        var restricted = await RunAsync(f, restricted: true, MaskedAggregateMode.Null);
        var person = await RunAsync(f, restricted: false, MaskedAggregateMode.Null);

        restricted.MaskedColumns.ShouldBe([false, false, true, true, true]);
        person.MaskedColumns.ShouldBe([false, false, false, false, false]);
        restricted.Columns.ShouldBe(person.Columns);
        restricted.Rows.Select(r => (r["status"], r["orders"])).ShouldBe(person.Rows.Select(r => (r["status"], r["orders"])));
        restricted.Rows.ShouldAllBe(r => r["amount"] == null && r["avg_amount"] == null && r["last_order"] == null);
        person.Rows.Select(r => Convert.ToDouble(r["amount"], System.Globalization.CultureInfo.InvariantCulture)).ShouldBe([30d, 70d, 50d]);

        static string Type(GovernedSqlResult result, int column) => TrinoColumnTypes.Map(result.ColumnDescriptions![column], []).Name;
        Type(restricted, 4).ShouldBe(Type(person, 4));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task APageContinuesOnlyWithTheSameOption()
    {
        await using var f = await FixtureAsync();
        if (f is null) return;

        var first = await RunAsync(f, restricted: true, MaskedAggregateMode.Null, new SqlPageWindow(0, 2, 1));
        first.Rows.Count.ShouldBe(2);
        first.Next.ShouldNotBeNull();

        var second = await RunAsync(f, restricted: true, MaskedAggregateMode.Null, next: first.Next);
        second.Rows.Single()["status"].ShouldBe("void");
        second.Rows.Single()["amount"].ShouldBeNull();

        await Should.ThrowAsync<SqlPagingTokenInvalidException>(() => RunAsync(f, restricted: true, MaskedAggregateMode.Refuse, next: first.Next));
    }
}
