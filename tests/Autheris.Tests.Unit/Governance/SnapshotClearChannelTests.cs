namespace Autheris.Tests.Unit.Governance;

using Autheris.Api.Endpoints.Grants;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Issue #2042: what a statement may do with a column follows its resolved level. Once a recorded clear column is masked, filters, sorting,
/// grouping and aggregates on it are refused (or answered with NULL on request), as for every other masked column.
/// </summary>
[Trait("Category", "Security")]
public sealed class SnapshotClearChannelTests
{
    private const string Aggregate = "SELECT region, COUNT(*) AS n, SUM(amount) AS s FROM demo.main.t GROUP BY region";

    private static SqlCompileParityHarness Harness(ColumnRuleOrigin origin, bool masked)
    {
        var table = SqlCompileParityHarness.DemoTable();
        if (masked)
        {
            table = table with
            {
                ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["amount"] = new() { RuleType = "NULLIFY" } }
            };
        }

        var consent = SqlCompileParityHarness.AllowConsent();
        consent.ColumnRules = consent.ColumnRules
            .Select(r => new ConsentColumnRule { ColumnName = r.ColumnName, AccessLevel = r.AccessLevel, Origin = origin })
            .ToList();
        return SqlCompileParityHarness.ExecutingOn(table, consent);
    }

    [Theory]
    [InlineData("SELECT id FROM demo.main.t WHERE amount > 5")]
    [InlineData("SELECT id FROM demo.main.t ORDER BY amount")]
    [InlineData("SELECT amount, COUNT(*) AS n FROM demo.main.t GROUP BY amount")]
    [InlineData(Aggregate)]
    [InlineData("SELECT region, SUM(amount) AS s FROM demo.main.t GROUP BY region HAVING SUM(amount) > 5")]
    public async Task A_statement_that_reads_the_value_is_refused_after_the_mask_was_added(string sql)
    {
        (await Harness(ColumnRuleOrigin.Snapshot, masked: false).ExecutionRefusalAsync(sql, SqlCompileParityHarness.Caller())).ShouldBeNull();
        (await Harness(ColumnRuleOrigin.Snapshot, masked: true).ExecutionRefusalAsync(sql, SqlCompileParityHarness.Caller())).ShouldNotBeNull();
        (await Harness(ColumnRuleOrigin.Release, masked: true).ExecutionRefusalAsync(sql, SqlCompileParityHarness.Caller())).ShouldBeNull();
    }

    [Fact]
    public async Task Masked_aggregates_on_request_are_null_after_the_mask_was_added()
    {
        (await RunAsync(Harness(ColumnRuleOrigin.Snapshot, masked: false))).ShouldNotContain(true);
        (await RunAsync(Harness(ColumnRuleOrigin.Snapshot, masked: true))).ShouldContain(true);
        (await RunAsync(Harness(ColumnRuleOrigin.Release, masked: true))).ShouldNotContain(true);

        static async Task<bool[]> RunAsync(SqlCompileParityHarness harness)
        {
            bool[] masked = [];
            await harness.Governed.ExecuteGovernedQueryAsync(
                new GovernedSqlQueryRequest(Aggregate, DataSourceName: SqlCompileParityHarness.DataSource, Transport: SqlTransports.WebSql) { MaskedAggregates = MaskedAggregateMode.Null },
                SqlCompileParityHarness.Caller(),
                (_, info, _) =>
                {
                    masked = [.. info.MaskedColumns];
                    return Task.CompletedTask;
                });
            return masked;
        }
    }

    /// <summary>The query analysis answers from the catalog levels; it predicts the same refusal.</summary>
    [Fact]
    public async Task The_query_analysis_predicts_the_mask()
    {
        const string sql = "SELECT id FROM demo.main.t WHERE amount > 5";

        QueryAnalysisVerdict.From(await Harness(ColumnRuleOrigin.Snapshot, masked: true).AnalyzeAsync(sql, SqlCompileParityHarness.Caller())).Allowed.ShouldBeFalse();
        QueryAnalysisVerdict.From(await Harness(ColumnRuleOrigin.Release, masked: true).AnalyzeAsync(sql, SqlCompileParityHarness.Caller())).Allowed.ShouldBeTrue();
    }

    /// <summary>The planner behind REST, OData, GraphQL flat reads and the MCP dataset tools.</summary>
    [Fact]
    public void A_table_read_refuses_a_filter_and_an_order_on_the_masked_column()
    {
        var table = SqlCompileParityHarness.DemoTable() with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["amount"] = new() { RuleType = "NULLIFY" } }
        };
        var filter = new TableFilterClause("\"amount\" > @p0", new Dictionary<string, object?> { ["p0"] = 5 }, ["amount"]);
        var planner = new GovernedTableReadPlanner();
        TableAccessDecision Decide(ColumnRuleOrigin origin) => new ConsentResolutionService().ResolveAccess(
            new Sid("S-1-USER"), new HashSet<Sid>(), new HashSet<string>(), table.Identifier, [Consent(origin)], table.Dialect);

        Should.Throw<Exception>(() => planner.Plan(new TableReadIntent(table.Identifier, ["id"], null, [new TableOrderBy("amount")], 10), table, Decide(ColumnRuleOrigin.Snapshot)));
        Should.Throw<Exception>(() => planner.Plan(new TableReadIntent(table.Identifier, ["id"], filter, null, 10), table, Decide(ColumnRuleOrigin.Snapshot)));
        planner.Plan(new TableReadIntent(table.Identifier, ["id"], null, [new TableOrderBy("amount")], 10), table, Decide(ColumnRuleOrigin.Release)).Sql.ShouldContain("amount");
    }

    [Fact]
    public void The_grant_list_names_the_origin_of_each_clear_column_to_owners_and_not_to_the_grantee()
    {
        var consent = Consent(ColumnRuleOrigin.NotRecorded);
        consent.ColumnRules =
        [
            new ConsentColumnRule { ColumnName = "b", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Release },
            new ConsentColumnRule { ColumnName = "a", AccessLevel = ColumnAccessLevel.Clear, Origin = ColumnRuleOrigin.Snapshot },
            new ConsentColumnRule { ColumnName = "c", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "d", AccessLevel = ColumnAccessLevel.Mask }
        ];

        GrantListItem Project(GrantListView view) => GrantProjection.Project(consent, view, DateTimeOffset.UtcNow, 100, null, IndividualGrantLimits.Unbounded);

        Project(GrantListView.TableOwner).ClearColumns.ShouldBe([new("a", "SNAPSHOT"), new("b", "RELEASE"), new("c", "NOT_RECORDED")]);
        Project(GrantListView.Self).ClearColumns.ShouldBeNull();
    }

    private static Consent Consent(ColumnRuleOrigin origin)
    {
        var consent = SqlCompileParityHarness.AllowConsent();
        consent.ColumnRules = [.. new[] { "id", "amount" }.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear, Origin = origin })];
        return consent;
    }
}
