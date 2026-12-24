namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Issue #2022: the request option <c>maskedAggregates</c> in the governed pipeline. One person holds one consent; under the restricted scope
/// the column <c>masked_col</c> is masked, under every other scope it is clear.
/// </summary>
public sealed class MaskedAggregatesOptionTests
{
    private const string RestrictedScope = "Agent.Read";

    /// <summary>The report of the issue: written under the restricted scope, used under the scope of the person.</summary>
    private const string Report = "SELECT region, COUNT(*) AS n, MAX(masked_col) AS last_value FROM demo.main.t GROUP BY region";

    private static SqlCompileParityHarness Harness()
    {
        var consent = SqlCompileParityHarness.AllowConsent();
        consent.ColumnRules =
        [
            .. consent.ColumnRules.Where(r => r.ColumnName != "masked_col"),
            new ConsentColumnRule { ColumnName = "masked_col", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "masked_col", AccessLevel = ColumnAccessLevel.Mask, ApplicableScopes = [RestrictedScope] }
        ];
        return SqlCompileParityHarness.Executing(consent);
    }

    private static ClaimsPrincipal Caller(bool restricted)
    {
        var caller = SqlCompileParityHarness.Caller();
        ((ClaimsIdentity)caller.Identity!).AddClaim(new Claim("scp", restricted ? RestrictedScope : "User.Read"));
        return caller;
    }

    private static MaskedAggregateMode Mode(bool option) => option ? MaskedAggregateMode.Null : MaskedAggregateMode.Refuse;

    private static GovernedSqlQueryRequest Request(string sql, bool option) =>
        new(sql, DataSourceName: SqlCompileParityHarness.DataSource, Transport: SqlTransports.WebSql) { MaskedAggregates = Mode(option) };

    /// <summary>Runs the statement; the development reader returns the compiled text in its column <c>query</c>.</summary>
    private static async Task<(string Sql, bool[] Masked)> RunAsync(SqlCompileParityHarness harness, string sql, bool restricted, bool option)
    {
        string compiled = string.Empty;
        bool[] masked = [];
        await harness.Governed.ExecuteGovernedQueryAsync(Request(sql, option), Caller(restricted), async (reader, info, ct) =>
        {
            masked = [.. info.MaskedColumns];
            (await reader.ReadAsync(ct)).ShouldBeTrue();
            compiled = reader.GetString(reader.GetOrdinal("query"));
        });
        return (compiled, masked);
    }

    private static async Task<SqlErrorMapping?> RefusalAsync(Func<Task> action)
    {
        try
        {
            await action();
            return null;
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out _))
        {
            SqlCompilerErrorMapper.TryMap(ex, out var mapping);
            return mapping;
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OneText_RestrictedScopeGetsNull_ThePersonGetsValues()
    {
        var harness = Harness();

        var restricted = await RunAsync(harness, Report, restricted: true, option: true);
        var person = await RunAsync(harness, Report, restricted: false, option: true);

        restricted.Masked.ShouldBe([false, false, true]);
        restricted.Sql.ShouldContain("CAST(NULL AS ");
        restricted.Sql.ShouldNotContain("MAX(", Case.Insensitive);
        restricted.Sql.ShouldNotContain("(\"masked_col\")");

        person.Masked.ShouldBe([false, false, false]);
        person.Sql.ShouldContain("MAX(", Case.Insensitive);
        person.Sql.ShouldNotContain("CAST(NULL");
        person.Sql.ShouldBe((await RunAsync(harness, Report, restricted: false, option: false)).Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WithoutTheOption_TheStatementIsRefusedAsBefore()
    {
        var refusal = await RefusalAsync(() => RunAsync(Harness(), Report, restricted: true, option: false));

        refusal.HasValue.ShouldBeTrue();
        refusal.Value.Status.ShouldBe(403);
        refusal.Value.Code.ShouldBe(GovernedSqlErrorCodes.AggregationOnMaskedColumn);
        refusal.Value.Hint.ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t WHERE masked_col = 'x' GROUP BY region")]
    [InlineData("SELECT masked_col, COUNT(*) AS n FROM demo.main.t GROUP BY masked_col")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t GROUP BY region HAVING MAX(masked_col) > 'a'")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t GROUP BY region ORDER BY MAX(masked_col)")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t GROUP BY region ORDER BY m")]
    public async Task APredicateGroupOrOrderOnAMaskedColumn_StaysRefusedWithTheOption(string sql)
    {
        var harness = Harness();

        var with = await RefusalAsync(() => RunAsync(harness, sql, restricted: true, option: true));

        with.HasValue.ShouldBeTrue();
        with.Value.Status.ShouldBe(403);
        (await RefusalAsync(() => RunAsync(harness, sql, restricted: false, option: true))).HasValue.ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(Report)]
    [InlineData("SELECT COUNT(masked_col) AS n FROM demo.main.t")]
    [InlineData("SELECT COUNT(*) AS n FROM demo.main.t")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t GROUP BY region ORDER BY MAX(masked_col)")]
    [InlineData("SELECT region, MAX(masked_col) AS m FROM demo.main.t WHERE masked_col = 'x' GROUP BY region")]
    [InlineData("SELECT masked_col, COUNT(*) AS n FROM demo.main.t GROUP BY masked_col")]
    [InlineData("SELECT MAX(secret_col) AS m FROM demo.main.t")]
    public async Task AnalysisAndValidation_GiveTheVerdictOfTheExecution(string sql)
    {
        var harness = Harness();
        foreach (var restricted in new[] { true, false })
        {
            foreach (var option in new[] { true, false })
            {
                var execution = await RefusalAsync(() => RunAsync(harness, sql, restricted, option));
                var validation = await RefusalAsync(() => harness.Governed.ValidateWithHintsAsync(
                    sql, Caller(restricted), SqlCompileParityHarness.DataSource, Mode(option)));
                var analysis = await harness.Analysis.AnalyzeQueriesAsync(
                    [QueryAnalysisItem.FromSql(sql, SqlCompileParityHarness.DataSource, "q1", Mode(option))], Caller(restricted));

                string label = $"restricted={restricted} option={option} diagnostics={string.Join(",", analysis.ValidationReport.Diagnostics.Select(d => d.Code))}";
                string? code = execution?.Code;
                (validation?.Code).ShouldBe(code, label);
                QueryAnalysisVerdict.From(analysis).Allowed.ShouldBe(code is null, label);
                if (code is not null)
                {
                    QueryAnalysisVerdict.From(analysis).ErrorCode.ShouldBe(code, label);
                }
            }
        }
    }

    /// <summary>Without the option the analysis asks for clear access to a masked output column, with it the masked shape is what the caller wants.</summary>
    [Fact]
    public async Task Analysis_StillNamesTheMaskedOutputColumns_WithTheOption()
    {
        const string sql = "SELECT id, masked_col FROM demo.main.t";
        var harness = Harness();

        var with = await harness.Analysis.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql(sql, SqlCompileParityHarness.DataSource, "q1", MaskedAggregateMode.Null)], Caller(true));
        var without = await harness.Analysis.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, SqlCompileParityHarness.DataSource, "q1")], Caller(true));

        with.ValidationReport.OutputColumns.Single(c => c.Column == "masked_col").IsMasked.ShouldBeTrue();
        with.AccessRequirements.IsFullyAuthorized.ShouldBeTrue();
        without.AccessRequirements.MissingConsents.ShouldHaveSingleItem().Column.ShouldBe("masked_col");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TheAuditRecord_StatesTheOption_WhenAllowedAndWhenDenied()
    {
        const string field = "\"maskedAggregates\":\"null\"";

        var allowed = Harness();
        await RunAsync(allowed, Report, restricted: true, option: true);
        allowed.Audit.Entries.ShouldContain(e => e.Decision == "ALLOW" && e.DetailsJson.Contains(field, StringComparison.Ordinal));

        var denied = Harness();
        await RefusalAsync(() => RunAsync(denied, "SELECT MAX(masked_col) AS m FROM demo.main.t WHERE masked_col = 'x'", restricted: true, option: true));
        denied.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.DetailsJson.Contains(field, StringComparison.Ordinal));

        var without = Harness();
        await RunAsync(without, "SELECT id FROM demo.main.t", restricted: true, option: false);
        await RefusalAsync(() => RunAsync(without, Report, restricted: true, option: false));
        without.Audit.Entries.ShouldNotBeEmpty();
        without.Audit.Entries.ShouldAllBe(e => !e.DetailsJson.Contains("maskedAggregates", StringComparison.Ordinal));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("INSERT INTO demo.main.t (id, amount) VALUES (1, 2)")]
    [InlineData("INSERT INTO demo.main.t (id, region) SELECT 1, MAX(masked_col) FROM demo.main.t")]
    [InlineData("UPDATE demo.main.t SET amount = 1 WHERE id = 1")]
    [InlineData("DELETE FROM demo.main.t WHERE id = 1")]
    public async Task DataModification_RefusesTheOption(string sql)
    {
        var harness = Harness();

        var execution = await RefusalAsync(() => RunAsync(harness, sql, restricted: false, option: true));
        var validation = await RefusalAsync(() => harness.Governed.ValidateWithHintsAsync(sql, Caller(false), SqlCompileParityHarness.DataSource, MaskedAggregateMode.Null));

        AssertOptionRefused(execution);
        AssertOptionRefused(validation);
    }

    internal static void AssertOptionRefused(SqlErrorMapping? refusal)
    {
        refusal.HasValue.ShouldBeTrue();
        refusal.Value.Status.ShouldBe(422);
        refusal.Value.Code.ShouldBe("SQL_CONSTRUCT_NOT_SUPPORTED");
        refusal.Value.Subject.ShouldBe(new SqlErrorSubject(SqlErrorSubject.Construct, "maskedAggregates"));
        refusal.Value.Hint.ShouldNotBeNull().ShouldContain("maskedAggregates");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PageTokenValues_BindTheOption_AndStayUnchangedWithoutIt()
    {
        var parameters = new Dictionary<string, object?> { ["a"] = 1 };
        var plain = new GovernedSqlQueryRequest("SELECT 1", parameters);

        plain.TokenBoundParameters.ShouldBeSameAs(parameters);
        (plain with { Parameters = null }).TokenBoundParameters.ShouldBeNull();

        var bound = (plain with { MaskedAggregates = MaskedAggregateMode.Null }).TokenBoundParameters.ShouldNotBeNull();
        bound.Count.ShouldBe(2);
        bound["a"].ShouldBe(1);
        bound[GovernedSqlQueryRequest.MaskedAggregatesTokenKey].ShouldBe("null");
        parameters.Count.ShouldBe(1);
        (plain with { Parameters = null, MaskedAggregates = MaskedAggregateMode.Null }).TokenBoundParameters.ShouldNotBeNull().Count.ShouldBe(1);
    }

    [Theory]
    [InlineData(null, true, MaskedAggregateMode.Refuse)]
    [InlineData("null", true, MaskedAggregateMode.Refuse)]
    [InlineData("\"null\"", true, MaskedAggregateMode.Null)]
    [InlineData("\"NULL\"", false, MaskedAggregateMode.Refuse)]
    [InlineData("\" null\"", false, MaskedAggregateMode.Refuse)]
    [InlineData("\"refuse\"", false, MaskedAggregateMode.Refuse)]
    [InlineData("\"\"", false, MaskedAggregateMode.Refuse)]
    [InlineData("1", false, MaskedAggregateMode.Refuse)]
    [InlineData("true", false, MaskedAggregateMode.Refuse)]
    [InlineData("[\"null\"]", false, MaskedAggregateMode.Refuse)]
    [InlineData("{}", false, MaskedAggregateMode.Refuse)]
    [Trait("Category", "Security")]
    public void Parser_AcceptsOnlyTheStringNull(string? json, bool valid, MaskedAggregateMode expected)
    {
        JsonElement? value = json is null ? null : JsonDocument.Parse(json).RootElement.Clone();

        MaskedAggregatesOption.TryParse(value, out var mode).ShouldBe(valid);

        mode.ShouldBe(expected);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("values", "SELECT MAX(masked_col) AS m FROM demo.main.t", null)]
    [InlineData("null", null, "{ t { id } }")]
    [InlineData("null", "SELECT 1", "{ t { id } }")]
    public async Task AnalyzeEndpoint_RefusesAnotherValueAndAnotherKindOfItem(string value, string? sql, string? graphQl)
    {
        var result = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest([new QueryAnalysisItem(GraphQlQuery: graphQl, SqlQuery: sql, DataSource: SqlCompileParityHarness.DataSource, MaskedAggregates: value)]),
            new DefaultHttpContext { User = Caller(true) },
            Harness().Analysis,
            CancellationToken.None);

        result.ShouldBeAssignableTo<IStatusCodeHttpResult>().StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }
}
