namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;
using Autheris.Tests.Unit.TestSupport;

/// <summary>
/// Syntax verdicts of SQL query analysis come from the parser: a statement is refused for what it says, never for the letters its text
/// happens to end with.
/// </summary>
public sealed class QueryAnalysisSqlSyntaxTests
{
    private static ClaimsPrincipal Caller() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER")], "Bearer"));

    private static QueryAnalysisService CreateService()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("demo", "main", "orders"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "demo", SchemaName = "main", TableName = "orders", IsActive = true },
            Columns =
            [
                new TableColumn { ColumnName = "order_id", DataType = "int" },
                new TableColumn { ColumnName = "region", DataType = "varchar" },
                new TableColumn { ColumnName = "valid_from", DataType = "date" },
                new TableColumn { ColumnName = "note", DataType = "varchar" }
            ]
        };
        return new QueryAnalysisService(new InMemoryTableMetadataRepository(table), new InMemoryConsentRepository(), AnalysisDecisions.Over(new InMemoryConsentRepository()));
    }

    private static readonly Func<QueryValidationDiagnostic, bool> IsSyntaxErrorFunc = d =>
        d.Code == GovernedSqlErrorCodes.SyntaxError || d.Code == QueryDiagnosticCodes.SyntaxError;

    private static async Task<IReadOnlyList<QueryValidationDiagnostic>> DiagnosticsAsync(string sql)
    {
        var result = await CreateService().AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, name: "q")], Caller());
        return result.ValidationReport.Diagnostics;
    }

    [Theory]
    [InlineData("SELECT region, COUNT(*) AS n FROM demo.main.orders GROUP BY region")]
    [InlineData("SELECT order_id, region FROM demo.main.orders ORDER BY region")]
    [InlineData("SELECT order_id, valid_from FROM demo.main.orders ORDER BY valid_from")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE note = 'a (b' ORDER BY order_id")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE note = 'it''s (' ORDER BY order_id")]
    [InlineData("SELECT order_id /* ( */ FROM demo.main.orders")]
    [InlineData("SELECT order_id FROM demo.main.orders -- )")]
    [InlineData("SELECT \"order_id\", \"re(gion\" FROM demo.main.orders")]
    public async Task ValidStatements_AreNotReportedAsSyntaxErrors(string sql)
    {
        var diagnostics = await DiagnosticsAsync(sql);

        diagnostics.ShouldNotContain(d => IsSyntaxErrorFunc(d), string.Join("; ", diagnostics.Select(d => d.Message)));
    }

    [Theory]
    [InlineData("SELECT order_id FROM demo.main.orders JOIN demo.main.orders o2 ON")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE")]
    [InlineData("SELECT order_id FROM demo.main.orders JOIN")]
    [InlineData("SELECT order_id FROM")]
    [InlineData("SELECT order_id, FROM demo.main.orders,")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE (order_id = 1")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE order_id = 1)")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE note = 'open")]
    [InlineData("SELECT")]
    public async Task IncompleteStatements_AreStillReportedAsSyntaxErrors(string sql)
    {
        var diagnostics = await DiagnosticsAsync(sql);

        diagnostics.ShouldContain(d => IsSyntaxErrorFunc(d));
    }
}
