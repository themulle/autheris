using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using Xunit;

public sealed class WebSqlSameSourceSubtreeTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(
        string domain,
        string schema,
        string table,
        DataSourceType dsType,
        IReadOnlyList<string> columns,
        DatabaseDialect dialect = DatabaseDialect.PostgreSql,
        Dictionary<string, MaskingRule>? masking = null)
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, schema, table),
            Table = new Table
            {
                TableName = table,
                SchemaName = schema,
                SourceType = dsType == DataSourceType.Sql ? dialect.ToString() : "Http",
                DataSourceType = dsType,
                SourceName = domain,
                IsActive = true
            },
            Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList(),
            ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        };
    }

    private static SqlStatement Parse(string sql)
    {
        var (tree, _) = Engine.Parse(sql.AsMemory());
        return new SqlAstBuilder(new AstBuilderOptions
        {
            EnforceFunctionPolicy = true,
            AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.DuckDb)
        }).BuildStatement(tree);
    }

    [Fact]
    public async Task QueryAnalysis_JoinWithinOneSource_ReportsNoSubtree()
    {
        var sql = "SELECT o.id, oi.item_name, s.status " +
                  "FROM sales.public.orders o " +
                  "JOIN sales.public.order_items oi ON o.id = oi.order_id " +
                  "JOIN inventory.dbo.stocks s ON oi.item_id = s.id";

        var ordersTable = CreateTable("sales", "public", "orders", DataSourceType.Sql, ["id"], DatabaseDialect.PostgreSql);
        var itemsTable = CreateTable("sales", "public", "order_items", DataSourceType.Sql, ["id", "order_id", "item_name", "item_id"], DatabaseDialect.PostgreSql);
        var stocksTable = CreateTable("inventory", "dbo", "stocks", DataSourceType.Sql, ["id", "status"], DatabaseDialect.SqlServer);

        var metadataRepo = global::Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        metadataRepo.StubAllTables(new[] { ordersTable, itemsTable, stocksTable });

        var consentRepo = Substitute.For<IConsentRepository>();
        consentRepo.GetAllActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(),
                Arg.Any<IEnumerable<string>?>(),
                Arg.Any<DateTimeOffset?>(),
                Arg.Any<CancellationToken>())
            .Returns(new[]
            {
                new Consent { TableIdentifier = ordersTable.Identifier, Effect = ConsentEffect.Allow, GranteeSid = new Sid("user-1"), ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(10) },
                new Consent { TableIdentifier = itemsTable.Identifier, Effect = ConsentEffect.Allow, GranteeSid = new Sid("user-1"), ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(10) },
                new Consent { TableIdentifier = stocksTable.Identifier, Effect = ConsentEffect.Allow, GranteeSid = new Sid("user-1"), ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(10) }
            });

        var analysisService = new QueryAnalysisService(
            metadataRepo,
            consentRepo,
            AnalysisDecisions.Over(consentRepo),
            analysisOptions: new QueryAnalysisOptions());

        var caller = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "user-1"), new Claim("sid", "user-1")], "TestAuth"));

        var result = await analysisService.AnalyzeQueriesAsync(
            new[] { QueryAnalysisItem.FromSql(sql, name: "cross_source_subtree_query") },
            caller);

        result.ValidationReport.IsValid.ShouldBeTrue();
        result.Federation.ShouldNotBeNull();
        (result.Federation.Subtrees ?? []).ShouldBeEmpty();
    }
}
