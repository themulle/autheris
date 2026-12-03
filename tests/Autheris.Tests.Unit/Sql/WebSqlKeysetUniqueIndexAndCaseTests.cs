namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.View;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql.ResultCache;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #1338: WebSQL keyset continuation over non-nullable unique indexes (when no primary key is declared)
/// and leading deterministic <c>CASE @sort</c> expressions in front of the key.
/// </summary>
public sealed class WebSqlKeysetUniqueIndexAndCaseTests
{
    private const int Base = WebSqlKeysetPagingTests.Base;

    private static IReadOnlyDictionary<TableIdentity, TableMetadata> SingleTable(TableMetadata metadata) =>
        new Dictionary<TableIdentity, TableMetadata> { [new TableIdentity("crm", "customers")] = metadata };

    private static TableMetadata TableWithIndexes(
        IReadOnlyList<string>? primaryKey = null,
        IReadOnlyList<TableIndexDefinition>? indexes = null,
        IReadOnlyList<TableColumn>? columns = null) => new()
        {
            Identifier = new TableIdentifier("crm", "crm", "customers"),
            Table = new Table
            {
                TableName = "customers",
                SchemaName = "crm",
                SourceName = "crm",
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            PrimaryKeyColumns = primaryKey ?? [],
            Indexes = indexes ?? [],
            Columns = columns ??
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "code", DataType = "varchar" },
                new TableColumn { ColumnName = "name", DataType = "varchar" },
            ]
        };

    [Fact]
    public void KeysetCandidateFor_NoPrimaryKey_AcceptsNonNullUniqueIndex()
    {
        var table = TableWithIndexes(indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)]);

        var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(table), TargetSqlDialect.SqlServer);

        candidate.ShouldNotBeNull();
        candidate!.KeyColumns.ToArray().ShouldBe(["id"]);
        candidate.AlternateKeys.IsDefaultOrEmpty.ShouldBeTrue();
    }

    [Fact]
    public void KeysetCandidateFor_NoPrimaryKey_PrefersFewestColumnsAndIncludesAlternates()
    {
        var table = TableWithIndexes(indexes:
        [
            new TableIndexDefinition("ux_composite", ["code", "name"], IsUnique: true),
            new TableIndexDefinition("ux_id", ["id"], IsUnique: true)
        ]);

        var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(table), TargetSqlDialect.PostgreSql);

        candidate.ShouldNotBeNull();
        candidate!.KeyColumns.ToArray().ShouldBe(["id"]);
        candidate.AlternateKeys.Length.ShouldBe(1);
        candidate.AlternateKeys[0].ToArray().ShouldBe(["code", "name"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetCandidateFor_NoPrimaryKey_RejectsNullableUniqueIndex()
    {
        var table = TableWithIndexes(
            indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
            columns:
            [
                new TableColumn
                {
                    ColumnName = "id",
                    DataType = "int",
                    Meta = new Dictionary<string, string> { ["nullable"] = "true" }
                },
                new TableColumn { ColumnName = "name", DataType = "varchar" }
            ]);

        var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(table), TargetSqlDialect.SqlServer);

        candidate.ShouldBeNull();
    }

    [Fact]
    public void KeysetCandidateFor_NoPrimaryKey_RejectsNonUniqueOrTooWideIndex()
    {
        var nonUnique = TableWithIndexes(indexes: [new TableIndexDefinition("ix_id", ["id"], IsUnique: false)]);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(nonUnique), TargetSqlDialect.PostgreSql).ShouldBeNull();

        var wideCols = Enumerable.Range(1, 9).Select(i => new TableColumn { ColumnName = $"c{i}", DataType = "int" }).ToList();
        var wideIdx = TableWithIndexes(
            indexes: [new TableIndexDefinition("ux_wide", wideCols.Select(c => c.ColumnName).ToList(), IsUnique: true)],
            columns: wideCols);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(wideIdx), TargetSqlDialect.PostgreSql).ShouldBeNull();
    }

    [Fact]
    public void KeysetCandidateFor_NoPrimaryKey_OracleRejectsTextUniqueIndexAndAcceptsInt()
    {
        var textOnly = TableWithIndexes(indexes: [new TableIndexDefinition("ux_code", ["code"], IsUnique: true)]);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(textOnly), TargetSqlDialect.Oracle).ShouldBeNull();

        var mixed = TableWithIndexes(indexes:
        [
            new TableIndexDefinition("ux_code", ["code"], IsUnique: true),
            new TableIndexDefinition("ux_id", ["id"], IsUnique: true)
        ]);
        var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(mixed), TargetSqlDialect.Oracle);
        candidate.ShouldNotBeNull();
        candidate!.KeyColumns.ToArray().ShouldBe(["id"]);
        candidate.AlternateKeys.IsDefaultOrEmpty.ShouldBeTrue();
    }

    [Fact]
    public void KeysetCandidateFor_PrimaryKeyTakesPrecedenceOverUniqueIndex()
    {
        var table = TableWithIndexes(
            primaryKey: ["id"],
            indexes: [new TableIndexDefinition("ux_code", ["code"], IsUnique: true)]);

        var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(table), TargetSqlDialect.PostgreSql);

        candidate.ShouldNotBeNull();
        candidate!.KeyColumns.ToArray().ShouldBe(["id"]);
        candidate.AlternateKeys.IsDefaultOrEmpty.ShouldBeTrue();
    }

    [Fact]
    public async Task UniqueIndexOnlyTable_ContinuesPastMaxOffset_WithKeysetTokens()
    {
        using var pipeline = new GovernedResultCachePipeline(
            rows: 9,
            maxOffset: 4,
            primaryKey: [],
            indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)]);
        pipeline.SourceFor = (_, values) => WebSqlKeysetPagingTests.SeekRows(9, values);

        var runs = new List<CachePipelineRun> { await pipeline.RunAsync(page: new SqlPageWindow(0, 2, 1)) };
        while (runs[^1].Page!.NextToken is { } next && runs.Count < 20)
        {
            runs.Add(await pipeline.RunAsync(nextToken: next));
        }

        runs.Count.ShouldBe(5);
        runs.SelectMany(r => r.Rows).Select(r => int.Parse(r.Split(':')[0])).ShouldBe(Enumerable.Range(Base, 9));
        runs[3].Outcomes.ShouldHaveSingleItem().Reason.ShouldBe(WebSqlResultCacheReasons.KeysetPage);
        runs[^1].Page!.NextToken.ShouldBeNull();
        runs[^1].Page!.PagingUnavailable.ShouldBeNull();
    }

    [Fact]
    public async Task SelectableCaseSort_ContinuesPastMaxOffset_WithKeysetTokens()
    {
        const string sql = "SELECT id, name FROM crm.customers ORDER BY CASE @sort WHEN 'name' THEN name END DESC, id";
        var parameters = new Dictionary<string, object?> { ["sort"] = "name" };

        using var pipeline = new GovernedResultCachePipeline(rows: 9, maxOffset: 4, primaryKey: ["id"]);
        pipeline.SourceFor = (_, values) => SeekCaseDescNameThenId(9, values);

        var runs = new List<CachePipelineRun>
        {
            await pipeline.RunAsync(sql: sql, parameters: parameters, page: new SqlPageWindow(0, 2, 1))
        };
        while (runs[^1].Page!.NextToken is { } next && runs.Count < 20)
        {
            runs.Add(await pipeline.RunAsync(sql: sql, parameters: parameters, nextToken: next));
        }

        runs.Count.ShouldBe(5);
        runs.SelectMany(r => r.Rows).Select(r => int.Parse(r.Split(':')[0]))
            .ShouldBe(Enumerable.Range(Base, 9).Reverse());
        runs[3].Outcomes.ShouldHaveSingleItem().Reason.ShouldBe(WebSqlResultCacheReasons.KeysetPage);
        runs[^1].Page!.NextToken.ShouldBeNull();
        runs[^1].Page!.PagingUnavailable.ShouldBeNull();
    }

    [Fact]
    public async Task SelectableCaseSort_NullParam_FallsThroughToKeyTiebreaker_PastMaxOffset()
    {
        const string sql = "SELECT id, name FROM crm.customers ORDER BY CASE @sort WHEN 'name' THEN name END DESC, id";
        var parameters = new Dictionary<string, object?> { ["sort"] = null };

        using var pipeline = new GovernedResultCachePipeline(rows: 9, maxOffset: 4, primaryKey: ["id"]);
        pipeline.SourceFor = (_, values) => WebSqlKeysetPagingTests.SeekRows(9, values);

        var runs = new List<CachePipelineRun>
        {
            await pipeline.RunAsync(sql: sql, parameters: parameters, page: new SqlPageWindow(0, 2, 1))
        };
        while (runs[^1].Page!.NextToken is { } next && runs.Count < 20)
        {
            runs.Add(await pipeline.RunAsync(sql: sql, parameters: parameters, nextToken: next));
        }

        runs.Count.ShouldBe(5);
        runs.SelectMany(r => r.Rows).Select(r => int.Parse(r.Split(':')[0])).ShouldBe(Enumerable.Range(Base, 9));
        runs[3].Outcomes.ShouldHaveSingleItem().Reason.ShouldBe(WebSqlResultCacheReasons.KeysetPage);
        runs[^1].Page!.NextToken.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ResolveEffectiveKeysetOrdinals_SqlServerCaseOnlyMismatch_FailsClosed()
    {
        var key = new KeysetKeyInfo(
            Columns: ["case(sort=s:4:name->name|else=null)", "id"],
            Descending: [true, false],
            OutputOrdinals: [-1, 0],
            ShapeHash: "0123456789abcdef",
            LeadingCount: 1,
            LeadingSwitches:
            [
                new KeysetCaseSwitch(
                    [new KeysetCaseBranch("sort", "name", LiteralType.String, 1)],
                    ElseOutputOrdinal: -1),
                null
            ]);

        // Exact match succeeds on SQL Server.
        var exact = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            key,
            new Dictionary<string, object?> { ["sort"] = "name" },
            TargetSqlDialect.SqlServer,
            fieldCount: 2);
        exact.IsDefault.ShouldBeFalse();
        exact.ToArray().ShouldBe([1, 0]);

        // Case-only mismatch fails closed on SQL Server (collation could be CI or CS).
        var caseMismatch = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            key,
            new Dictionary<string, object?> { ["sort"] = "NAME" },
            TargetSqlDialect.SqlServer,
            fieldCount: 2);
        caseMismatch.IsDefault.ShouldBeTrue();

        // On PostgreSQL, case-only mismatch deterministically does not match and falls through to ELSE (-1).
        var pgMismatch = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            key,
            new Dictionary<string, object?> { ["sort"] = "NAME" },
            TargetSqlDialect.PostgreSql,
            fieldCount: 2);
        pgMismatch.IsDefault.ShouldBeFalse();
        pgMismatch.ToArray().ShouldBe([-1, 0]);
    }

    [Fact]
    public async Task WebSqlViewCatalogColumnResolver_NoPrimaryKey_FallsBackToNonNullUniqueIndex()
    {
        var nonNullUnique = TableWithIndexes(indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)]);
        var repo = new InMemoryTableMetadataRepository(nonNullUnique);
        var pdp = Autheris.Tests.Unit.TestSupport.AccessDecisionPointStubs.Returning(r =>
            Autheris.Domain.Interfaces.TableAccessDecision.Allowed(
                r.Object.Identifier,
                new Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>(),
                rowFilterSql: null,
                hasUnconstrainedColumnAllow: true));
        var user = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity([new System.Security.Claims.Claim("sub", "u1")], "Test"));
        var tenant = new TenantId("tenant_a");

        var resolved = await WebSqlViewCatalogColumnResolver.ResolvePrimaryKeyAsync(
            repo, pdp, user, tenant, Autheris.Application.Policy.Pdp.AccessTransport.WebSql, "crm", ["crm", "customers"]);
        resolved.ShouldNotBeNull();
        resolved!.ToArray().ShouldBe(["id"]);

        var nullableUnique = TableWithIndexes(
            indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
            columns:
            [
                new TableColumn
                {
                    ColumnName = "id",
                    DataType = "int",
                    Meta = new Dictionary<string, string> { ["nullable"] = "true" }
                }
            ]);
        var nullableRepo = new InMemoryTableMetadataRepository(nullableUnique);
        (await WebSqlViewCatalogColumnResolver.ResolvePrimaryKeyAsync(
            nullableRepo, pdp, user, tenant, Autheris.Application.Policy.Pdp.AccessTransport.WebSql, "crm", ["crm", "customers"])).ShouldBeNull();
    }

    [Fact]
    public void WebSqlReference_DocumentsUniqueIndexAndSelectableCaseKeyset()
    {
        var reference = McpQueryGuideBuilder.BuildWebSqlReference("v2.3.0");
        reference.ShouldContain("non-nullable unique index");
        reference.ShouldContain("describe_dataset");
        reference.ShouldContain("CASE @sort WHEN <literal> THEN <column> END");
    }

    private static DbDataReader SeekCaseDescNameThenId(int total, object?[] values)
    {
        // Rows ordered by name DESC, id ASC: name008..name000.
        string? afterName = values.OfType<string>().LastOrDefault(v => v.Length == 7 && v.StartsWith("name", StringComparison.Ordinal));
        int? afterId = values.OfType<int>().Cast<int?>().LastOrDefault();

        var table = new DataTable();
        table.Columns.Add("id", typeof(int));
        table.Columns.Add("name", typeof(string));
        for (var i = total - 1; i >= 0; i--)
        {
            int id = Base + i;
            string name = $"name{i:000}";
            if (afterName is null
                || string.CompareOrdinal(name, afterName) < 0
                || (string.Equals(name, afterName, StringComparison.Ordinal) && afterId is not null && id > afterId))
            {
                table.Rows.Add(id, name);
            }
        }

        return table.CreateDataReader();
    }
}
