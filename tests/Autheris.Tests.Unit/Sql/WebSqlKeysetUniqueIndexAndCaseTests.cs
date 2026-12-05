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
using TrinoSqlEngine.Ast.Emit;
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

    private static IReadOnlyDictionary<string, string> NonNullMeta() =>
        new Dictionary<string, string> { ["nullable"] = "false" };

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
                new TableColumn { ColumnName = "id", DataType = "int", Meta = NonNullMeta() },
                new TableColumn { ColumnName = "code", DataType = "varchar", Meta = NonNullMeta() },
                new TableColumn { ColumnName = "name", DataType = "varchar", Meta = NonNullMeta() },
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
    [Trait("Category", "Security")]
    public async Task KeysetCandidateFor_NoPrimaryKey_RejectsUniqueIndexWhenNullabilityMissingOrUnknown()
    {
        var missingMeta = TableWithIndexes(
            indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
            columns:
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "name", DataType = "varchar" },
            ]);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(missingMeta), TargetSqlDialect.PostgreSql).ShouldBeNull();
        GovernedSqlRewriter.TryResolveDefaultKeysetKeyColumns(missingMeta).ShouldBeNull();

        var pdp = Autheris.Tests.Unit.TestSupport.AccessDecisionPointStubs.Returning(r =>
            Autheris.Domain.Interfaces.TableAccessDecision.Allowed(
                r.Object.Identifier,
                new Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>(),
                rowFilterSql: null,
                hasUnconstrainedColumnAllow: true));
        var user = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity([new System.Security.Claims.Claim("sub", "u1")], "Test"));
        var tenant = new TenantId("tenant_a");
        (await WebSqlViewCatalogColumnResolver.ResolvePrimaryKeyAsync(
            new InMemoryTableMetadataRepository(missingMeta),
            pdp,
            user,
            tenant,
            Autheris.Application.Policy.Pdp.AccessTransport.WebSql,
            "crm",
            ["crm", "customers"])).ShouldBeNull();

        var partialComposite = TableWithIndexes(
            indexes: [new TableIndexDefinition("ux_comp", ["id", "code"], IsUnique: true)],
            columns:
            [
                new TableColumn { ColumnName = "id", DataType = "int", Meta = NonNullMeta() },
                new TableColumn { ColumnName = "code", DataType = "varchar" },
            ]);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(partialComposite), TargetSqlDialect.SqlServer).ShouldBeNull();

        foreach (var unknown in new[] { "", "   ", "unknown", "maybe", "true" })
        {
            var unknownMeta = TableWithIndexes(
                indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
                columns:
                [
                    new TableColumn
                    {
                        ColumnName = "id",
                        DataType = "int",
                        Meta = new Dictionary<string, string> { ["nullable"] = unknown }
                    }
                ]);
            GovernedSqlRewriter.KeysetCandidateFor(SingleTable(unknownMeta), TargetSqlDialect.SqlServer).ShouldBeNull();
        }

        foreach (var (key, value) in new[] { ("nullable", "FALSE"), ("nullable", " 0 "), ("nullable", "no"), ("Nullable", "false") })
        {
            var explicitNonNull = TableWithIndexes(
                indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
                columns:
                [
                    new TableColumn
                    {
                        ColumnName = "id",
                        DataType = "int",
                        Meta = new Dictionary<string, string> { [key] = value }
                    }
                ]);
            var candidate = GovernedSqlRewriter.KeysetCandidateFor(SingleTable(explicitNonNull), TargetSqlDialect.SqlServer);
            candidate.ShouldNotBeNull();
            candidate!.KeyColumns.ToArray().ShouldBe(["id"]);
        }
    }

    [Fact]
    public void KeysetCandidateFor_NoPrimaryKey_RejectsNonUniqueOrTooWideIndex()
    {
        var nonUnique = TableWithIndexes(indexes: [new TableIndexDefinition("ix_id", ["id"], IsUnique: false)]);
        GovernedSqlRewriter.KeysetCandidateFor(SingleTable(nonUnique), TargetSqlDialect.PostgreSql).ShouldBeNull();

        var wideCols = Enumerable.Range(1, 9)
            .Select(i => new TableColumn { ColumnName = $"c{i}", DataType = "int", Meta = NonNullMeta() })
            .ToList();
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
            indexes: [new TableIndexDefinition("ux_id", ["id"], IsUnique: true)],
            columns:
            [
                new TableColumn { ColumnName = "id", DataType = "int", Meta = NonNullMeta() },
                new TableColumn { ColumnName = "name", DataType = "varchar" },
            ]);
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

    [Fact]
    [Trait("Category", "Security")]
    public void ResolveEffectiveKeysetOrdinals_MissingCaseSelectorParameter_FailsClosed()
    {
        var key = CaseNameSortKey("sort");

        GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(key, parameters: null, TargetSqlDialect.PostgreSql, fieldCount: 2)
            .IsDefault.ShouldBeTrue();
        GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(key, new Dictionary<string, object?>(), TargetSqlDialect.PostgreSql, fieldCount: 2)
            .IsDefault.ShouldBeTrue();
        GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                key,
                new Dictionary<string, object?> { ["other"] = "name" },
                TargetSqlDialect.PostgreSql,
                fieldCount: 2)
            .IsDefault.ShouldBeTrue();

        // Explicit NULL is deterministic SQL NULL -> falls through to ELSE (-1).
        var explicitNull = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            key,
            new Dictionary<string, object?> { ["sort"] = null },
            TargetSqlDialect.PostgreSql,
            fieldCount: 2);
        explicitNull.IsDefault.ShouldBeFalse();
        explicitNull.ToArray().ShouldBe([-1, 0]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ResolveEffectiveKeysetOrdinals_GatewayParameterOnly_ResolvesOrdinal()
    {
        var request = new GovernedSqlQueryRequest(
            "SELECT id, name FROM crm.customers ORDER BY CASE @__gql_tf_0 WHEN 'name' THEN name END DESC, id")
        {
            StructuredViewRead = true,
            GatewayParameters = new Dictionary<string, object?> { ["@__gql_tf_0"] = "name" },
        };

        var aliasedKey = CaseNameSortKey("gw_tf_0");
        var resolvedAliased = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            aliasedKey,
            request.TokenBoundParameters,
            TargetSqlDialect.PostgreSql,
            fieldCount: 2);
        resolvedAliased.IsDefault.ShouldBeFalse();
        resolvedAliased.ToArray().ShouldBe([1, 0]);

        var rawKey = CaseNameSortKey("__gql_tf_0");
        var resolvedRaw = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
            rawKey,
            request.TokenBoundParameters,
            TargetSqlDialect.PostgreSql,
            fieldCount: 2);
        resolvedRaw.IsDefault.ShouldBeFalse();
        resolvedRaw.ToArray().ShouldBe([1, 0]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task KeysetCaptureFor_MissingSelectorReturnsNull_AndGatewayOnlySelectorCapturesBranchOrdinal()
    {
        using var pipeline = new GovernedResultCachePipeline(rows: 9, maxOffset: 4, primaryKey: ["id"]);
        var options = Microsoft.Extensions.Options.Options.Create(pipeline.Options);
        var rewriter = new GovernedSqlRewriter(
            options,
            consentResolution: pipeline.Consent,
            tableRepository: pipeline.Repo,
            consentRepository: new InMemoryConsentRepository(),
            policyFactory: GovernedTestSupport.PolicyFactory(pipeline.Repo, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options));

        const string rawSql = "SELECT id, name FROM crm.customers ORDER BY CASE @__gql_tf_0 WHEN 'name' THEN name END DESC, id";
        var gatewayParams = new Dictionary<string, object?> { ["@__gql_tf_0"] = "name" };
        var probeRequest = new GovernedSqlQueryRequest(rawSql)
        {
            StructuredViewRead = true,
            GatewayParameters = gatewayParams,
        };
        var bindNames = GovernedSqlExecutionService.MergeGatewayParameters(probeRequest);
        var sqlForRewrite = GovernedSqlExecutionService.NormalizeClientParameters(rawSql, bindNames, gatewayParams, out _);
        var rewrite = await rewriter.RewriteCoreAsync(
            sqlForRewrite,
            GovernedResultCachePipeline.User(),
            GovernedResultCachePipeline.Tenant,
            "crm",
            dmlContext: null,
            System.Threading.CancellationToken.None,
            page: new SqlPageWindow(0, 2, 1),
            transport: SqlTransports.WebSql);

        using var readerMissing = SeekCaseDescNameThenId(9, []);
        var missingRequest = new GovernedSqlQueryRequest(rawSql, Page: new SqlPageWindow(0, 2, 1), OnPageOutcome: _ => { });
        GovernedSqlExecutor.KeysetCaptureFor(missingRequest, rewrite, readerMissing).ShouldBeNull();

        using var readerGateway = SeekCaseDescNameThenId(9, []);
        var gatewayRequest = new GovernedSqlQueryRequest(rawSql, Page: new SqlPageWindow(0, 2, 1), OnPageOutcome: _ => { })
        {
            StructuredViewRead = true,
            GatewayParameters = gatewayParams,
        };
        using var capture = GovernedSqlExecutor.KeysetCaptureFor(gatewayRequest, rewrite, readerGateway);
        capture.ShouldNotBeNull();
        while (await capture!.ReadAsync()) { }
        capture.LastKeyValues.ShouldNotBeNull();
        capture.LastKeyValues![0].ShouldBe("name000");
        capture.LastKeyValues[1].ShouldBe(Base);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SelectableCaseSort_GatewayParameterOnly_ContinuesPastMaxOffset_WithKeysetTokens()
    {
        const string sql = "SELECT id, name FROM crm.customers ORDER BY CASE @__gql_tf_0 WHEN 'name' THEN name END DESC, id";
        var gatewayParams = new Dictionary<string, object?> { ["@__gql_tf_0"] = "name" };

        using var pipeline = new GovernedResultCachePipeline(rows: 9, maxOffset: 4, primaryKey: ["id"]);
        pipeline.SourceFor = (_, values) => SeekCaseDescNameThenId(9, values);

        var runs = new List<CachePipelineRun>
        {
            await pipeline.RunAsync(
                sql: sql,
                page: new SqlPageWindow(0, 2, 1),
                gatewayParameters: gatewayParams,
                structuredViewRead: true)
        };
        while (runs[^1].Page!.NextToken is { } next && runs.Count < 20)
        {
            runs.Add(await pipeline.RunAsync(
                sql: sql,
                nextToken: next,
                gatewayParameters: gatewayParams,
                structuredViewRead: true));
        }

        runs.Count.ShouldBe(5);
        runs.SelectMany(r => r.Rows).Select(r => int.Parse(r.Split(':')[0]))
            .ShouldBe(Enumerable.Range(Base, 9).Reverse());
        runs[3].Outcomes.ShouldHaveSingleItem().Reason.ShouldBe(WebSqlResultCacheReasons.KeysetPage);
        runs[^1].Page!.NextToken.ShouldBeNull();
        runs[^1].Page!.PagingUnavailable.ShouldBeNull();

        var keysetToken = runs[2].Page!.NextToken.ShouldNotBeNull();
        await Should.ThrowAsync<SqlPagingTokenInvalidException>(() => pipeline.RunAsync(
            sql: sql,
            nextToken: keysetToken,
            gatewayParameters: new Dictionary<string, object?> { ["@__gql_tf_0"] = "other" },
            structuredViewRead: true));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ResolveEffectiveKeysetOrdinals_SqlServerAndOracleCollationAmbiguity_FailsClosed()
    {
        var openKey = CaseLiteralSortKey("sort", "open");
        var cafeKey = CaseLiteralSortKey("sort", "cafe");

        foreach (var dialect in new[] { TargetSqlDialect.SqlServer, TargetSqlDialect.Oracle })
        {
            var exact = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                openKey,
                new Dictionary<string, object?> { ["sort"] = "open" },
                dialect,
                fieldCount: 2);
            exact.IsDefault.ShouldBeFalse();
            exact.ToArray().ShouldBe([1, 0]);

            foreach (var ambiguousOpen in new[] { "open ", "open\t", "Open", "OPEN", "Open ", "\uFF4F\uFF50\uFF45\uFF4E" })
            {
                GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                        openKey,
                        new Dictionary<string, object?> { ["sort"] = ambiguousOpen },
                        dialect,
                        fieldCount: 2)
                    .IsDefault.ShouldBeTrue($"Expected fail-closed for '{ambiguousOpen}' on {dialect}");
            }

            foreach (var ambiguousCafe in new[] { "café", "cafe\u0301", "CAFÉ", "café " })
            {
                GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                        cafeKey,
                        new Dictionary<string, object?> { ["sort"] = ambiguousCafe },
                        dialect,
                        fieldCount: 2)
                    .IsDefault.ShouldBeTrue($"Expected fail-closed for '{ambiguousCafe}' on {dialect}");
            }

            var distinct = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                openKey,
                new Dictionary<string, object?> { ["sort"] = "closed" },
                dialect,
                fieldCount: 2);
            distinct.IsDefault.ShouldBeFalse();
            distinct.ToArray().ShouldBe([-1, 0]);
        }

        // PostgreSQL equality does not ignore case, trailing space, or accents on text literals.
        foreach (var (key, value) in new[] { (openKey, "open "), (openKey, "Open"), (cafeKey, "café") })
        {
            var pg = GovernedSqlExecutor.ResolveEffectiveKeysetOrdinals(
                key,
                new Dictionary<string, object?> { ["sort"] = value },
                TargetSqlDialect.PostgreSql,
                fieldCount: 2);
            pg.IsDefault.ShouldBeFalse();
            pg.ToArray().ShouldBe([-1, 0]);
        }
    }

    [Fact]
    public async Task SelectableCaseSort_SqlServerAndOracle_CollationAmbiguousValues_ProduceNoToken()
    {
        const string sqlServerSql = "SELECT id, name FROM crm.customers ORDER BY CASE @sort WHEN 'open' THEN name END DESC, id";
        using (var sqlServer = new GovernedResultCachePipeline(rows: 9, maxOffset: 2, primaryKey: ["id"], provider: "SqlServer"))
        {
            sqlServer.SourceFor = (_, values) => SeekCaseDescNameThenId(9, values);

            var exact = await sqlServer.RunAsync(
                sql: sqlServerSql,
                page: new SqlPageWindow(2, 2, 2),
                participate: false,
                parameters: new Dictionary<string, object?> { ["sort"] = "open" });
            exact.Page!.NextToken.ShouldNotBeNull();
            exact.Page.PagingUnavailable.ShouldBeNull();

            foreach (var ambiguous in new[] { "open ", "Open" })
            {
                var blocked = await sqlServer.RunAsync(
                    sql: sqlServerSql,
                    page: new SqlPageWindow(2, 2, 2),
                    participate: false,
                    parameters: new Dictionary<string, object?> { ["sort"] = ambiguous });
                blocked.Page!.NextToken.ShouldBeNull();
                blocked.Page.PagingUnavailable.ShouldBe("offset_limit");
            }
        }

        const string sqlServerAccentSql = "SELECT id, name FROM crm.customers ORDER BY CASE @sort WHEN 'cafe' THEN name END DESC, id";
        using (var sqlServerAccent = new GovernedResultCachePipeline(rows: 9, maxOffset: 2, primaryKey: ["id"], provider: "SqlServer"))
        {
            sqlServerAccent.SourceFor = (_, values) => SeekCaseDescNameThenId(9, values);
            var blocked = await sqlServerAccent.RunAsync(
                sql: sqlServerAccentSql,
                page: new SqlPageWindow(2, 2, 2),
                participate: false,
                parameters: new Dictionary<string, object?> { ["sort"] = "café" });
            blocked.Page!.NextToken.ShouldBeNull();
            blocked.Page.PagingUnavailable.ShouldBe("offset_limit");
        }

        const string oracleSql = "SELECT id, score FROM crm.customers ORDER BY CASE @sort WHEN 'open' THEN score END DESC, id";
        TableColumn[] oracleCols =
        [
            new TableColumn { ColumnName = "id", DataType = "number" },
            new TableColumn { ColumnName = "score", DataType = "number" },
        ];
        using (var oracle = new GovernedResultCachePipeline(rows: 9, maxOffset: 2, primaryKey: ["id"], columns: oracleCols, provider: "Oracle"))
        {
            oracle.SourceFor = (_, _) => SeekCaseDescScoreThenId(9);

            var exact = await oracle.RunAsync(
                sql: oracleSql,
                page: new SqlPageWindow(2, 2, 2),
                participate: false,
                parameters: new Dictionary<string, object?> { ["sort"] = "open" });
            exact.Page!.NextToken.ShouldNotBeNull();
            exact.Page.PagingUnavailable.ShouldBeNull();

            foreach (var ambiguous in new[] { "open ", "Open" })
            {
                var blocked = await oracle.RunAsync(
                    sql: oracleSql,
                    page: new SqlPageWindow(2, 2, 2),
                    participate: false,
                    parameters: new Dictionary<string, object?> { ["sort"] = ambiguous });
                blocked.Page!.NextToken.ShouldBeNull();
                blocked.Page.PagingUnavailable.ShouldBe("offset_limit");
            }
        }
    }

    private static KeysetKeyInfo CaseNameSortKey(string parameterName) =>
        CaseLiteralSortKey(parameterName, "name");

    private static KeysetKeyInfo CaseLiteralSortKey(string parameterName, string literal) => new(
        Columns: [$"case({parameterName}=s:{literal.Length}:{literal}->name|else=null)", "id"],
        Descending: [true, false],
        OutputOrdinals: [-1, 0],
        ShapeHash: "0123456789abcdef",
        LeadingCount: 1,
        LeadingSwitches:
        [
            new KeysetCaseSwitch(
                [new KeysetCaseBranch(parameterName, literal, LiteralType.String, 1)],
                ElseOutputOrdinal: -1),
            null
        ]);

    private static DbDataReader SeekCaseDescScoreThenId(int total)
    {
        var table = new DataTable();
        table.Columns.Add("id", typeof(int));
        table.Columns.Add("score", typeof(int));
        for (var i = total - 1; i >= 0; i--)
        {
            table.Rows.Add(Base + i, 100 + i);
        }

        return table.CreateDataReader();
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
