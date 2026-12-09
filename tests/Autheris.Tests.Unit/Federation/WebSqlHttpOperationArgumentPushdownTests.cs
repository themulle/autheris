namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Olap;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.Federation.Pushdown;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ListParameters;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

public sealed class WebSqlHttpOperationArgumentPushdownTests
{
    private const string Tenant = "tenant-a";

    private static ClaimsPrincipal Caller() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER"),
            new Claim("tenant_id", Tenant)
        ], "TestAuth")));

    private static TableMetadata CreateTasksTable(bool includeJobIdColumn, bool completeResponse = true)
    {
        var cols = new List<TableColumn>
        {
            new() { ColumnName = "id", DataType = "varchar" },
            new() { ColumnName = "title", DataType = "varchar" },
            new() { ColumnName = "status", DataType = "varchar" },
            new() { ColumnName = "secret", DataType = "varchar" }
        };
        if (includeJobIdColumn)
        {
            cols.Add(new TableColumn { ColumnName = "jobId", DataType = "varchar" });
        }

        return new TableMetadata
        {
            Identifier = new TableIdentifier("jobs", "api", "tasks"),
            OwnerTenantId = Tenant,
            Table = new Table
            {
                SourceName = "jobs",
                SchemaName = "api",
                TableName = "tasks",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://jobs.example.com",
                    PathTemplate = "/jobs/{jobId}/tasks",
                    CompleteResponse = completeResponse,
                    Parameters =
                    [
                        new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true),
                        new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: false),
                        new HttpEndpointParameter("secret", HttpParameterLocation.Query, "string", Required: false)
                    ]
                }
            },
            Columns = cols,
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["secret"] = new MaskingRule { RuleType = "REDACT", Replacement = "[REDACTED]" }
            }
        };
    }

    private static (CrossSourcePlanner Planner, FederatedStagingService Staging, List<HttpRequestMessage> Requests) BuildPipeline(
        TableMetadata table,
        Func<HttpRequestMessage, HttpResponseMessage>? respond = null)
    {
        var requests = new List<HttpRequestMessage>();
        var httpFactory = new CapturingHttpClientFactory(req =>
        {
            requests.Add(req);
            return respond != null
                ? respond(req)
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""[{"id":"1","title":"Build","status":"open","secret":"s"}]""", Encoding.UTF8, "application/json")
                };
        });
        var executor = new DeclarativeHttpDataSourceExecutor(
            httpFactory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));

        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["jobs"] },
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions { Enabled = true, CrossSource = new CrossSourceOptions { Enabled = true } }
        };

        var staging = new FederatedStagingService(
            new NoopConnectorRegistry(),
            StubColumnMaskingProvider.Asterisks,
            new InMemoryAuditLogRepository(),
            Options.Create(options),
            NullLogger<FederatedStagingService>.Instance,
            executors: [executor],
            metadataRepository: new InMemoryTableMetadataRepository(table));

        return (new CrossSourcePlanner(FastSqlEngine.Default), staging, requests);
    }

    private static (CrossSourcePlan Plan, TableMetadata Table) PlanQuery(
        CrossSourcePlanner planner,
        TableMetadata table,
        string sql,
        IReadOnlyDictionary<string, object?>? parameters = null)
    {
        var sqlEngine = FastSqlEngine.Default;
        var norm = GovernedSqlExecutionService.NormalizeClientParameters(sql, parameters, out _);
        var metadata = sqlEngine.AnalyzeAsync(norm.AsMemory()).GetAwaiter().GetResult();
        var (tree, _) = sqlEngine.Parse(norm.AsMemory());
        var ast = new TrinoSqlEngine.Ast.Builder.SqlAstBuilder(new TrinoSqlEngine.Ast.Builder.AstBuilderOptions
        {
            AllowedFunctions = TrinoSqlEngine.SqlFunctionAllowlists.DuckDb
        }).BuildStatement(tree);

        var target = metadata.ReferencedTables.Single();
        var resolved = new ResolvedSourceTable(target, table.Identifier, table, "jobs");
        var colAccess = table.Columns.ToDictionary(
            c => c.ColumnName,
            c => string.Equals(c.ColumnName, "secret", StringComparison.OrdinalIgnoreCase)
                ? ColumnAccessLevel.Mask
                : ColumnAccessLevel.Clear,
            StringComparer.OrdinalIgnoreCase);
        var decision = TableAccessDecision.Allowed(table.Identifier, colAccess, hasUnconstrainedColumnAllow: true);
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision> { [table.Identifier] = decision };
        var paramContract = FederatedParameterContract.Create(parameters, ListParameterLimits.From(new WebSqlOptions()));

        var plan = planner.Plan(
            norm,
            metadata,
            [resolved],
            decisions,
            new CrossSourceOptions { Enabled = true },
            Caller(),
            new TenantId(Tenant),
            statement: ast,
            parameters: paramContract);

        return (plan, table);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WhereEquality_OnHttpTable_PushesRequiredPathAndOptionalQueryArgs_AndStagesRows(bool includeJobIdColumn)
    {
        var table = CreateTasksTable(includeJobIdColumn);
        var (planner, staging, requests) = BuildPipeline(table);

        var (plan, _) = PlanQuery(
            planner,
            table,
            "SELECT id, title FROM jobs.api.tasks WHERE jobId = 'j-42' AND status = 'open'");

        var req = plan.StagingRequests.ShouldHaveSingleItem();
        req.HttpOperationArguments.ShouldNotBeNull();
        req.HttpOperationArguments!["jobId"].ShouldBe("j-42");
        req.HttpOperationArguments["status"].ShouldBe("open");

        if (!includeJobIdColumn)
        {
            // Non-column parameter comparison was rewritten to literal equality so DuckDB does not fail on missing column.
            plan.GeneratedDuckDbSql.ShouldNotContain("\"jobId\"");
        }

        var staged = await staging.StageAsync(
            plan.StagingRequests,
            Caller(),
            new TenantId(Tenant),
            new FederationBudget(5, 1000, 1000, 1024 * 1024, 1024 * 1024, 30, 2));

        requests.ShouldHaveSingleItem().RequestUri!.ToString().ShouldBe("https://jobs.example.com/jobs/j-42/tasks?status=open");
        staged.ShouldHaveSingleItem().GovernedRows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task WhereEquality_WithBoundParameter_PushesClientParameterValue()
    {
        var table = CreateTasksTable(includeJobIdColumn: false);
        var (planner, staging, requests) = BuildPipeline(table);

        var (plan, _) = PlanQuery(
            planner,
            table,
            "SELECT id, title FROM jobs.api.tasks WHERE jobId = @targetJob",
            new Dictionary<string, object?> { ["targetJob"] = "j-bound" });

        var staged = await staging.StageAsync(
            plan.StagingRequests,
            Caller(),
            new TenantId(Tenant),
            new FederationBudget(5, 1000, 1000, 1024 * 1024, 1024 * 1024, 30, 2));

        requests.ShouldHaveSingleItem().RequestUri!.ToString().ShouldBe("https://jobs.example.com/jobs/j-bound/tasks");
        staged.ShouldHaveSingleItem().GovernedRows.Count.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT id FROM jobs.api.tasks")]
    [InlineData("SELECT id FROM jobs.api.tasks WHERE jobId = 'j1' OR status = 'open'")]
    public async Task MissingOrOrDisjunctiveRequiredArgument_ThrowsNamedError_WithZeroUpstreamRequests(string sql)
    {
        var table = CreateTasksTable(includeJobIdColumn: true, completeResponse: false);
        var (planner, staging, requests) = BuildPipeline(
            table,
            _ => throw new InvalidOperationException("Upstream must never be called."));

        var (plan, _) = PlanQuery(planner, table, sql);

        var ex = await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            staging.StageAsync(
                plan.StagingRequests,
                Caller(),
                new TenantId(Tenant),
                new FederationBudget(5, 1000, 1000, 1024 * 1024, 1024 * 1024, 30, 2)));

        ex.ErrorCode.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(400);
        mapped.Code.ShouldBe(HttpEndpointErrorCodes.RequiredArgumentMissing);
        requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TraversalPayloadInWherePushdown_ThrowsSecurityException_AndNeverPushesMaskedColumn()
    {
        var table = CreateTasksTable(includeJobIdColumn: true);
        var (planner, staging, requests) = BuildPipeline(
            table,
            _ => throw new InvalidOperationException("Upstream must never be called."));

        var (traversalPlan, _) = PlanQuery(
            planner,
            table,
            "SELECT id FROM jobs.api.tasks WHERE jobId = '../secret'");

        await Should.ThrowAsync<SecurityException>(() =>
            staging.StageAsync(
                traversalPlan.StagingRequests,
                Caller(),
                new TenantId(Tenant),
                new FederationBudget(5, 1000, 1000, 1024 * 1024, 1024 * 1024, 30, 2)));
        requests.ShouldBeEmpty();

        Should.Throw<WebSqlPolicyException>(() =>
            PlanQuery(
                planner,
                table,
                "SELECT id FROM jobs.api.tasks WHERE jobId = 'j1' AND secret = 'guess'"));

        // Defense in depth: even if the extractor runs directly, masked columns are never extracted into upstream args.
        var (astTree, _) = FastSqlEngine.Default.Parse("SELECT id FROM jobs.api.tasks WHERE jobId = 'j1' AND secret = 'guess'".AsMemory());
        var astStmt = new TrinoSqlEngine.Ast.Builder.SqlAstBuilder(new TrinoSqlEngine.Ast.Builder.AstBuilderOptions
        {
            AllowedFunctions = TrinoSqlEngine.SqlFunctionAllowlists.DuckDb
        }).BuildStatement(astTree);
        var meta = await FastSqlEngine.Default.AnalyzeAsync("SELECT id FROM jobs.api.tasks WHERE jobId = 'j1' AND secret = 'guess'".AsMemory());
        var resolved = new ResolvedSourceTable(meta.ReferencedTables.Single(), table.Identifier, table, "jobs");
        var decision = TableAccessDecision.Allowed(
            table.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["jobId"] = ColumnAccessLevel.Clear,
                ["secret"] = ColumnAccessLevel.Mask
            },
            hasUnconstrainedColumnAllow: true);
        var extracted = HttpOperationArgumentPushdownExtractor.Extract(
            astStmt,
            resolved,
            decision,
            [resolved],
            clientParameters: null);
        extracted.OperationArguments.ShouldNotBeNull();
        extracted.OperationArguments!["jobId"].ShouldBe("j1");
        extracted.OperationArguments!.ContainsKey("secret").ShouldBeFalse();
    }

    private sealed class CapturingHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handler));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class NoopConnectorRegistry : IAutherisConnectorRegistry
    {
        public void RegisterConnector(string catalogName, IAutherisConnector connector) { }
        public void RegisterFactory(IAutherisConnectorFactory factory) { }
        public IAutherisConnector? GetConnector(string catalogName) => null;
        public IReadOnlyCollection<IAutherisConnector> GetAllConnectors() => [];
        public bool TryGetConnectorForTable(TableIdentifier table, out IAutherisConnector? connector)
        {
            connector = null;
            return false;
        }
    }
}
