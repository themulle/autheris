namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Mcp;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Collection("CatalogRelation")]
public sealed class HttpTableOperationArgumentsGraphQlTests
{
    private static readonly TableIdentifier JobsSqlId = new("jobs", "dbo", "jobs");
    private static readonly TableIdentifier TasksHttpId = new("jobs", "api", "tasks");

    private static ClaimsPrincipal Caller(string sid = "S-1-5-21-ALICE") =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.NameIdentifier, sid)        ], "TestAuth")));

    private static TableMetadata CreateTasksHttpTable(
        bool includeJobIdColumn = true,
        IReadOnlyList<HttpEndpointParameter>? parameters = null)
    {
        var cols = new List<TableColumn>
        {
            new() { ColumnName = "id", DataType = "varchar" },
            new() { ColumnName = "title", DataType = "varchar" },
            new() { ColumnName = "status", DataType = "varchar" },
            new() { ColumnName = "secret_note", DataType = "varchar" }
        };
        if (includeJobIdColumn)
        {
            cols.Add(new TableColumn { ColumnName = "jobId", DataType = "varchar" });
        }

        return new TableMetadata
        {
            Identifier = TasksHttpId,
            Table = new Table
            {
                SourceName = "jobs_api",
                SchemaName = "api",
                TableName = "tasks",
                DataSourceType = DataSourceType.HttpDeclarative,
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://jobs.example.com",
                    PathTemplate = "/jobs/{jobId}/tasks",
                    Parameters = parameters ??
                    [
                        new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true, Description: "Job identifier"),
                        new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: false, Description: "Optional status filter")
                    ]
                }
            },
            Columns = cols,
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["secret_note"] = new MaskingRule { RuleType = "REDACT", Replacement = "[REDACTED]" }
            }
        };
    }

    private static TableMetadata CreateJobsSqlTable() => new()
    {
        Identifier = JobsSqlId,
        Table = new Table
        {
            SourceName = "jobs_db",
            SchemaName = "dbo",
            TableName = "jobs",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "varchar" },
            new TableColumn { ColumnName = "name", DataType = "varchar" }
        ]
    };

    private static (IRequestExecutor Executor, List<HttpRequestMessage> Requests) BuildGraphQlPipeline(
        IReadOnlyList<TableMetadata> tables,
        IReadOnlyList<TableRelation> relations,
        Func<HttpRequestMessage, HttpResponseMessage> httpResponder,
        Func<TableIdentifier, TableAccessDecision>? decide = null,
        string? sqlJsonPayload = null,
        ClaimsPrincipal? caller = null,
        bool crossSourceEnabled = false)
    {
        var requests = new List<HttpRequestMessage>();
        var httpFactory = new LocalHttpClientFactory(req =>
        {
            requests.Add(req);
            return httpResponder(req);
        });
        var httpExecutor = new DeclarativeHttpDataSourceExecutor(
            httpFactory,
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));

        var metaRepo = new InMemoryTableMetadataRepository(tables.ToArray());
        var relRepo = new InMemoryTableRelationRepository(relations.ToArray());
        var auditRepo = new InMemoryAuditLogRepository();

        var principal = caller ?? Caller();
        var accessResolver = new StubTableAccessResolver((_, id) =>
        {
            var t = tables.Single(x => x.Identifier == id);
            var decision = decide != null
                ? decide(id)
                : TableAccessDecision.Allowed(
                    id,
                    t.Columns.ToDictionary(
                        c => c.ColumnName,
                        c => string.Equals(c.ColumnName, "secret_note", StringComparison.OrdinalIgnoreCase)
                            ? ColumnAccessLevel.Mask
                            : ColumnAccessLevel.Clear,
                        StringComparer.OrdinalIgnoreCase),
                    hasUnconstrainedColumnAllow: true);
            return new ResolvedTableAccess(
                t,
                decision,
                new Sid("S-1-5-21-ALICE"),
                principal);
        });

        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { CrossSource = new CrossSourceOptions { Enabled = crossSourceEnabled } },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["jobs_db"] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSql",
                        ConnectionString = "Host=localhost;Database=jobs"
                    }
                }
            }
        });

        var sqlConnFactory = new LocalSqlConnectionFactory(sqlJsonPayload ?? "[]");
        var pdp = new LocalAccessDecisionPoint(accessResolver, principal);
        var executionGateway = new StubGatewayExecutionService
        {
            OnExecuteDeclarativeHttp = (table, reqPrincipal, decision, queryArgs, fields, headers, ct) =>
                httpExecutor.ExecuteAsync(
                    new DataSourceExecutionContext(
                        string.IsNullOrWhiteSpace(table.Table.SourceName) ? table.Identifier.Domain : table.Table.SourceName,
                        table,
                        reqPrincipal,
                        decision,
                        queryArgs ?? new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase),
                        fields ?? Array.Empty<string>(),
                        headers),
                    ct)
        };
        var rowReader = new GovernedCrossSourceRowReader(
            sqlConnFactory,
            options,
            new NoopSessionInitializer());
        var maskingProvider = new StubColumnMaskingProvider((_, _, rule) => rule.Replacement ?? "[REDACTED]");
        var crossResolver = new CrossSourceRelationResolver(
            metaRepo,
            pdp,
            rowReader,
            maskingProvider,
            auditRepo,
            executionService: executionGateway);

        var treeService = new GovernedTreeQueryService(
            accessResolver,
            sqlConnFactory,
            auditRepo,
            maskingProvider,
            options,
            sessionInitializer: new NoopSessionInitializer(),
            crossSourceResolver: crossResolver,
            relationRepository: relRepo,
            executionService: executionGateway);

        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(metaRepo);
        services.AddSingleton<ITableRelationRepository>(relRepo);
        services.AddSingleton<IGovernedTreeQueryService>(treeService);
        services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext { User = caller ?? Caller() }
        });
        services.AddSingleton(options);

        var executor = services
            .AddGraphQLServer()
            .AddQueryType<Query>()
            .AddErrorFilter(sp => new ErrorSanitizingFilter(
                new TestHostEnvironment("Production"),
                NullLogger<ErrorSanitizingFilter>.Instance))
            .UseRequest<CatalogOperationCleanupMiddleware>()
            .UseDefaultPipeline()
            .AddTypeModule(sp => new CatalogGraphQlTypeModule(
                sp.GetRequiredService<ITableMetadataRepository>(),
                sp.GetRequiredService<ITableRelationRepository>(),
                crossSourceEnabled: crossSourceEnabled,
                aggregationEnabled: false))
            .BuildRequestExecutorAsync()
            .AsTask()
            .GetAwaiter()
            .GetResult();

        return (executor, requests);
    }

    [Fact]
    public async Task SchemaAndMap_ExposeHttpOperationArguments_WithoutAggregatesOrConnections_AndUpdateFingerprint()
    {
        var tasksV1 = CreateTasksHttpTable();
        var tasksV2 = CreateTasksHttpTable(parameters:
        [
            new HttpEndpointParameter("jobId", HttpParameterLocation.Path, "string", Required: true),
            new HttpEndpointParameter("priority", HttpParameterLocation.Query, "integer", Required: false)
        ]);

        var model1 = await CatalogSchemaModel.BuildAsync(new InMemoryTableMetadataRepository(tasksV1), new InMemoryTableRelationRepository());
        var model2 = await CatalogSchemaModel.BuildAsync(new InMemoryTableMetadataRepository(tasksV2), new InMemoryTableRelationRepository());

        model1.Fingerprint().ShouldNotBe(model2.Fingerprint());
        var entry = model1.Tables.ShouldHaveSingleItem();
        entry.OperationParameters.Select(static p => (p.ArgumentName, p.Location, p.ScalarName, p.Required))
            .ShouldBe([("jobId", HttpParameterLocation.Path, "String", true), ("status", HttpParameterLocation.Query, "String", false)]);

        using var map = new CatalogGraphQlMap(new InMemoryTableMetadataRepository(tasksV1), new InMemoryTableRelationRepository());
        var mapped = await map.GetTableAsync(TasksHttpId);
        mapped.ShouldNotBeNull();
        mapped!.Aggregate.ShouldBeNull();
        mapped.Connection.ShouldBeNull();
        mapped.ListArguments!.Select(static a => a.Name).ShouldBe(["jobId", "status", "where", "orderBy", "first", "offset"]);
    }

    [Fact]
    public async Task GraphQlQuery_WithFieldArguments_ExpandsUrlPathAndQuery_AndMasksColumns()
    {
        var tasks = CreateTasksHttpTable(includeJobIdColumn: false);
        var (executor, requests) = BuildGraphQlPipeline(
            [tasks],
            [],
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""[{"id":"t-1","title":"Compile","status":"open","secret_note":"classified"}]""", Encoding.UTF8, "application/json")
            });

        var queryField = executor.Schema.QueryType.Fields["jobs_api_tasks"];
        queryField.Arguments.Select(static a => a.Name).ShouldContain("jobId");
        queryField.Arguments.Select(static a => a.Name).ShouldContain("status");
        executor.Schema.QueryType.Fields.Any(static f => f.Name == "jobs_api_tasksConnection").ShouldBeFalse();
        executor.Schema.QueryType.Fields.Any(static f => f.Name == "jobs_api_tasks_aggregate").ShouldBeFalse();

        var result = await executor.ExecuteAsync("""
            query {
              jobs_api_tasks(jobId: "j-42", status: "open") {
                id
                title
                secret_note
              }
            }
            """);

        var json = result.ToJson();
        json.ShouldNotContain("\"errors\"");
        json.ShouldContain("\"id\": \"t-1\"");
        json.ShouldContain("\"secret_note\": \"[REDACTED]\"");
        json.ShouldNotContain("classified");
        var uri = requests.ShouldHaveSingleItem().RequestUri!.ToString();
        uri.ShouldBe("https://jobs.example.com/jobs/j-42/tasks?status=open");
    }

    [Fact]
    public async Task GraphQlQuery_WhereEqualityOnSameNamedColumn_SatisfiesRequiredArgument_AndEnforcesRowFilter()
    {
        var tasks = CreateTasksHttpTable(includeJobIdColumn: true);
        // Simulate an upstream that returns items without echoing jobId plus one tampered item with another jobId.
        var (executor, requests) = BuildGraphQlPipeline(
            [tasks],
            [],
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""
                [
                  {"id":"t-1","title":"Match without fk","status":"open"},
                  {"id":"t-2","title":"Wrong status","status":"closed"},
                  {"id":"t-3","title":"Upstream ignored path param","jobId":"other-job","status":"open"}
                ]
                """, Encoding.UTF8, "application/json")
            });

        var result = await executor.ExecuteAsync("""
            query {
              jobs_api_tasks(where: { and: [{ jobId: { eq: "j-99" } }, { status: { eq: "open" } }] }) {
                id
                title
                jobId
              }
            }
            """);

        var json = result.ToJson();
        json.ShouldNotContain("\"errors\"");
        json.ShouldContain("\"id\": \"t-1\"");
        json.ShouldNotContain("t-2");
        json.ShouldNotContain("t-3");
        requests.ShouldHaveSingleItem().RequestUri!.ToString().ShouldBe("https://jobs.example.com/jobs/j-99/tasks?status=open");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GraphQlQuery_RowPolicyColumnNotEchoedByUpstream_DeniesTheRowEvenWhenTheArgumentMatches()
    {
        var tasks = CreateTasksHttpTable(includeJobIdColumn: true);
        var (executor, _) = BuildGraphQlPipeline(
            [tasks],
            [],
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""[{"id":"t-1","title":"No job column","status":"open"}]""", Encoding.UTF8, "application/json")
            },
            decide: id => TableAccessDecision.Allowed(
                id,
                tasks.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase),
                rowFilterSql: "jobId = 'j-99'",
                hasUnconstrainedColumnAllow: true));

        var result = await executor.ExecuteAsync("""query { jobs_api_tasks(jobId: "j-99") { id } }""");

        result.ToJson().ShouldNotContain("t-1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GraphQlQuery_MissingRequiredArgument_ReturnsNamedCode_AndDeniedCallerNeverSeesArgOracle()
    {
        var tasks = CreateTasksHttpTable();
        var (allowedExecutor, allowedRequests) = BuildGraphQlPipeline(
            [tasks],
            [],
            _ => throw new InvalidOperationException("Upstream must never be called."));

        var missingRes = await allowedExecutor.ExecuteAsync("""query { jobs_api_tasks { id } }""");
        var missingJson = missingRes.ToJson();
        missingJson.ShouldContain(HttpEndpointErrorCodes.RequiredArgumentMissing);
        allowedRequests.ShouldBeEmpty();

        var (deniedExecutor, deniedRequests) = BuildGraphQlPipeline(
            [tasks],
            [],
            _ => throw new InvalidOperationException("Upstream must never be called."),
            decide: id => TableAccessDecision.Denied(id, "NO_CONSENT"));

        var deniedRes = await deniedExecutor.ExecuteAsync("""query { jobs_api_tasks { id } }""");
        var deniedJson = deniedRes.ToJson();
        deniedJson.ShouldContain("ACCESS_DENIED");
        deniedJson.ShouldNotContain(HttpEndpointErrorCodes.RequiredArgumentMissing);
        deniedRequests.ShouldBeEmpty();

        var maskedFilterRes = await allowedExecutor.ExecuteAsync(
            """query { jobs_api_tasks(jobId: "j-1", where: { secret_note: { eq: "probe" } }) { id } }""");
        maskedFilterRes.ToJson().ShouldContain("FILTER_ON_MASKED_COLUMN");
        allowedRequests.ShouldBeEmpty();
    }

    [Fact]
    public async Task GraphQlCrossSourceRelation_ForwardsParentKeyToChildHttpArgument_AndRejectsMismatchedUpstreamRows()
    {
        var jobsSql = CreateJobsSqlTable();
        var tasksHttp = CreateTasksHttpTable(includeJobIdColumn: true);
        var rel = new TableRelation
        {
            RelationName = "tasks",
            ParentTableIdentifier = JobsSqlId,
            ChildTableIdentifier = TasksHttpId,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["id"],
            JoinKeysChild = ["jobId"],
            AllowCrossDataSource = true
        };

        var parentJson = """[{"id":"j1","name":"Nightly Build"},{"id":"j2","name":"Release"}]""";
        var (executor, requests) = BuildGraphQlPipeline(
            [jobsSql, tasksHttp],
            [rel],
            req =>
            {
                var path = req.RequestUri!.PathAndQuery;
                if (path.StartsWith("/jobs/j1/tasks", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""[{"id":"t10","title":"Lint"},{"id":"t11","title":"Wrong job","jobId":"j999"}]""", Encoding.UTF8, "application/json")
                    };
                }
                if (path.StartsWith("/jobs/j2/tasks", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""[{"id":"t20","title":"Deploy","jobId":"j2"}]""", Encoding.UTF8, "application/json")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            },
            sqlJsonPayload: parentJson,
            crossSourceEnabled: true);

        var result = await executor.ExecuteAsync("""
            query {
              jobs_dbo_jobs {
                id
                name
                tasks(status: "open") {
                  id
                  title
                }
              }
            }
            """);

        var json = result.ToJson();
        json.ShouldNotContain("\"errors\"");
        json.ShouldContain("\"id\": \"t10\"");
        json.ShouldContain("\"id\": \"t20\"");
        json.ShouldNotContain("t11");
        requests.Select(r => r.RequestUri!.ToString()).ShouldBe(
        [
            "https://jobs.example.com/jobs/j1/tasks?status=open",
            "https://jobs.example.com/jobs/j2/tasks?status=open"
        ], ignoreOrder: true);
    }

    [Fact]
    public async Task GraphQlCrossSourceRelation_KeepsTheRowOrderOfTheApi()
    {
        var rel = new TableRelation
        {
            RelationName = "tasks",
            ParentTableIdentifier = JobsSqlId,
            ChildTableIdentifier = TasksHttpId,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["id"],
            JoinKeysChild = ["jobId"],
            AllowCrossDataSource = true
        };

        var (executor, _) = BuildGraphQlPipeline(
            [CreateJobsSqlTable(), CreateTasksHttpTable(includeJobIdColumn: true)],
            [rel],
            _ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""[{"id":"t1","title":"a","jobId":"j1"},{"id":"t2","title":"b","jobId":"j1"},{"id":"t3","title":"c","jobId":"j1"}]""", Encoding.UTF8, "application/json")
            },
            sqlJsonPayload: """[{"id":"j1","name":"Nightly Build"}]""",
            crossSourceEnabled: true);

        var json = (await executor.ExecuteAsync("query { jobs_dbo_jobs { id tasks(status: \"open\") { id } } }")).ToJson();

        json.ShouldNotContain("\"errors\"");
        json.IndexOf("\"t1\"", StringComparison.Ordinal).ShouldBeLessThan(json.IndexOf("\"t2\"", StringComparison.Ordinal));
        json.IndexOf("\"t2\"", StringComparison.Ordinal).ShouldBeLessThan(json.IndexOf("\"t3\"", StringComparison.Ordinal));
    }

    [Fact]
    public async Task LegacyTableQuery_ForwardsOperationArguments_IntoTablePageRequest()
    {
        var stubExec = new StubGatewayExecutionService();
        stubExec.OnExecutePage = (_, _, req, _) =>
        {
            req.QueryArguments.ShouldNotBeNull();
            req.QueryArguments!["jobId"].ShouldBe("j-77");
            return Task.FromResult(new TableQueryPage(
                [new Dictionary<string, object?> { ["id"] = "t1" }],
                TableAccessDecision.Allowed(TasksHttpId, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
                1));
        };

        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = Caller() } };
        var payload = await new Query().GetTableAsync(
            domain: "jobs",
            name: "tasks",
            schema: "api",
            first: 10,
            offset: 0,
            executionService: stubExec,
            httpContextAccessor: accessor,
            arguments: [new Query.TableQueryArgumentInput("jobId", "j-77")]);

        payload.JsonRows.Count.ShouldBe(1);
    }

    private sealed class LocalHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handler));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class LocalSqlConnectionFactory(string jsonPayload) : ISqlConnectionFactory
    {
        public Task<System.Data.Common.DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            var conn = new CallbackDbConnection((_, _) => new StubDbDataReader(["json"], [[jsonPayload]]));
            conn.Open();
            return Task.FromResult<System.Data.Common.DbConnection>(conn);
        }
    }

    private sealed class NoopSessionInitializer : IDbSessionContextInitializer
    {
        public Task<System.Data.Common.DbTransaction?> InitializeSessionAsync(
            System.Data.Common.DbConnection connection,
            DatabaseDialect dialect,
            string? userSid = null,
            string? purpose = null,
            bool requireTransaction = true,
            CancellationToken ct = default) =>
            Task.FromResult<System.Data.Common.DbTransaction?>(null);

        public Task<System.Data.Common.DbTransaction?> InitializeSessionAsync(
            System.Data.Common.DbConnection connection,
            string? provider,
            string? userSid = null,
            string? purpose = null,
            bool requireTransaction = true,
            CancellationToken ct = default) =>
            Task.FromResult<System.Data.Common.DbTransaction?>(null);

        public Task InitializeSessionAsync(
            System.Data.Common.DbConnection connection,
            System.Data.Common.DbTransaction? tx,
            DatabaseDialect dialect,
            string? userSid = null,
            string? purpose = null,
            CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class LocalAccessDecisionPoint(
        ITableAccessResolver resolver,
        ClaimsPrincipal fallbackPrincipal) : IAccessDecisionPoint
    {
        public async ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var resolved = await resolver.ResolveTableAccessAsync(
                fallbackPrincipal,
                request.Object.Identifier,
                request.Columns,
                requestHeaders: null,
                ct: ct).ConfigureAwait(false);
            return resolved.Decision;
        }

        public async ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default)
        {
            var results = new List<TableAccessDecision>(objects.Count);
            foreach (var obj in objects)
            {
                var resolved = await resolver.ResolveTableAccessAsync(
                    fallbackPrincipal,
                    obj.Identifier,
                    requestedFields: null,
                    requestHeaders: null,
                    ct: ct).ConfigureAwait(false);
                results.Add(resolved.Decision);
            }

            return results;
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
