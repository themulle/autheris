using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Types;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// #1670: a catalog field whose object is retired, too stale or deleted (the schema snapshot still lists it) must answer like a denied
/// or an unknown field, so that no caller can tell the three apart. The real catalog module, shield and error filter run against the
/// real HotChocolate engine; only the governed tree service and the access resolver are substituted.
/// </summary>
[Collection("CatalogRelation")]
public sealed class GraphQlProductExistenceOracleSecurityTests
{
    private const string ShieldedBody = "{\"errors\":[{\"message\":\"The GraphQL request is invalid.\",\"extensions\":{\"code\":\"GRAPHQL_VALIDATION_FAILED\"}}]}";

    private const string RootRetired = "{ sales_dbo_retired(first: 5) { id } }";
    private const string RootUngranted = "{ sales_dbo_secrets(first: 5) { id } }";
    private const string RootMissing = "{ sales_dbo_missing(first: 5) { id } }";
    private const string ConnectionRetired = "{ sales_dbo_retiredConnection(first: 2) { edges { node { id } } } }";
    private const string ConnectionUngranted = "{ sales_dbo_secretsConnection(first: 2) { edges { node { id } } } }";
    private const string ConnectionMissing = "{ sales_dbo_missingConnection(first: 2) { edges { node { id } } } }";

    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");
    private static readonly TableIdentifier Secrets = new("sales", "dbo", "secrets");
    private static readonly TableIdentifier Retired = new("sales", "dbo", "retired");

    private readonly InMemoryTableMetadataRepository _metadataRepo = new(Table(Customers), Table(Secrets), Table(Retired));
    private readonly InMemoryTableRelationRepository _relationRepo = new();
    private readonly ITableAccessResolver _accessResolver;
    private readonly IGovernedTreeQueryService _treeService = new TreeFake();

    public GraphQlProductExistenceOracleSecurityTests()
    {
        _accessResolver = new StubTableAccessResolver((principal, tableId) =>
        {
            var decision = tableId == Secrets
                ? TableAccessDecision.Denied(Secrets, ["Access denied."])
                : TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), null, hasUnconstrainedColumnAllow: true);
            return new ResolvedTableAccess(Table(tableId), decision, new TenantId("T1"), new Sid("S-1-5-21-ALICE"), principal ?? new ClaimsPrincipal());
        });
    }

    private sealed class TreeFake : IGovernedTreeQueryService
    {
        public Task<JsonDocument> ExecuteAsync(ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default)
        {
            if (root.Table == Secrets)
            {
                throw new GatewayForbiddenException("Access denied.");
            }

            if (root.Table == Retired)
            {
                throw new TableNotFoundException(Retired);
            }

            return Task.FromResult(JsonDocument.Parse("[]"));
        }

        public Task<long> CountAsync(ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) => Task.FromResult(0L);

        public IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => [];

        public void ClearOperation(string operationId)
        {
        }
    }

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { IsActive = true, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "name", DataType = "nvarchar(100)" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    private async Task<(string Json, IReadOnlyList<IError> Errors)> RunAsync(string environmentName, string query)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(_metadataRepo);
        services.AddSingleton<ITableRelationRepository>(_relationRepo);
        services.AddSingleton<IGovernedTreeQueryService>(_treeService);
        services.AddSingleton<ITableAccessResolver>(_accessResolver);
        services.AddSingleton(env);
        services.AddSingleton<IKeysetCursorEncoder>(new KeysetCursorEncoder("test-signing-key-32-bytes-long!!"));
        services.AddSingleton(_ => new ErrorSanitizingFilter(env, NullLogger<ErrorSanitizingFilter>.Instance));
        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "alice"), new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ALICE"), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ALICE"), new Claim("tenant_id", "T1")], "TestAuth"))
        };
        services.AddSingleton<IHttpContextAccessor>(new FixedHttpContextAccessor(ctx));
        services.AddSingleton(Options.Create(new GatewayOptions()));

        var executor = await services
            .AddGraphQLServer()
            .AddApplicationService<IHostEnvironment>()
            .AddApplicationService<ErrorSanitizingFilter>()
            .AddErrorFilter(sp => sp.GetRequiredService<ErrorSanitizingFilter>())
            .AddQueryType<Query>()
            .UseRequest<GraphQlEnumerationShieldMiddleware>()
            .UseRequest<CatalogOperationCleanupMiddleware>()
            .UseDefaultPipeline()
            .AddTypeModule(sp => new CatalogGraphQlTypeModule(
                sp.GetRequiredService<ITableMetadataRepository>(),
                sp.GetRequiredService<ITableRelationRepository>()))
            .BuildRequestExecutorAsync();

        await using var result = await executor.ExecuteAsync(OperationRequest.FromSourceText(query));
        return (JsonSerializer.Serialize(JsonDocument.Parse(result.ToJson()).RootElement), ((OperationResult)result).Errors ?? []);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Root_List_TableNotFound_Production_IsShieldedAccessDenied_SameAsForbidden()
    {
        var retired = await RunAsync("Production", RootRetired);
        var ungranted = await RunAsync("Production", RootUngranted);

        retired.Json.ShouldBe(ShieldedBody);
        retired.Json.ShouldBe(ungranted.Json);
        retired.Json.ShouldNotContain("FORBIDDEN");
        retired.Json.ShouldNotContain("NOT_FOUND");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Connection_TableNotFound_Production_IsShieldedAccessDenied_NotNotFound()
    {
        var retired = await RunAsync("Production", ConnectionRetired);
        var ungranted = await RunAsync("Production", ConnectionUngranted);

        retired.Json.ShouldBe(ShieldedBody);
        retired.Json.ShouldBe(ungranted.Json);
        retired.Json.ShouldNotContain("NOT_FOUND");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(RootRetired)]
    [InlineData(ConnectionRetired)]
    public async Task Root_List_And_Connection_TableNotFound_Development_IsAccessDeniedFixedText_NoTableName(string query)
    {
        var (json, errors) = await RunAsync("Development", query);

        errors.Count.ShouldBe(1, json);
        errors[0].Code.ShouldBe("ACCESS_DENIED");
        errors[0].Message.ShouldBe("Access denied.");
        errors[0].Extensions!.Values.ShouldAllBe(v => v == null || !v.ToString()!.Contains("retired"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Retired_Ungranted_Granted_Missing_Production_ProduceIdenticalResponse()
    {
        // Granted callers are covered too: the existence check runs before the grant decision, so a retired object answers the same
        // for every caller, and that answer equals the ungranted and the unknown-field answer.
        string[] queries = [RootRetired, RootUngranted, RootMissing, ConnectionRetired, ConnectionUngranted, ConnectionMissing];
        foreach (var query in queries)
        {
            var (json, errors) = await RunAsync("Production", query);

            json.ShouldBe(ShieldedBody, query);
            errors.Count.ShouldBe(1, query);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(RootRetired)]
    [InlineData(ConnectionRetired)]
    public async Task TableNotFound_Is_Caught_Before_GatewaySecurityException_And_Generic_Catch(string query)
    {
        // The generic catch would classify it, and the error filter would turn it into FORBIDDEN, NOT_FOUND or a governance code.
        var (json, errors) = await RunAsync("Development", query);

        errors.Count.ShouldBe(1, json);
        errors[0].Code.ShouldBe("ACCESS_DENIED");
        json.ShouldNotContain("FORBIDDEN");
        json.ShouldNotContain("NOT_FOUND");
        json.ShouldNotContain("INTERNAL_SERVER_ERROR");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Aggregate_TableNotFound_Remains_AccessDenied()
    {
        var mapped = AggregateFailureMapper.ForAggregate(new TableNotFoundException(Retired));

        mapped.ShouldNotBeNull();
        var error = mapped.Errors.Single();
        error.Code.ShouldBe("ACCESS_DENIED");
        error.Message.ShouldBe("Access denied.");
        error.Message.ShouldNotContain("retired");
    }
}
