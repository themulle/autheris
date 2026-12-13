using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Products;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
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
/// #1776: data product root fields and types are addressed by neutral names (<c>products_&lt;schema&gt;_&lt;name&gt;</c>) that resolve per
/// request against the one shared schema. The real catalog module, translation middleware, shield and error
/// filter run against the real HotChocolate engine; only the governed tree service (which records the table it was asked for) and the
/// access resolver are stand-ins.
/// </summary>
[Collection("CatalogRelation")]
public sealed class ProductGraphQlNeutralNameSecurityTests
{
    private static readonly TableIdentifier Orders = ProductSource.ObjectOf("sales", "orders");
    private static readonly TableIdentifier Salaries = ProductSource.ObjectOf("hr", "salaries");
    private static readonly TableIdentifier RealTable = new("products_sales", "order", "items");
    private static readonly TableIdentifier Shadow = ProductSource.ObjectOf("sales", "order_items");

    private static string InternalField(TableIdentifier product) =>
        CatalogSchemaModel.SanitizeGraphQlName($"{product.Domain}_{product.Schema}_{product.TableName}");

    private readonly List<TableIdentifier> _reads = [];

    private sealed class TreeFake(List<TableIdentifier> reads) : IGovernedTreeQueryService
    {
        public Task<JsonDocument> ExecuteAsync(ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default)
        {
            lock (reads)
            {
                reads.Add(root.Table);
            }

            return Task.FromResult(JsonDocument.Parse("[{\"id\":1}]"));
        }

        public Task<long> CountAsync(ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) => Task.FromResult(1L);

        public IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => [];

        public void ClearOperation(string operationId)
        {
        }
    }

    private static TableMetadata Table(TableIdentifier id, string column = "id") => new()
    {
        Identifier = id,
        Table = new Table { IsActive = true, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns = [new TableColumn { ColumnName = column, DataType = "int" }],
        PrimaryKeyColumns = [column]
    };

    private static ClaimsPrincipal Caller() => new(new ClaimsIdentity(
    [
        new Claim(ClaimTypes.Name, "alice"),
        new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ALICE"),
        new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ALICE")
    ], "TestAuth"));

    private async Task<(IRequestExecutor Executor, HttpContextAccessor Accessor)> BuildAsync(string environmentName, bool withShadow = false)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        var tables = new List<TableMetadata> { Table(Orders), Table(Salaries), Table(RealTable) };
        if (withShadow)
        {
            tables.Add(Table(Shadow));
        }

        var accessor = new HttpContextAccessor();
        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(new InMemoryTableMetadataRepository(tables.ToArray()));
        services.AddSingleton<ITableRelationRepository>(new InMemoryTableRelationRepository());
        services.AddSingleton<IGovernedTreeQueryService>(new TreeFake(_reads));
        services.AddSingleton<ITableAccessResolver>(new StubTableAccessResolver((principal, tableId) => new ResolvedTableAccess(
            Table(tableId),
            TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), null, hasUnconstrainedColumnAllow: true),
            new Sid("S-1-5-21-ALICE"),
            principal ?? new ClaimsPrincipal())));
        services.AddSingleton(env);
        services.AddSingleton<IKeysetCursorEncoder>(new KeysetCursorEncoder("test-signing-key-32-bytes-long!!"));
        services.AddSingleton(_ => new ErrorSanitizingFilter(env, NullLogger<ErrorSanitizingFilter>.Instance));
        services.AddSingleton<IHttpContextAccessor>(accessor);
        services.AddSingleton(Options.Create(new GatewayOptions()));

        var executor = await services
            .AddGraphQLServer()
            .AddApplicationService<IHostEnvironment>()
            .AddApplicationService<ErrorSanitizingFilter>()
            .AddErrorFilter(sp => sp.GetRequiredService<ErrorSanitizingFilter>())
            .AddQueryType<Query>()
            .TryAddTypeInterceptor<ProductIntrospectionTypeInterceptor>()
            .UseInstrumentation()
            .UseExceptions()
            .UseRequest<GraphQlEnumerationShieldMiddleware>()
            .UseTimeout()
            .UseDocumentCache()
            .UseDocumentParser()
            .UseRequest<ProductNameTranslationMiddleware>()
            .UseDocumentValidation()
            .UseRequest<CatalogOperationCleanupMiddleware>()
            .UseOperationCache()
            .UseOperationCompiler()
            .UseOperationVariableCoercion()
            .UseOperationExecution()
            .AddTypeModule(sp => new CatalogGraphQlTypeModule(
                sp.GetRequiredService<ITableMetadataRepository>(),
                sp.GetRequiredService<ITableRelationRepository>()))
            .BuildRequestExecutorAsync();
        return (executor, accessor);
    }

    private static async Task<string> RunAsync(IRequestExecutor executor, HttpContextAccessor accessor, string query)
    {
        accessor.HttpContext = new DefaultHttpContext { User = Caller() };
        await using var result = await executor.ExecuteAsync(OperationRequest.FromSourceText(query));
        return JsonSerializer.Serialize(JsonDocument.Parse(result.ToJson()).RootElement);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Neutral_name_resolves_to_the_product()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var json = await RunAsync(executor, accessor, "{ products_sales_orders(first: 1) { id } }");

        json.ShouldBe("{\"data\":{\"products_sales_orders\":[{\"id\":1}]}}");
        _reads.ShouldBe([Orders]);
        (await RunAsync(executor, accessor, "{ products_sales_orders(first: 1) { __typename } }"))
            .ShouldBe("{\"data\":{\"products_sales_orders\":[{\"__typename\":\"products_sales_orders\"}]}}");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Development")]
    [InlineData("Production")]
    public async Task Internal_product_name_answers_byte_identical_to_an_unknown_name(string environmentName)
    {
        var (executor, accessor) = await BuildAsync(environmentName);

        var internalName = await RunAsync(executor, accessor, $"{{ {InternalField(Salaries)}(first: 1) {{ id }} }}");
        var unknownName = await RunAsync(executor, accessor, $"{{ {InternalField(Salaries)}x(first: 1) {{ id }} }}");

        internalName.ShouldBe(unknownName.Replace(InternalField(Salaries) + "x", InternalField(Salaries)));
        _reads.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Own_schema_name_of_a_product_is_no_client_name_and_no_hash_is_emitted()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var own = await RunAsync(executor, accessor, $"{{ {InternalField(Orders)}(first: 1) {{ id }} }}");
        var unknown = await RunAsync(executor, accessor, $"{{ {InternalField(Orders)}x(first: 1) {{ id }} }}");
        var typo = await RunAsync(executor, accessor, "{ products_sales_orders(first: 1) { idx } }");

        own.ShouldBe(unknown.Replace(InternalField(Orders) + "x", InternalField(Orders)));
        _reads.ShouldBeEmpty();
        typo.ShouldContain("\"table\":\"products_sales_orders\"");
        typo.ShouldNotContain(SemanticVirtualTables.DomainSchema());
        typo.ShouldNotContain(InternalField(Orders));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Reserved_source_collision_cannot_shadow_a_real_table()
    {
        // products.sales.order_items has the neutral name of the real table products_sales.order.items: the real table wins.
        var (executor, accessor) = await BuildAsync("Development", withShadow: true);

        await RunAsync(executor, accessor, "{ products_sales_order_items(first: 1) { id } }");

        _reads.ShouldBe([RealTable]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Introspection_lists_products_only_under_neutral_names()
    {
        var (executor, accessor) = await BuildAsync("Development");
        const string query = "{ __schema { types { name } } __type(name: \"Query\") { fields { name } } }";

        var json = await RunAsync(executor, accessor, query);

        json.ShouldContain("\"products_sales_orders\"");
        json.ShouldContain("\"products_hr_salaries\"");
        json.ShouldContain("products_sales_order_items");
        json.ShouldNotContain(SemanticVirtualTables.DomainSchema());
        json.ShouldNotContain(InternalField(Orders));
        json.ShouldNotContain(InternalField(Salaries));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Type_lookup_by_foreign_schema_name_equals_unknown_and_neutral_name_finds_own_type()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var foreign = await RunAsync(executor, accessor, $"{{ __type(name: \"{InternalField(Salaries)}\") {{ name }} }}");
        var own = await RunAsync(executor, accessor, "{ __type(name: \"products_sales_orders\") { name } }");

        foreign.ShouldBe("{\"data\":{\"__type\":null}}");
        own.ShouldBe("{\"data\":{\"__type\":{\"name\":\"products_sales_orders\"}}}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Registration_places_the_translation_after_the_parser_and_before_every_check()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(System.IO.Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        dir.ShouldNotBeNull();
        var source = File.ReadAllText(System.IO.Path.Combine(dir.FullName, "src", "Autheris.Api", "Extensions", "GatewayServiceCollectionExtensions.GraphQL.cs"));
        var parser = source.IndexOf(".UseDocumentParser()", StringComparison.Ordinal);
        var translation = source.IndexOf("ProductNameTranslationMiddleware", StringComparison.Ordinal);
        var scope = source.IndexOf("TableRootsOnlyScopeMiddleware", StringComparison.Ordinal);
        parser.ShouldBeGreaterThan(-1);
        translation.ShouldBeGreaterThan(parser);
        scope.ShouldBeGreaterThan(translation);
        source.ShouldContain("ProductIntrospectionTypeInterceptor");
    }
}
