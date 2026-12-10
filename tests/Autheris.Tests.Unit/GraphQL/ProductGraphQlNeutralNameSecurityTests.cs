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
/// #1776: data product root fields and types are addressed by tenant-neutral names (<c>products_&lt;schema&gt;_&lt;name&gt;</c>) that resolve per
/// request for the server-resolved tenant against the one shared schema. The real catalog module, translation middleware, shield and error
/// filter run against the real HotChocolate engine; only the governed tree service (which records the table it was asked for) and the
/// access resolver are stand-ins.
/// </summary>
[Collection("CatalogRelation")]
public sealed class ProductGraphQlNeutralNameSecurityTests
{
    private static readonly TenantId T1 = new("T1");
    private static readonly TenantId T2 = new("T2");
    private static readonly TableIdentifier OrdersT1 = ProductSource.ObjectOf(T1, "sales", "orders");
    private static readonly TableIdentifier OrdersT2 = ProductSource.ObjectOf(T2, "sales", "orders");
    private static readonly TableIdentifier SecretT2 = ProductSource.ObjectOf(T2, "hr", "salaries");
    private static readonly TableIdentifier RealTable = new("products_sales", "order", "items");
    private static readonly TableIdentifier ShadowT1 = ProductSource.ObjectOf(T1, "sales", "order_items");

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

    private static ClaimsPrincipal Caller(TenantId tenant) => new(new ClaimsIdentity(
    [
        new Claim(ClaimTypes.Name, "alice"),
        new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ALICE"),
        new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ALICE"),
        new Claim("tenant_id", tenant.Value)
    ], "TestAuth"));

    private async Task<(IRequestExecutor Executor, HttpContextAccessor Accessor)> BuildAsync(string environmentName, bool withShadow = false)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        var tables = new List<TableMetadata> { Table(OrdersT1), Table(OrdersT2), Table(SecretT2), Table(RealTable) };
        if (withShadow)
        {
            tables.Add(Table(ShadowT1));
        }

        var accessor = new HttpContextAccessor();
        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(new InMemoryTableMetadataRepository(tables.ToArray()));
        services.AddSingleton<ITableRelationRepository>(new InMemoryTableRelationRepository());
        services.AddSingleton<IGovernedTreeQueryService>(new TreeFake(_reads));
        services.AddSingleton<ITableAccessResolver>(new StubTableAccessResolver((principal, tableId) => new ResolvedTableAccess(
            Table(tableId),
            TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), null, hasUnconstrainedColumnAllow: true),
            T1,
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

    private static async Task<string> RunAsync(IRequestExecutor executor, HttpContextAccessor accessor, TenantId tenant, string query)
    {
        accessor.HttpContext = new DefaultHttpContext { User = Caller(tenant) };
        await using var result = await executor.ExecuteAsync(OperationRequest.FromSourceText(query));
        return JsonSerializer.Serialize(JsonDocument.Parse(result.ToJson()).RootElement);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Same_neutral_name_resolves_to_each_callers_own_product()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var t1 = await RunAsync(executor, accessor, T1, "{ products_sales_orders(first: 1) { id } }");
        var t2 = await RunAsync(executor, accessor, T2, "{ products_sales_orders(first: 1) { id } }");

        t1.ShouldBe("{\"data\":{\"products_sales_orders\":[{\"id\":1}]}}");
        t2.ShouldBe(t1);
        _reads.ShouldBe([OrdersT1, OrdersT2]);
        (await RunAsync(executor, accessor, T2, "{ products_sales_orders(first: 1) { __typename } }"))
            .ShouldBe("{\"data\":{\"products_sales_orders\":[{\"__typename\":\"products_sales_orders\"}]}}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cached_document_and_operation_are_never_handed_to_another_tenant()
    {
        var (executor, accessor) = await BuildAsync("Development");
        const string query = "query Q($f: products_sales_orders_filter) { products_sales_orders(first: 1, where: $f) { id } }";

        for (var i = 0; i < 2; i++)
        {
            await RunAsync(executor, accessor, T1, query);
            await RunAsync(executor, accessor, T2, query);
        }

        _reads.ShouldBe([OrdersT1, OrdersT2, OrdersT1, OrdersT2]);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Development")]
    [InlineData("Production")]
    public async Task Foreign_product_name_answers_byte_identical_to_an_unknown_name(string environmentName)
    {
        var (executor, accessor) = await BuildAsync(environmentName);

        var foreignNeutral = await RunAsync(executor, accessor, T1, "{ products_hr_salaries(first: 1) { id } }");
        var unknownNeutral = await RunAsync(executor, accessor, T1, "{ products_hr_wages(first: 1) { id } }");
        var foreignInternal = await RunAsync(executor, accessor, T1, $"{{ {InternalField(SecretT2)}(first: 1) {{ id }} }}");
        var unknownInternal = await RunAsync(executor, accessor, T1, $"{{ {InternalField(SecretT2)}x(first: 1) {{ id }} }}");

        foreignNeutral.ShouldBe(unknownNeutral.Replace("products_hr_wages", "products_hr_salaries"));
        foreignInternal.ShouldBe(unknownInternal.Replace(InternalField(SecretT2) + "x", InternalField(SecretT2)));
        _reads.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Own_schema_name_of_a_product_is_no_client_name_and_no_hash_is_emitted()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var own = await RunAsync(executor, accessor, T1, $"{{ {InternalField(OrdersT1)}(first: 1) {{ id }} }}");
        var unknown = await RunAsync(executor, accessor, T1, $"{{ {InternalField(OrdersT1)}x(first: 1) {{ id }} }}");
        var typo = await RunAsync(executor, accessor, T1, "{ products_sales_orders(first: 1) { idx } }");

        own.ShouldBe(unknown.Replace(InternalField(OrdersT1) + "x", InternalField(OrdersT1)));
        _reads.ShouldBeEmpty();
        typo.ShouldContain("\"table\":\"products_sales_orders\"");
        typo.ShouldNotContain(SemanticVirtualTables.TenantSchema(T1));
        typo.ShouldNotContain(SemanticVirtualTables.TenantSchema(T2));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Reserved_source_collision_cannot_shadow_a_real_table()
    {
        // products.sales.order_items of T1 has the neutral name of the real table products_sales.order.items: the real table wins.
        var (executor, accessor) = await BuildAsync("Development", withShadow: true);

        await RunAsync(executor, accessor, T1, "{ products_sales_order_items(first: 1) { id } }");

        _reads.ShouldBe([RealTable]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Introspection_lists_only_the_callers_products_under_neutral_names()
    {
        var (executor, accessor) = await BuildAsync("Development");
        const string query = "{ __schema { types { name } } __type(name: \"Query\") { fields { name } } }";

        var t1 = await RunAsync(executor, accessor, T1, query);
        var t2 = await RunAsync(executor, accessor, T2, query);

        t1.ShouldContain("\"products_sales_orders\"");
        t1.ShouldNotContain("products_hr_salaries");
        t2.ShouldContain("\"products_hr_salaries\"");
        foreach (var json in new[] { t1, t2 })
        {
            json.ShouldContain("products_sales_order_items");
            json.ShouldNotContain(SemanticVirtualTables.TenantSchema(T1));
            json.ShouldNotContain(SemanticVirtualTables.TenantSchema(T2));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Type_lookup_by_foreign_schema_name_equals_unknown_and_neutral_name_finds_own_type()
    {
        var (executor, accessor) = await BuildAsync("Development");

        var foreign = await RunAsync(executor, accessor, T1, $"{{ __type(name: \"{InternalField(SecretT2)}\") {{ name }} }}");
        var own = await RunAsync(executor, accessor, T1, "{ __type(name: \"products_sales_orders\") { name } }");

        foreign.ShouldBe("{\"data\":{\"__type\":null}}");
        own.ShouldBe("{\"data\":{\"__type\":{\"name\":\"products_sales_orders\"}}}");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task No_tenant_resolves_no_product_name()
    {
        var (executor, accessor) = await BuildAsync("Production");

        accessor.HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "anon")], "TestAuth")) };
        await using var result = await executor.ExecuteAsync(OperationRequest.FromSourceText("{ products_sales_orders(first: 1) { id } }"));

        ((OperationResult)result).Errors.ShouldNotBeNull();
        _reads.ShouldBeEmpty();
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
