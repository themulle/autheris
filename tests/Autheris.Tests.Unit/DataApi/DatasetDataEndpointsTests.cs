namespace Autheris.Tests.Unit.DataApi;

using Autheris.Application.Policy.Pdp;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class DatasetDataEndpointsTests
{
    private static DefaultHttpContext CreateHttpContext()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            new[]
            {
                new Claim("sub", "test-user"),
                new Claim("tenant", "default")
            }, "Bearer"));
        return context;
    }

    [Fact]
    public async Task HandleQueryThreePartAsync_Success_StreamsJsonEnvelope()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        var envelope = new DatasetQueryEnvelope(
            Dataset: "sales.dbo.customers",
            Count: 1,
            Offset: 0,
            Limit: 10,
            HasMore: false,
            Columns: new List<DatasetColumnInfo>
            {
                new("id", "int", false),
                new("email", "varchar", true)
            },
            Data: new List<IReadOnlyDictionary<string, object?>>
            {
                new Dictionary<string, object?> { ["id"] = 1, ["email"] = "d***@example.com" }
            });

        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(envelope);

        httpContext.Request.QueryString = new QueryString("?limit=10");
        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            "sales", "dbo", "customers",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None,
            select: "id,email");

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        httpContext.Response.ContentType.ShouldNotBeNull();
        httpContext.Response.ContentType.ShouldContain("application/json");

        httpContext.Response.Body.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(httpContext.Response.Body);
        var json = await reader.ReadToEndAsync();

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("dataset").GetString().ShouldBe("sales.dbo.customers");
        doc.RootElement.GetProperty("count").GetInt32().ShouldBe(1);
        doc.RootElement.GetProperty("columns")[1].GetProperty("masked").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("data")[0].GetProperty("email").GetString().ShouldBe("d***@example.com");
    }

    [Fact]
    public async Task HandleQueryThreePartAsync_ForbiddenTable_Returns403()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns<DatasetQueryEnvelope>(_ => throw new UnauthorizedAccessException("Forbidden"));

        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            "sales", "dbo", "customers",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None);

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }

    // ---- X1 / Phase 5 M4: the dataset endpoints answer governed SQL errors through SqlCompilerErrorMapper ---------------------

    private static async Task<(int Status, JsonDocument Body, DefaultHttpContext Context)> FailWithAsync(Exception error)
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();
        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns<DatasetQueryEnvelope>(_ => throw error);

        await DatasetDataEndpoints.HandleQueryThreePartAsync("sales", "dbo", "customers", httpContext, queryService, NullLoggerFactory.Instance, CancellationToken.None);

        httpContext.Response.Body.Seek(0, SeekOrigin.Begin);
        return (httpContext.Response.StatusCode, JsonDocument.Parse(httpContext.Response.Body), httpContext);
    }

    [Fact]
    public async Task DatasetEndpoint_CompilerLimit_Returns422WithStableCode_AndFixedMessage()
    {
        var (status, body, _) = await FailWithAsync(new TrinoSqlEngine.Ast.Capabilities.SqlLimitExceededException(
            TrinoSqlEngine.Ast.Capabilities.SqlLimitKind.InListItems, TrinoSqlEngine.TargetSqlDialect.PostgreSql, 5001, 1000));

        status.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        body.RootElement.GetProperty("code").GetString().ShouldBe("SQL_LIMIT_EXCEEDED");
        body.RootElement.GetProperty("limit").GetString().ShouldBe("InListItems");
        body.RootElement.GetRawText().ShouldNotContain("5001");   // no counts
    }

    [Fact]
    public async Task DatasetEndpoint_PolicyDenial_Returns403WithOneCodeForEveryUnusableTable()
    {
        var (status, body, _) = await FailWithAsync(new Autheris.Application.Sql.WebSqlTableDeniedException("Access to table 'secret.table' is denied"));

        status.ShouldBe(StatusCodes.Status403Forbidden);
        body.RootElement.GetProperty("code").GetString().ShouldBe("SQL_POLICY_DENIED");
        body.RootElement.GetRawText().ShouldNotContain("secret.table");
    }

    [Fact]
    public async Task DatasetEndpoint_SqlSourceUnavailable_Returns503WithStableCode()
    {
        var (status, body, context) = await FailWithAsync(new SqlSourceUnavailableException("pin failed for schema internal_schema"));

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        body.RootElement.GetProperty("code").GetString().ShouldBe("SQL_SOURCE_UNAVAILABLE");
        body.RootElement.GetRawText().ShouldNotContain("internal_schema");
        context.Response.Headers.RetryAfter.ToString().ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public async Task DatasetEndpoint_ProviderError_Returns502WithStableCode()
    {
        var (status, body, _) = await FailWithAsync(new TrinoSqlEngine.Ast.Emit.GovernedSqlException("SQL_PROVIDER_ERROR", TrinoSqlEngine.TargetSqlDialect.PostgreSql));

        status.ShouldBe(StatusCodes.Status502BadGateway);
        body.RootElement.GetProperty("code").GetString().ShouldBe("SQL_PROVIDER_ERROR");
    }

    [Fact]
    public async Task HandleQueryThreePartAsync_TableNotFound_Returns403()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns<DatasetQueryEnvelope>(_ => throw new TableNotFoundException(new TableIdentifier("sales", "dbo", "unknown")));

        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            "sales", "dbo", "unknown",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None);

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task HandleQueryThreePartAsync_OracleInferenceRejected_Returns400()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns<DatasetQueryEnvelope>(_ => throw new ArgumentException("Filtering on masked column rejected."));

        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            "sales", "dbo", "customers",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None,
            filter: "email eq 'test'");

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task HandleQueryDatasetIdAsync_ValidIdentifier_StreamsEnvelope()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        var envelope = new DatasetQueryEnvelope(
            Dataset: "sales.dbo.customers",
            Count: 0,
            Offset: 0,
            Limit: 50,
            HasMore: false,
            Columns: Array.Empty<DatasetColumnInfo>(),
            Data: Array.Empty<IReadOnlyDictionary<string, object?>>());

        queryService.ExecuteQueryAsync(Arg.Any<DatasetQueryRequest>(), Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(envelope);

        await DatasetDataEndpoints.HandleQueryDatasetIdAsync(
            "sales.dbo.customers",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None);

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task HandleQueryDatasetIdAsync_InvalidFormat_Returns400()
    {
        var httpContext = CreateHttpContext();
        var queryService = Substitute.For<IGovernedDataQueryService>();

        await DatasetDataEndpoints.HandleQueryDatasetIdAsync(
            "invalid_single_token",
            httpContext,
            queryService,
            NullLoggerFactory.Instance,
            CancellationToken.None);

        httpContext.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    private static TableMetadata CustomersTable(IReadOnlyList<string> primaryKey, string keyType = "bigint") => new()
    {
        Identifier = new TableIdentifier("sales", "dbo", "customers"),
        PrimaryKeyColumns = primaryKey,
        Columns =
        [
            new TableColumn { ColumnName = "customer_id", DataType = keyType },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "id", DataType = "varchar" }
        ]
    };

    private static async Task<(DefaultHttpContext Context, DatasetQueryRequest? Request)> GetByIdAsync(
        TableMetadata? metadata,
        string id,
        Func<DatasetQueryRequest, DatasetQueryEnvelope>? respond = null)
    {
        var httpContext = CreateHttpContext();
        var queryService = new CapturingQueryService(respond ?? (r => new DatasetQueryEnvelope("sales.dbo.customers", 0, 0, r.Limit, false, Array.Empty<DatasetColumnInfo>(), Array.Empty<IReadOnlyDictionary<string, object?>>())));
        ITableMetadataRepository repository = metadata is null
            ? new Autheris.Tests.Unit.Sql.GovernedSqlExecutorResultByteBudgetAndStreamTests.SingleTableMetadataRepository(CustomersTable([]) with { Identifier = new TableIdentifier("other", "dbo", "unrelated") })
            : new Autheris.Tests.Unit.Sql.GovernedSqlExecutorResultByteBudgetAndStreamTests.SingleTableMetadataRepository(metadata);

        await DatasetDataEndpoints.HandleGetByIdAsync(
            "sales", "dbo", "customers", id,
            httpContext,
            queryService,
            repository,
            NullLoggerFactory.Instance,
            CancellationToken.None);
        return (httpContext, queryService.Captured);
    }

    [Fact]
    public async Task HandleGetByIdAsync_IntegerPrimaryKey_FiltersTypedOnDeclaredKeyWithLimitOne()
    {
        var (context, request) = await GetByIdAsync(CustomersTable(["customer_id"]), "1001");

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        request.ShouldNotBeNull();
        request.Limit.ShouldBe(1);
        request.FilterExpression.ShouldBe("customer_id eq 1001");
    }

    [Fact]
    public async Task HandleGetByIdAsync_TextPrimaryKey_FiltersQuotedOnDeclaredKey()
    {
        var (_, request) = await GetByIdAsync(CustomersTable(["customer_id"], "varchar(20)"), "O'Neil");

        request.ShouldNotBeNull();
        request.Limit.ShouldBe(1);
        request.FilterExpression.ShouldBe("customer_id eq 'O''Neil'");
    }

    [Fact]
    public async Task HandleGetByIdAsync_NegativeIntegerKey_TranslatesToNumericComparison()
    {
        var metadata = CustomersTable(["customer_id"]);
        var (_, request) = await GetByIdAsync(metadata, "-7");

        request.ShouldNotBeNull();
        request.FilterExpression.ShouldBe("customer_id eq -7");
        Autheris.Application.DataSources.Services.DataApiFilterTranslator.TranslateFilterToTrino(request.FilterExpression!, metadata)
            .ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HandleGetByIdAsync_IntegerKeyThatDoesNotParse_ReadsZeroRowsWithoutFilterText()
    {
        var (context, request) = await GetByIdAsync(CustomersTable(["customer_id"]), "1 or 1=1");

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        request.ShouldNotBeNull();
        request.Limit.ShouldBe(0);
        request.FilterExpression.ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HandleGetByIdAsync_NoSingleColumnKey_AuthorizesFirstThenAnswersPrimaryKeyRequired(bool composite)
    {
        var metadata = CustomersTable(composite ? ["customer_id", "region"] : []);
        var (context, request) = await GetByIdAsync(metadata, "42");

        request.ShouldNotBeNull();
        request.Limit.ShouldBe(0);
        request.FilterExpression.ShouldBeNull();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await ReadBodyAsync(context)).ShouldContain("PRIMARY_KEY_REQUIRED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HandleGetByIdAsync_UnknownTable_AnswersTheFixedDenialNotPrimaryKeyRequired()
    {
        var (context, request) = await GetByIdAsync(null, "42", _ => throw new TableNotFoundException(new TableIdentifier("sales", "dbo", "customers")));

        request.ShouldNotBeNull();
        request.Limit.ShouldBe(0);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        (await ReadBodyAsync(context)).ShouldNotContain("PRIMARY_KEY_REQUIRED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HandleGetByIdAsync_DeniedTableWithoutKey_AnswersTheFixedDenial()
    {
        var (context, _) = await GetByIdAsync(CustomersTable([]), "42", _ => throw new UnauthorizedAccessException("denied"));

        context.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        (await ReadBodyAsync(context)).ShouldNotContain("PRIMARY_KEY_REQUIRED");
    }

    private static async Task<string> ReadBodyAsync(DefaultHttpContext context)
    {
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(context.Response.Body, leaveOpen: true);
        return await reader.ReadToEndAsync();
    }

    private sealed class CapturingQueryService(Func<DatasetQueryRequest, DatasetQueryEnvelope> respond) : IGovernedDataQueryService
    {
        public DatasetQueryRequest? Captured { get; private set; }

        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
        {
            Captured = request;
            return Task.FromResult(respond(request));
        }
    }

    private sealed class DevelopmentHostEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Microsoft.Extensions.Hosting.Environments.Development;
        public string ApplicationName { get; set; } = "Autheris.Tests.Unit";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
    }

    [Fact]
    public void AddAutherisDataApi_RegistersRequiredServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<Microsoft.Extensions.Hosting.IHostEnvironment>(new DevelopmentHostEnvironment());
        services.AddSingleton(Substitute.For<ITableMetadataRepository>());
        services.AddSingleton(Autheris.Tests.Unit.TestSupport.AccessDecisionPointStubs.Denying());
        services.AddSingleton(Substitute.For<Autheris.Application.Sql.Interfaces.IGovernedSqlExecutionService>());
        services.AddSingleton(Substitute.For<Autheris.Application.Sql.Interfaces.IFederatedQueryExecutionService>());
        services.AddSingleton(Substitute.For<IColumnMaskingProvider>());
        services.AddSingleton<Microsoft.Extensions.Configuration.IConfiguration>(new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build());

        services.AddAutherisDataApi();

        var sp = services.BuildServiceProvider();
        using var scope = sp.CreateScope();
        var queryService = scope.ServiceProvider.GetService<IGovernedDataQueryService>();
        queryService.ShouldNotBeNull();

        var hostedServices = sp.GetServices<IHostedService>();
        hostedServices.Any(h => h is VirtualSystemTablesHostedService).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductLoadFailed_Answers503CodeNoInnerText()
    {
        var (status, body, context) = await FailWithAsync(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.LoadFailed, new System.Security.SecurityException("secret-definer-table")));

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        body.RootElement.GetProperty("code").GetString().ShouldBe("PRODUCT_LOAD_FAILED");
        body.RootElement.GetRawText().ShouldNotContain("secret-definer-table");
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
    }

    [Theory]
    [InlineData("PRODUCT_LIMIT_EXCEEDED", StatusCodes.Status422UnprocessableEntity)]
    [InlineData("PRODUCT_DEFINITION_CHANGED", StatusCodes.Status409Conflict)]
    public async Task ProductLoad422And409_HaveNoRetryAfter(string code, int expectedStatus)
    {
        var (status, body, context) = await FailWithAsync(new Autheris.Application.Products.ProductLoadException(code));

        status.ShouldBe(expectedStatus);
        body.RootElement.GetProperty("code").GetString().ShouldBe(code);
        context.Response.Headers.ContainsKey("Retry-After").ShouldBeFalse();
    }
}
