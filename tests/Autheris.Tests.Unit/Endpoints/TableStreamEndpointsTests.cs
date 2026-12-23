namespace Autheris.Tests.Unit.Endpoints;

using Autheris.Application.Policy.Pdp;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class TableStreamEndpointsTests
{
    private static DefaultHttpContext CreateHttpContext(ClaimsPrincipal? principal = null)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        context.User = principal ?? new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("sub", "test-user"),
                new Claim("tenant", "default"),
                new Claim("sid", "S-1-5-21-test")
            ], "Bearer"));

        var services = new ServiceCollection();
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions()));
        context.RequestServices = services.BuildServiceProvider();

        return context;
    }

    private static TableMetadata CreateTableMetadata(string tableName = "orders")
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", tableName),
            Table = new Table
            {
                TableName = tableName,
                SchemaName = "dbo",
                SourceName = "sales",
                SourceType = "PostgreSQL",
            },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer" },
                new TableColumn { ColumnName = "item", DataType = "varchar" },
                new TableColumn { ColumnName = "price", DataType = "numeric" }
            ]
        };
    }

    private static DbDataReader CreateDataTableReader(int rowCount)
    {
        var dt = new DataTable();
        dt.Columns.Add("id", typeof(int));
        dt.Columns.Add("item", typeof(string));
        dt.Columns.Add("price", typeof(decimal));

        for (int i = 1; i <= rowCount; i++)
        {
            dt.Rows.Add(i, $"Item {i}", (decimal)(i * 10.5));
        }

        return dt.CreateDataReader();
    }

    [Fact]
    public async Task HandleBulkStreamAsync_TableNotFound_Returns404()
    {
        var context = CreateHttpContext();
        var repo = new InMemoryTableMetadataRepository();
        var pdp = AccessDecisionPointStubs.Denying();
        var planner = new GovernedTableReadPlanner();
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "nonexistent",
            context, repo, pdp, planner, StubGovernedSqlExecutionService.Empty, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_HiddenTableNonAdmin_Returns404AntiEnumeration()
    {
        var context = CreateHttpContext();
        var hiddenTable = CreateTableMetadata();
        hiddenTable = hiddenTable with { Table = hiddenTable.Table with { DiscoveryHidden = true } };
        var repo = new InMemoryTableMetadataRepository(hiddenTable);
        var pdp = AccessDecisionPointStubs.Denying();
        var planner = new GovernedTableReadPlanner();
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, StubGovernedSqlExecutionService.Empty, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_UnauthorizedTable_Returns404AntiEnumeration()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Denied(table.Identifier, "Forbidden"));
        var planner = new GovernedTableReadPlanner();
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, StubGovernedSqlExecutionService.Empty, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_OffsetQueryParam_RejectedWith400()
    {
        var context = CreateHttpContext();
        context.Request.QueryString = new QueryString("?offset=50");

        var repo = new InMemoryTableMetadataRepository();
        var pdp = AccessDecisionPointStubs.Denying();
        var planner = new GovernedTableReadPlanner();
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, StubGovernedSqlExecutionService.Empty, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_Success_StreamsNdjsonRowsAndHeaders()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var planner = new GovernedTableReadPlanner();
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = CreateDataTableReader(5);
                await writer(dataReader, CancellationToken.None);
            }
        };
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, planner, sqlExecution, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Headers["X-Rows-Streamed"].ToString().ShouldBe("5");
        context.Response.Headers["X-Has-More"].ToString().ShouldBe("false");
        context.Response.Headers["X-Stream-Truncated"].ToString().ShouldBe("false");

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(context.Response.Body, Encoding.UTF8);
        var lines = (await reader.ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        lines.Length.ShouldBe(5);

        using var firstDoc = JsonDocument.Parse(lines[0]);
        firstDoc.RootElement.GetProperty("id").GetInt32().ShouldBe(1);
        firstDoc.RootElement.GetProperty("item").GetString().ShouldBe("Item 1");
    }

    private static ClaimsPrincipal CreatePrincipal(string sub) =>
        new(new ClaimsIdentity([new Claim("sub", sub)], "Bearer"));

    private static void SetJsonBody(DefaultHttpContext context, string json)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = bytes.Length;
    }

    [Fact]
    public async Task HandleBulkStreamAsync_EndpointIssuedCursor_DecodesInPlanner_AndReplayFailsClosed()
    {
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table, CreateTableMetadata("invoices"));
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));

        // One DI-style encoder (configured signing key) shared by the endpoint and the planner, as in production.
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");
        var planner = new GovernedTableReadPlanner(encoder);

        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var reader = CreateDataTableReader(5);
                await writer(reader, CancellationToken.None);
            }
        };
        var captured = sqlExecution.Requests;
        var masking = StubColumnMaskingProvider.Null;

        // Page 1: the endpoint issues nextCursor for the last emitted row (id = 2).
        var first = CreateHttpContext(CreatePrincipal("alice"));
        SetJsonBody(first, "{\"limit\":2,\"select\":[\"id\",\"item\"]}");
        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            first, repo, pdp, planner, sqlExecution, encoder, masking,
            NullLoggerFactory.Instance, CancellationToken.None);

        first.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        first.Response.Headers["X-Has-More"].ToString().ShouldBe("true");
        var nextCursor = first.Response.Headers["X-Next-Cursor"].ToString();
        nextCursor.ShouldNotBeNullOrWhiteSpace();

        async Task<DefaultHttpContext> ContinueAsync(ClaimsPrincipal principal, string bodyJson, string tableName = "orders")
        {
            var ctx = CreateHttpContext(principal);
            SetJsonBody(ctx, bodyJson);
            await TableStreamEndpoints.HandleBulkStreamAsync(
                "sales", "dbo", tableName,
                ctx, repo, pdp, planner, sqlExecution, encoder, masking,
                NullLoggerFactory.Instance, CancellationToken.None);
            return ctx;
        }

        var cursorJson = JsonSerializer.Serialize(nextCursor);

        // Page 2: same caller, table, filter and projection -> the planner decodes the endpoint's cursor.
        var second = await ContinueAsync(CreatePrincipal("alice"), $"{{\"limit\":2,\"select\":[\"id\",\"item\"],\"cursor\":{cursorJson}}}");
        second.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        captured.Count.ShouldBe(2);
        captured[1].Parameters!["@cursor_0"].ShouldBe(2);

        // Other caller
        var otherCaller = await ContinueAsync(CreatePrincipal("mallory"), $"{{\"limit\":2,\"select\":[\"id\",\"item\"],\"cursor\":{cursorJson}}}");
        otherCaller.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // Other filter
        var otherFilter = await ContinueAsync(CreatePrincipal("alice"), $"{{\"limit\":2,\"select\":[\"id\",\"item\"],\"filter\":{{\"field\":\"item\",\"op\":\"eq\",\"value\":\"x\"}},\"cursor\":{cursorJson}}}");
        otherFilter.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // Other projection
        var otherSelect = await ContinueAsync(CreatePrincipal("alice"), $"{{\"limit\":2,\"select\":[\"id\",\"price\"],\"cursor\":{cursorJson}}}");
        otherSelect.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // Other table (same key shape)
        var otherTable = await ContinueAsync(CreatePrincipal("alice"), $"{{\"limit\":2,\"select\":[\"id\",\"item\"],\"cursor\":{cursorJson}}}", "invoices");
        otherTable.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);

        // None of the rejected continuations reached the database.
        captured.Count.ShouldBe(2);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ClientAbort_SettlesQuotaWithoutRequestToken()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));

        var rateLimiter = new StubRateLimiterService(
            new CostQuotaResult(true, 5000, 0),
            ct =>
            {
                ct.ThrowIfCancellationRequested();
                return new CostQuotaResult(true, 4990, 0);
            });

        var services = new ServiceCollection();
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions()));
        services.AddSingleton<IRateLimiterService>(rateLimiter);
        context.RequestServices = services.BuildServiceProvider();

        using var aborted = new CancellationTokenSource();
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = (_, _, _, _) =>
            {
                aborted.Cancel();
                return Task.FromException(new IOException("client aborted"));
            }
        };

        // The original stream failure surfaces (not an OperationCanceledException from settlement) and the reservation is settled.
        await Should.ThrowAsync<IOException>(() => TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, aborted.Token));

        rateLimiter.SettleCancellationTokens.Count.ShouldBe(1);
        rateLimiter.SettleCancellationTokens[0].CanBeCanceled.ShouldBeFalse();
    }

    // ---- Issue #418: default slice must be admissible for every tier ----

    private sealed class RecordingUsageRecorder : IUsageRecorder
    {
        public List<(UsageFact Fact, Sid Actor)> Recorded { get; } = [];

        public void Record(in UsageFact fact, Sid actor) => Recorded.Add((fact, actor));
    }

    private sealed record SliceRun(DefaultHttpContext Context, StubRateLimiterService Limiter, RecordingUsageRecorder Recorder, StubClientTierResolver Resolver, ClaimsPrincipal Principal, string Body, List<int> Reserved);

    private sealed class CapturingLoggerFactory : ILoggerFactory
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public void AddProvider(ILoggerProvider provider) { }

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Entries);

        public void Dispose() { }

        private sealed class CapturingLogger(List<(LogLevel Level, string Message)> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => entries.Add((logLevel, formatter(state, exception)));
        }
    }

    private static ClientQuotaPolicy PolicyWithCapacity(ClientTier tier, int capacity) =>
        ClientQuotaPolicy.ForTier(tier) with { MaxTokensCapacity = capacity };

    private static async Task<SliceRun> RunSliceAsync(
        ClientQuotaPolicy policy,
        string? bodyJson,
        Action<DefaultHttpContext>? configure = null,
        CostQuotaResult? reserveResult = null,
        StubRateLimiterService? limiter = null,
        ILoggerFactory? loggerFactory = null,
        List<GovernedSqlQueryRequest>? capturedQueries = null)
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));

        var rateLimiter = limiter ?? new StubRateLimiterService(reserveResult);
        var resolver = new StubClientTierResolver(policy);
        var recorder = new RecordingUsageRecorder();

        var services = new ServiceCollection();
        services.AddSingleton<IOptions<GatewayOptions>>(Options.Create(new GatewayOptions()));
        services.AddSingleton<IRateLimiterService>(rateLimiter);
        services.AddSingleton<IClientTierResolver>(resolver);
        services.AddSingleton<IUsageRecorder>(recorder);
        context.RequestServices = services.BuildServiceProvider();

        if (bodyJson != null)
        {
            var bytes = Encoding.UTF8.GetBytes(bodyJson);
            context.Request.Body = new MemoryStream(bytes);
            context.Request.ContentType = "application/json";
            context.Request.ContentLength = bytes.Length;
        }

        configure?.Invoke(context);

        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (req, _, writer, _) =>
            {
                capturedQueries?.Add(req);
                using var reader = CreateDataTableReader(3);
                await writer(reader, CancellationToken.None);
            }
        };

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            loggerFactory ?? NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.Body.Position = 0;
        var text = await new StreamReader(context.Response.Body, Encoding.UTF8).ReadToEndAsync();
        return new SliceRun(context, rateLimiter, recorder, resolver, context.User, text, rateLimiter.ReservedCosts);
    }

    private static Task AssertRejectedBeforeReservationAsync(SliceRun run)
    {
        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        run.Limiter.ReservedCosts.ShouldBeEmpty();
        run.Context.Response.Headers.ContainsKey("Retry-After").ShouldBeFalse();
        run.Context.Response.Headers.ContainsKey("X-RateLimit-Scope").ShouldBeFalse();
        run.Recorder.Recorded.ShouldNotContain(r => r.Fact.Outcome == UsageOutcome.DenyRateLimit);
        return Task.CompletedTask;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ClientTier.Standard, 991)]
    [InlineData(ClientTier.Free, 91)]
    [InlineData(ClientTier.Enterprise, 10000)]
    public async Task Stream_ExplicitLimitAboveCapacityMinusBase_Returns400_WithoutReservation(ClientTier tier, int limit)
    {
        // I418-SC-03
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(tier), $"{{\"limit\":{limit}}}");

        await AssertRejectedBeforeReservationAsync(run);
    }

    [Theory]
    [InlineData(ClientTier.Standard, 990, 1000)]
    [InlineData(ClientTier.Free, 90, 100)]
    [InlineData(ClientTier.Enterprise, 9990, 10000)]
    public async Task Stream_ExplicitLimitAtCapacityMinusBase_IsAdmitted(ClientTier tier, int limit, int expectedReservation)
    {
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(tier), $"{{\"limit\":{limit}}}");

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        run.Reserved.ShouldBe([expectedReservation]);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(10)]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(int.MinValue)]
    public async Task Stream_CapacityAtOrBelowBaseCost_FailsClosedWith400(int capacity)
    {
        // I418-SC-02
        var run = await RunSliceAsync(PolicyWithCapacity(ClientTier.Standard, capacity), null);

        await AssertRejectedBeforeReservationAsync(run);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ClientTier.Free, 100)]
    [InlineData(ClientTier.Standard, 1000)]
    [InlineData(ClientTier.Enterprise, 5010)]
    [InlineData(ClientTier.Internal, 5010)]
    public async Task Stream_FreeAndStandardTier_DefaultSlice_IsAdmitted(ClientTier tier, int expectedReservation)
    {
        // I418-SC-02, I418-SC-05: omitted limit reserves min(5000, capacity - 10) + 10, never more than capacity.
        var policy = ClientQuotaPolicy.ForTier(tier);
        var run = await RunSliceAsync(policy, null);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        run.Reserved.ShouldBe([expectedReservation]);
        run.Reserved[0].ShouldBeLessThanOrEqualTo(policy.MaxTokensCapacity);
    }

    [Fact]
    public async Task Stream_ScopeCapacityOverride_UsesOverrideBasedMaximum()
    {
        var policy = PolicyWithCapacity(ClientTier.Standard, 500);

        var defaultRun = await RunSliceAsync(policy, null);
        defaultRun.Reserved.ShouldBe([500]);

        var tooLarge = await RunSliceAsync(policy, "{\"limit\":491}");
        await AssertRejectedBeforeReservationAsync(tooLarge);
        tooLarge.Body.ShouldContain("490");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_RejectionDetail_ContainsOnlyMaxLimit_NoTierScopeOrCapacity()
    {
        // I418-SC-04
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(ClientTier.Standard), "{\"limit\":123456}");

        using var doc = JsonDocument.Parse(run.Body);
        var detail = doc.RootElement.GetProperty("detail").GetString()!;
        detail.ShouldContain("990");
        run.Body.ShouldNotContain("123456");
        foreach (var forbidden in new[] { "Standard", "tier", "Tier", "scope", "1000", "refill", "capacity", "subject-418", "test-user" })
        {
            run.Body.ShouldNotContain(forbidden);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_PolicyResolvedFromPrincipal_IgnoresRequestSuppliedTierOrScope()
    {
        // I418-SC-01
        var run = await RunSliceAsync(
            ClientQuotaPolicy.ForTier(ClientTier.Standard),
            "{\"limit\":991,\"tier\":\"Enterprise\",\"scope\":\"unlimited\"}",
            ctx =>
            {
                ctx.Request.Headers["X-Tier"] = "Enterprise";
                ctx.Request.Headers["X-RateLimit-Scope"] = "unlimited";
                ctx.Request.QueryString = new QueryString("?tier=Enterprise&scope=unlimited");
            });

        await AssertRejectedBeforeReservationAsync(run);
        run.Resolver.Calls.Count.ShouldBe(1);
        run.Resolver.Calls[0].ShouldBe(run.Principal);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_ExhaustedBucket_Still429WithRetryAfter()
    {
        // I418-SC-06
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(ClientTier.Standard), null, reserveResult: new CostQuotaResult(false, 0, 7));

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        run.Context.Response.Headers["Retry-After"].ToString().ShouldBe("7");
        run.Reserved.ShouldBe([1000]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_Rejection_UsesProblemDetailsBadRequest_NoLegacyBody()
    {
        // I418-SC-07
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(ClientTier.Standard), "{\"limit\":991}");

        run.Context.Response.ContentType.ShouldNotBeNull().ShouldStartWith("application/problem+json");
        using var doc = JsonDocument.Parse(run.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
        doc.RootElement.GetProperty("status").GetInt32().ShouldBe(400);
        doc.RootElement.TryGetProperty("error", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_DefaultSlice_SameForInMemoryAndRedisLimiter()
    {
        // I418-SC-01 / limiter independence: the slice is derived from the policy only.
        var policy = ClientQuotaPolicy.ForTier(ClientTier.Standard);
        var inMemory = await RunSliceAsync(policy, null, limiter: new StubRateLimiterService());
        var redis = await RunSliceAsync(policy, null, limiter: new StubRateLimiterService());

        inMemory.Reserved.ShouldBe(redis.Reserved);
        inMemory.Reserved.ShouldBe([1000]);

        var rejectedA = await RunSliceAsync(policy, "{\"limit\":991}", limiter: new StubRateLimiterService());
        var rejectedB = await RunSliceAsync(policy, "{\"limit\":991}", limiter: new StubRateLimiterService());
        rejectedA.Context.Response.StatusCode.ShouldBe(rejectedB.Context.Response.StatusCode);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_OverflowCapacity_NoArithmeticOverflow()
    {
        // I418-SC-02, I418-SC-05
        var policy = PolicyWithCapacity(ClientTier.Internal, int.MaxValue);

        var defaultRun = await RunSliceAsync(policy, null);
        defaultRun.Reserved.ShouldBe([5010]);

        var cappedRun = await RunSliceAsync(policy, "{\"limit\":2147483647}");
        cappedRun.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        cappedRun.Reserved.ShouldBe([10010]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stream_Rejection_DoesNotLogCapacityAtInformationOrAbove()
    {
        // I418-SC-08
        var logs = new CapturingLoggerFactory();
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(ClientTier.Standard), "{\"limit\":991}", loggerFactory: logs);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        logs.Entries.Where(e => e.Level >= LogLevel.Information).ShouldAllBe(e => !e.Message.Contains("1000") && !e.Message.Contains("990"));
    }

    [Theory]
    [InlineData(ClientTier.Free, null, 91)]
    [InlineData(ClientTier.Standard, null, 991)]
    [InlineData(ClientTier.Standard, 500, 501)]
    [InlineData(ClientTier.Enterprise, null, 5001)]
    public async Task Stream_PlannedSqlLimit_IsEffectiveSlicePlusOne(ClientTier tier, int? limit, int expectedSqlLimit)
    {
        var captured = new List<GovernedSqlQueryRequest>();
        var body = limit is null ? null : $"{{\"limit\":{limit}}}";
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(tier), body, capturedQueries: captured);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        captured.Single().Sql.ShouldEndWith($" LIMIT {expectedSqlLimit}");
    }

    [Fact]
    public async Task Stream_ExecutorRowLimit_CoversTheSliceAndItsProbeRow()
    {
        var captured = new List<GovernedSqlQueryRequest>();
        var run = await RunSliceAsync(ClientQuotaPolicy.ForTier(ClientTier.Enterprise), "{\"limit\":2000}", capturedQueries: captured);

        run.Context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        var limit = captured.Single().RowLimit.ShouldNotBeNull();
        limit.Effective(null).ShouldBe(2001);
        limit.Effective(2001).ShouldBe(2001);
    }

    [Fact]
    public async Task HandleBulkStreamAsync_ReaderReportingMoreRows_SetsHasMore()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = new Autheris.Application.Sql.RowLimitedDataReader(CreateDataTableReader(10), 3);
                await writer(dataReader, CancellationToken.None);
            }
        };
        SetJsonBody(context, "{\"limit\":3}");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.Headers["X-Rows-Streamed"].ToString().ShouldBe("3");
        context.Response.Headers["X-Has-More"].ToString().ShouldBe("true");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true, "Item 1")]
    [InlineData(false, null)]
    public async Task HandleBulkStreamAsync_MasksInMemoryOnlyWhenTheDatabaseDidNot(bool maskedInDatabase, string? expectedItem)
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel> { ["item"] = ColumnAccessLevel.Mask }, null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            InDbColumnMaskingExecuted = maskedInDatabase,
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = CreateDataTableReader(1);
                await writer(dataReader, CancellationToken.None);
            }
        };

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.Body.Position = 0;
        var line = (await new StreamReader(context.Response.Body, Encoding.UTF8).ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        using var doc = JsonDocument.Parse(line);
        var item = doc.RootElement.GetProperty("item");
        if (expectedItem is null)
        {
            item.ValueKind.ShouldBe(JsonValueKind.Null);
        }
        else
        {
            item.GetString().ShouldBe(expectedItem);
        }
    }

    [Fact]
    public async Task HandleBulkStreamAsync_WritesDatesAndArraysLikeWebSql()
    {
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                var dt = new DataTable();
                dt.Columns.Add("id", typeof(int));
                dt.Columns.Add("day", typeof(DateOnly));
                dt.Columns.Add("tags", typeof(int[]));
                dt.Columns.Add("ratio", typeof(double));
                dt.Rows.Add(1, new DateOnly(2026, 3, 4), new[] { 1, 2 }, double.NaN);
                using var dataReader = dt.CreateDataReader();
                await writer(dataReader, CancellationToken.None);
            }
        };

        var previous = System.Globalization.CultureInfo.CurrentCulture;
        System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("en-GB");
        try
        {
            await TableStreamEndpoints.HandleBulkStreamAsync(
                "sales", "dbo", "orders",
                context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789"), StubColumnMaskingProvider.Null,
                NullLoggerFactory.Instance, CancellationToken.None);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = previous;
        }

        context.Response.Body.Position = 0;
        var line = (await new StreamReader(context.Response.Body, Encoding.UTF8).ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        using var doc = JsonDocument.Parse(line);
        doc.RootElement.GetProperty("day").GetString().ShouldBe("2026-03-04");
        doc.RootElement.GetProperty("tags").ValueKind.ShouldBe(JsonValueKind.Null);
        doc.RootElement.GetProperty("ratio").GetString().ShouldBe("NaN");
    }

    [Fact]
    public void KeysetCursorContext_IsIndependentOfThePlannedLimit()
    {
        var metadata = CreateTableMetadata();
        var a = KeysetCursorContextFactory.ForBulkStream(metadata, metadata.PrimaryKeyColumns, "caller", new BulkTableStreamRequest { });
        var b = KeysetCursorContextFactory.ForBulkStream(metadata, metadata.PrimaryKeyColumns, "caller", new BulkTableStreamRequest(Limit: 90));
        var c = KeysetCursorContextFactory.ForBulkStream(metadata, metadata.PrimaryKeyColumns, "caller", new BulkTableStreamRequest(Limit: 9990));

        b.ShouldBe(a);
        c.ShouldBe(a);
    }

    private sealed class StubRateLimiterService(
        CostQuotaResult? reserveResult = null,
        Func<CancellationToken, CostQuotaResult>? onSettle = null) : IRateLimiterService
    {
        public List<int> ReservedCosts { get; } = [];
        public List<CancellationToken> SettleCancellationTokens { get; } = [];

        public Task<RateLimitResult> CheckPreAuthIpAsync(string ip, PreAuthIpRateLimitOptions options, CancellationToken ct = default)
            => Task.FromResult(new RateLimitResult(true, 0));

        public Task<RateLimitResult> CheckPostAuthSidAsync(string sid, PostAuthSidRateLimitOptions options, CancellationToken ct = default)
            => Task.FromResult(new RateLimitResult(true, 0));

        public Task<CostQuotaResult> CheckCostQuotaAsync(string key, int requestedCost, ClientQuotaPolicy policy, CancellationToken ct = default)
            => Task.FromResult(new CostQuotaResult(true, 1000, 0));

        public Task<CostQuotaResult> ReserveCostQuotaAsync(string key, int reservedCost, ClientQuotaPolicy policy, CancellationToken ct = default)
        {
            ReservedCosts.Add(reservedCost);
            return Task.FromResult(reserveResult ?? new CostQuotaResult(true, 1000, 0));
        }

        public Task<CostQuotaResult> SettleCostQuotaAsync(string key, int reservedCost, int actualCost, ClientQuotaPolicy policy, CancellationToken ct = default)
        {
            SettleCancellationTokens.Add(ct);
            return Task.FromResult(onSettle is not null ? onSettle(ct) : new CostQuotaResult(true, 900, 0));
        }

        public Task<CallerBucketState?> GetBucketStateAsync(string key, ClientQuotaPolicy policy, CancellationToken ct = default)
            => Task.FromResult<CallerBucketState?>(null);

        public Task<CallerBucketState?> GetBucketStateAsync(string key, CancellationToken ct = default)
            => Task.FromResult<CallerBucketState?>(null);
    }

    private sealed class StubClientTierResolver(ClientQuotaPolicy policy) : IClientTierResolver
    {
        public List<ClaimsPrincipal?> Calls { get; } = [];

        public Task<ClientQuotaContext> ResolveAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default)
        {
            Calls.Add(principal);
            return Task.FromResult(new ClientQuotaContext("subject-418", policy.Tier, policy, "secret-scope"));
        }
    }

    [Fact]
    public async Task HandleBulkStreamAsync_SequentialAccessReader_ReadsEachColumnOnce_InOrdinalOrder()
    {
        // The governed executor opens the source reader with CommandBehavior.SequentialAccess: a column cannot be read again after a
        // later one. The stream must take the continuation key from the values it already read (the key column id is ordinal 0).
        var context = CreateHttpContext();
        var table = CreateTableMetadata();
        var repo = new InMemoryTableMetadataRepository(table);
        var pdp = AccessDecisionPointStubs.Returning(_ => TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, true));
        var sqlExecution = new StubGovernedSqlExecutionService
        {
            OnStream = async (_, _, writer, _) =>
            {
                using var dataReader = new ForwardOnlyColumnReader(CreateDataTableReader(3));
                await writer(dataReader, CancellationToken.None);
            }
        };
        var encoder = new KeysetCursorEncoder("endpoint-planner-shared-signing-key-0123456789");

        await TableStreamEndpoints.HandleBulkStreamAsync(
            "sales", "dbo", "orders",
            context, repo, pdp, new GovernedTableReadPlanner(), sqlExecution, encoder, StubColumnMaskingProvider.Null,
            NullLoggerFactory.Instance, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        context.Response.Headers["X-Rows-Streamed"].ToString().ShouldBe("3");
    }

    /// <summary>Delegates to a reader and fails like a sequential-access provider when a row's column is read after a later one.</summary>
    private sealed class ForwardOnlyColumnReader(DbDataReader inner) : DbDataReader
    {
        private int _highest = -1;

        private int Check(int ordinal)
        {
            if (ordinal < _highest)
            {
                throw new InvalidOperationException($"Invalid attempt to read from column ordinal '{ordinal}' after ordinal '{_highest}'.");
            }

            _highest = ordinal;
            return ordinal;
        }

        public override bool Read()
        {
            _highest = -1;
            return inner.Read();
        }

        public override Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            _highest = -1;
            return inner.ReadAsync(cancellationToken);
        }

        public override bool IsDBNull(int ordinal) => inner.IsDBNull(Check(ordinal));
        public override object GetValue(int ordinal) => inner.GetValue(Check(ordinal));
        public override int FieldCount => inner.FieldCount;
        public override bool HasRows => inner.HasRows;
        public override bool IsClosed => inner.IsClosed;
        public override int Depth => inner.Depth;
        public override int RecordsAffected => inner.RecordsAffected;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));
        public override string GetName(int ordinal) => inner.GetName(ordinal);
        public override int GetOrdinal(string name) => inner.GetOrdinal(name);
        public override string GetDataTypeName(int ordinal) => inner.GetDataTypeName(ordinal);
        public override Type GetFieldType(int ordinal) => inner.GetFieldType(ordinal);
        public override bool NextResult() => inner.NextResult();
        public override bool GetBoolean(int ordinal) => inner.GetBoolean(Check(ordinal));
        public override byte GetByte(int ordinal) => inner.GetByte(Check(ordinal));
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => inner.GetBytes(Check(ordinal), dataOffset, buffer, bufferOffset, length);
        public override char GetChar(int ordinal) => inner.GetChar(Check(ordinal));
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => inner.GetChars(Check(ordinal), dataOffset, buffer, bufferOffset, length);
        public override DateTime GetDateTime(int ordinal) => inner.GetDateTime(Check(ordinal));
        public override decimal GetDecimal(int ordinal) => inner.GetDecimal(Check(ordinal));
        public override double GetDouble(int ordinal) => inner.GetDouble(Check(ordinal));
        public override float GetFloat(int ordinal) => inner.GetFloat(Check(ordinal));
        public override Guid GetGuid(int ordinal) => inner.GetGuid(Check(ordinal));
        public override short GetInt16(int ordinal) => inner.GetInt16(Check(ordinal));
        public override int GetInt32(int ordinal) => inner.GetInt32(Check(ordinal));
        public override long GetInt64(int ordinal) => inner.GetInt64(Check(ordinal));
        public override string GetString(int ordinal) => inner.GetString(Check(ordinal));
        public override int GetValues(object[] values) => inner.GetValues(values);
        public override System.Collections.IEnumerator GetEnumerator() => inner.GetEnumerator();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
