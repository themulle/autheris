using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Tests.Unit.Catalog;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class WebSqlStatementManagerTests : IDisposable
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IServiceScope _scope;
    private readonly IServiceProvider _serviceProvider;
    private readonly IGovernedSqlExecutionService _sqlExecutionService;
    private readonly WebSqlStatementManager _manager;

    private static readonly TenantId TestTenant = new("tenant-123");
    private static readonly Sid TestOwner = new("user-abc");
    private static readonly ClaimsPrincipal TestUser = new(new ClaimsIdentity(new[]
    { DefaultTenantCaller.Claim,
        new Claim(ClaimTypes.PrimarySid, "user-abc"),
        new Claim(ClaimTypes.Name, "Alice")
    }, "TestAuth"));

    public WebSqlStatementManagerTests()
    {
        _sqlExecutionService = Substitute.For<IGovernedSqlExecutionService>();
        _scopeFactory = Substitute.For<IServiceScopeFactory>();
        _scope = Substitute.For<IServiceScope>();
        _serviceProvider = Substitute.For<IServiceProvider>();

        _scopeFactory.CreateScope().Returns(_scope);
        _scope.ServiceProvider.Returns(_serviceProvider);
        _serviceProvider.GetService(typeof(IGovernedSqlExecutionService)).Returns(_sqlExecutionService);

        _manager = new WebSqlStatementManager(
            _scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(5));
    }

    public void Dispose()
    {
        _manager.Dispose();
    }

    [Fact]
    public async Task SubmitOrWaitAsync_FastQuery_CompletesSynchronously_WithStateFinished()
    {
        // Arrange
        var request = new GovernedSqlQueryRequest("SELECT id, name FROM default.dbo.users");
        var result = new GovernedSqlResult(
            OriginalSql: request.Sql,
            Columns: new[] { "id", "name" },
            Rows: new[]
            {
                new Dictionary<string, object?> { ["id"] = 1, ["name"] = "Alice" },
                new Dictionary<string, object?> { ["id"] = 2, ["name"] = "Bob" }
            },
            RowCount: 2,
            ElapsedMilliseconds: 15);

        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(result));

        // Act
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        // Assert
        status.ShouldNotBeNull();
        status.State.ShouldBe("FINISHED");
        status.Columns.ShouldBe(new[] { "id", "name" });
        status.Data.ShouldNotBeNull();
        status.Data.Count.ShouldBe(2);
        status.Data[0][0].ShouldBe(1);
        status.Data[0][1].ShouldBe("Alice");
        status.Data[1][0].ShouldBe(2);
        status.Data[1][1].ShouldBe("Bob");
        status.Failure.ShouldBeNull();
    }

    [Fact]
    public async Task SubmitOrWaitAsync_QueryExceedsWaitTimeout_ReturnsRunning_WithNextUri()
    {
        // Arrange
        var request = new GovernedSqlQueryRequest("SELECT * FROM default.dbo.big_table");
        var tcs = new TaskCompletionSource<GovernedSqlResult>();

        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(tcs.Task);

        // Act: wait timeout of 50ms while query is still running
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(50));

        // Assert
        status.ShouldNotBeNull();
        status.State.ShouldBe("RUNNING");
        status.Columns.ShouldBeNull();
        status.Data.ShouldBeNull();

        // Now complete the query and poll via statement ID
        var result = new GovernedSqlResult(
            OriginalSql: request.Sql,
            Columns: new[] { "val" },
            Rows: new[] { new Dictionary<string, object?> { ["val"] = 42 } },
            RowCount: 1,
            ElapsedMilliseconds: 120);
        tcs.SetResult(result);

        var polledStatus = await _manager.GetStatusOrWaitAsync(status.StatementId, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        polledStatus.ShouldNotBeNull();
        polledStatus.State.ShouldBe("FINISHED");
        polledStatus.Columns.ShouldBe(new[] { "val" });
        polledStatus.Data.ShouldNotBeNull();
        polledStatus.Data[0][0].ShouldBe(42);
    }

    [Fact]
    public async Task GetStatusOrWaitAsync_WrongTenantOrUser_ThrowsSecurityException()
    {
        // Arrange
        var request = new GovernedSqlQueryRequest("SELECT 1");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GovernedSqlResult("SELECT 1", new[] { "1" }, Array.Empty<IReadOnlyDictionary<string, object?>>(), 0, 5)));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(10));

        var attacker = new ClaimsPrincipal(new ClaimsIdentity(new[]
        { DefaultTenantCaller.Claim,
            new Claim(ClaimTypes.PrimarySid, "attacker-sid")
        }, "TestAuth"));
        var attackerOwner = new Sid("attacker-sid");

        // Act & Assert
        await Should.ThrowAsync<SecurityException>(() =>
            _manager.GetStatusOrWaitAsync(status.StatementId, attacker, attackerOwner, TestTenant, TimeSpan.FromSeconds(1)));

        var otherTenant = new TenantId("tenant-other");
        await Should.ThrowAsync<SecurityException>(() =>
            _manager.GetStatusOrWaitAsync(status.StatementId, TestUser, TestOwner, otherTenant, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task CancelStatementAsync_CancelsRunningStatement()
    {
        // Arrange
        var request = new GovernedSqlQueryRequest("SELECT * FROM default.dbo.infinite_loop");
        var tcs = new TaskCompletionSource<GovernedSqlResult>();

        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(tcs.Task);

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(30));
        status.State.ShouldBe("RUNNING");

        // Act
        bool canceled = await _manager.CancelStatementAsync(status.StatementId, TestUser, TestOwner, TestTenant);
        canceled.ShouldBeTrue();

        // Assert
        var polled = await _manager.GetStatusOrWaitAsync(status.StatementId, TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(10));
        polled.State.ShouldBe("CANCELED");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_WhenStatementDoesNotParse_IsFailedWithTheSyntaxMessage_NotCanceled()
    {
        var request = new GovernedSqlQueryRequest("SELEC 1");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromException<GovernedSqlResult>(new Antlr4.Runtime.Misc.ParseCanceledException("line 1:0: mismatched input 'SELEC'")));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Failure.ShouldNotBeNull();
        status.Failure.Kind.ShouldBe(SqlFailureKind.InvalidQuery);
        status.Failure.FixedMessage.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.SyntaxError));
    }

    [Fact]
    public async Task SubmitOrWaitAsync_WhenParserTimesOut_IsFailedWithTheLimitMessage_NotCanceled()
    {
        var request = new GovernedSqlQueryRequest("SELECT 1");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromException<GovernedSqlResult>(
                new Antlr4.Runtime.Misc.ParseCanceledException("SQL parsing exceeded the time budget.", new TimeoutException("budget"))));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Failure.ShouldNotBeNull();
        status.Failure.FixedMessage.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded));
    }

    [Fact]
    public async Task SubmitOrWaitAsync_WhenExecutionIsCanceledWithoutAGovernedError_StaysCanceled()
    {
        var request = new GovernedSqlQueryRequest("SELECT 1");
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromException<GovernedSqlResult>(new OperationCanceledException()));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("CANCELED");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_WhenExecutionFaultsWithDatabaseError_SanitizesErrorMessage()
    {
        // Arrange
        var request = new GovernedSqlQueryRequest("SELECT secret_iban FROM default.dbo.users");
        var tcs = new TaskCompletionSource<GovernedSqlResult>();
        tcs.SetException(new InvalidOperationException("Conversion failed when converting the varchar value 'SECRET_IBAN_99999' to data type int"));

        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(tcs.Task);

        // Act
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        // Assert
        status.ShouldNotBeNull();
        status.State.ShouldBe("FAILED");
        status.Failure.ShouldNotBeNull();
        status.Failure.FixedMessage.ShouldNotContain("SECRET_IBAN");
        status.Failure.FixedMessage.ShouldBe("The SQL statement could not be executed. Contact support with the trace id.");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_ExceedingMaxConcurrentSessionsPerUser_ThrowsGatewayThrottledException()
    {
        using var smallManager = new WebSqlStatementManager(
            _scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(1),
            maxSessionsPerUser: 2,
            maxTotalSessions: 10);

        var tcs1 = new TaskCompletionSource<GovernedSqlResult>();
        var tcs2 = new TaskCompletionSource<GovernedSqlResult>();
        var tcs3 = new TaskCompletionSource<GovernedSqlResult>();

        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(tcs1.Task, tcs2.Task, tcs3.Task);

        var s1 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(5));
        var s2 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 2"), TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(5));

        s1.State.ShouldBe("RUNNING");
        s2.State.ShouldBe("RUNNING");

        var ex = await Should.ThrowAsync<Autheris.Domain.Exceptions.GatewayThrottledException>(() =>
            smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 3"), TestUser, TestOwner, TestTenant, TimeSpan.FromMilliseconds(5)));

        ex.Message.ShouldContain("limit of 2 concurrent active statements");
        ex.RetryAfterSeconds.ShouldBe(5);
    }

    [Fact]
    public async Task SubmitOrWaitAsync_EvictsOldestCompletedSession_WhenUserCapacityExceeded()
    {
        using var smallManager = new WebSqlStatementManager(
            _scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(5),
            maxSessionsPerUser: 2,
            maxTotalSessions: 10);

        var fastResult = new GovernedSqlResult("SELECT 1", ["id"], [new Dictionary<string, object?> { ["id"] = 1 }], 1, 5);
        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(fastResult));

        var s1 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));
        var s2 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 2"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));

        s1.State.ShouldBe("FINISHED");
        s2.State.ShouldBe("FINISHED");

        var s3 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 3"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));
        s3.State.ShouldBe("FINISHED");

        await Should.ThrowAsync<KeyNotFoundException>(() =>
            smallManager.GetStatusOrWaitAsync(s1.StatementId, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1)));

        var p2 = await smallManager.GetStatusOrWaitAsync(s2.StatementId, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));
        p2.State.ShouldBe("FINISHED");
    }

    [Fact]
    public async Task TwoOidcUsersWithoutPrimarySid_CannotReadEachOthersStatement()
    {
        var u1 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim("sub", "oidc-user-1")], "TestAuth"));
        var owner1 = new Sid("oidc-user-1");
        var u2 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim("sub", "oidc-user-2")], "TestAuth"));
        var owner2 = new Sid("oidc-user-2");

        var tcs = new TaskCompletionSource<GovernedSqlResult>();
        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(tcs.Task);

        var status = await _manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), u1, owner1, TestTenant, TimeSpan.FromMilliseconds(10));

        await Should.ThrowAsync<SecurityException>(() =>
            _manager.GetStatusOrWaitAsync(status.StatementId, u2, owner2, TestTenant, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task TwoOidcUsersWithoutPrimarySid_HaveSeparateQuotas()
    {
        using var smallManager = new WebSqlStatementManager(
            _scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(1),
            maxSessionsPerUser: 1,
            maxTotalSessions: 10);

        var u1 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim("sub", "oidc-user-1")], "TestAuth"));
        var owner1 = new Sid("oidc-user-1");
        var u2 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim("sub", "oidc-user-2")], "TestAuth"));
        var owner2 = new Sid("oidc-user-2");

        var tcs1 = new TaskCompletionSource<GovernedSqlResult>();
        var tcs2 = new TaskCompletionSource<GovernedSqlResult>();

        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(tcs1.Task, tcs2.Task);

        var s1 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), u1, owner1, TestTenant, TimeSpan.FromMilliseconds(5));
        s1.State.ShouldBe("RUNNING");

        // u2 must not be blocked by u1's active statement limit
        var s2 = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 2"), u2, owner2, TestTenant, TimeSpan.FromMilliseconds(5));
        s2.State.ShouldBe("RUNNING");
    }

    [Fact]
    public async Task Cancel_ByOtherCanonicalSid_Throws()
    {
        var u1 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, "user-1")], "TestAuth"));
        var owner1 = new Sid("user-1");
        var u2 = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, "user-2")], "TestAuth"));
        var owner2 = new Sid("user-2");

        var tcs = new TaskCompletionSource<GovernedSqlResult>();
        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(tcs.Task);

        var status = await _manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), u1, owner1, TestTenant, TimeSpan.FromMilliseconds(10));

        await Should.ThrowAsync<SecurityException>(() =>
            _manager.CancelStatementAsync(status.StatementId, u2, owner2, TestTenant));
    }

    [Fact]
    public async Task StatementId_Has128BitRandomSuffix()
    {
        var fastResult = new GovernedSqlResult("SELECT 1", ["id"], [new Dictionary<string, object?> { ["id"] = 1 }], 1, 5);
        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), Arg.Any<ClaimsPrincipal>(), Arg.Any<TenantId>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(fastResult));

        var status = await _manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));
        var parts = status.StatementId.Split('_');
        parts.Length.ShouldBe(4);
        // Suffix must be 32 hex chars (128 bits)
        parts[3].Length.ShouldBe(32);
        System.Text.RegularExpressions.Regex.IsMatch(parts[3], "^[0-9a-f]{32}$").ShouldBeTrue();
    }

    [Fact]
    public async Task TrinoStatement_WithoutCanonicalIdentity_Returns401()
    {
        var anonymousContext = new DefaultHttpContext();
        anonymousContext.User = new ClaimsPrincipal(new ClaimsIdentity()); // no SID claims

        var statementManager = Substitute.For<IWebSqlStatementManager>();

        await Autheris.Api.Endpoints.TrinoProtocolEndpoints.HandleTrinoPoll("stmt-1", 0, anonymousContext, statementManager, NullLoggerFactory.Instance);

        anonymousContext.Response.StatusCode.ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task MetadataEmulation_OnlyOnTrinoTransport()
    {
        var visibility = TrinoMetadataVisibilityFakes.AllowAll();
        _serviceProvider.GetService(typeof(Autheris.Application.Common.Interfaces.ITableMetadataRepository))
            .Returns(new FakeTableMetadataRepository());
        _serviceProvider.GetService(typeof(Autheris.Application.Catalog.Discovery.IDiscoveryService))
            .Returns(visibility.Discovery);
        _serviceProvider.GetService(typeof(Autheris.Application.Policy.Pdp.IAccessDecisionPoint))
            .Returns(visibility.DecisionPoint);

        var trinoRequest = new GovernedSqlQueryRequest("SHOW CATALOGS", Transport: SqlTransports.Trino);
        var statusTrino = await _manager.SubmitOrWaitAsync(trinoRequest, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        statusTrino.State.ShouldBe("FINISHED");
        statusTrino.Columns.ShouldBe(new[] { "Catalog" });

        var webSqlRequest = new GovernedSqlQueryRequest("SHOW CATALOGS", Transport: SqlTransports.WebSql);
        _sqlExecutionService.ExecuteQueryBufferedAsync(webSqlRequest, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new GovernedSqlResult("SHOW CATALOGS", ["col"], [], 0, 5)));

        var statusWebSql = await _manager.SubmitOrWaitAsync(webSqlRequest, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        statusWebSql.State.ShouldBe("FINISHED");
        statusWebSql.Columns.ShouldBe(new[] { "col" });
    }

    [Fact]
    public async Task Truncated_IsCarriedIntoStatus()
    {
        var request = new GovernedSqlQueryRequest("SELECT 1");
        var truncatedResult = new GovernedSqlResult("SELECT 1", ["id"], [], 0, 5, Truncated: true);
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(truncatedResult));

        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        status.Truncated.ShouldBeTrue();

        var nonTruncatedResult = new GovernedSqlResult("SELECT 1", ["id"], [], 0, 5, Truncated: false);
        _sqlExecutionService.ExecuteQueryBufferedAsync(request, TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(nonTruncatedResult));

        var statusNonTruncated = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        statusNonTruncated.Truncated.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetadataQuery_WithoutDiscoveryInScope_FailsClosed()
    {
        _serviceProvider.GetService(typeof(Autheris.Application.Common.Interfaces.ITableMetadataRepository))
            .Returns(new FakeTableMetadataRepository());

        var trinoRequest = new GovernedSqlQueryRequest("SHOW CATALOGS", Transport: SqlTransports.Trino);
        var status = await _manager.SubmitOrWaitAsync(trinoRequest, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
    }

    [Fact]
    public async Task MetadataQuery_RespectsRequestRowLimit_AndMarksTruncated()
    {
        var tables = new[]
        {
            Wp0.Table("sales", "t1", columns: ["id"]),
            Wp0.Table("sales", "t2", columns: ["id"]),
            Wp0.Table("sales", "t3", columns: ["id"])
        };
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(tables);
        var repo = Wp0.Tables(tables);
        _serviceProvider.GetService(typeof(Autheris.Application.Common.Interfaces.ITableMetadataRepository))
            .Returns(repo);
        _serviceProvider.GetService(typeof(Autheris.Application.Catalog.Discovery.IDiscoveryService))
            .Returns(visibility.Discovery);
        _serviceProvider.GetService(typeof(Autheris.Application.Policy.Pdp.IAccessDecisionPoint))
            .Returns(visibility.DecisionPoint);

        var request = new GovernedSqlQueryRequest(
            "SELECT TABLE_NAME FROM system.jdbc.tables",
            RowLimit: new SqlRowLimit(2, 2),
            Transport: SqlTransports.Trino);
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FINISHED");
        status.Data.ShouldNotBeNull();
        status.Data.Count.ShouldBe(2);
        status.Truncated.ShouldBeTrue();
    }

    [Fact]
    public async Task SubmitOrWaitAsync_ConcurrentSubmits_EnforcesMaxSessionsPerUserAtomicallyAcrossAdmission()
    {
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredAdmission = 0;
        var allSlotsEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var quota = new StubQueryCostQuota(async (_, ct) =>
        {
            if (Interlocked.Increment(ref enteredAdmission) == 2)
            {
                allSlotsEntered.TrySetResult(true);
            }

            await gate.Task.WaitAsync(ct);
            return new Autheris.Application.Common.Quota.QueryCostAdmission(
                Autheris.Application.Common.Quota.QueryCostOutcome.Admitted,
                "user",
                Autheris.Domain.Model.ClientQuotaPolicy.ForTier(Autheris.Domain.Model.ClientTier.Standard),
                1, 100, 99, 0, null);
        });

        var scopeFactory = new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor());
        using var smallManager = new WebSqlStatementManager(
            scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(1),
            maxSessionsPerUser: 2,
            maxTotalSessions: 10);

        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<StatementExecutionStatus>? t1 = null;
        Task<StatementExecutionStatus>? t2 = null;
        try
        {
            t1 = Task.Run(() => smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(5), ct: testCts.Token));
            t2 = Task.Run(() => smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 2"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(5), ct: testCts.Token));

            await allSlotsEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            var concurrentTasks = Enumerable.Range(3, 6)
                .Select(i => Task.Run(async () =>
                {
                    try
                    {
                        await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest($"SELECT {i}"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(5), ct: testCts.Token);
                        return true;
                    }
                    catch (Autheris.Domain.Exceptions.GatewayThrottledException)
                    {
                        return false;
                    }
                }))
                .ToArray();

            var overflowResults = await Task.WhenAll(concurrentTasks).WaitAsync(TimeSpan.FromSeconds(5));
            overflowResults.ShouldAllBe(admitted => !admitted);
            Volatile.Read(ref enteredAdmission).ShouldBe(2);
        }
        finally
        {
            gate.TrySetResult(true);
        }

        var completed = await Task.WhenAll(t1!, t2!).WaitAsync(TimeSpan.FromSeconds(5));
        completed.ShouldAllBe(s => s.State == "FINISHED");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_ConcurrentSubmitsAcrossUsers_EnforcesMaxTotalSessionsAtomicallyAcrossAdmission()
    {
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredAdmission = 0;
        var allSlotsEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var quota = new StubQueryCostQuota(async (_, ct) =>
        {
            if (Interlocked.Increment(ref enteredAdmission) == 3)
            {
                allSlotsEntered.TrySetResult(true);
            }

            await gate.Task.WaitAsync(ct);
            return new Autheris.Application.Common.Quota.QueryCostAdmission(
                Autheris.Application.Common.Quota.QueryCostOutcome.Admitted,
                "user",
                Autheris.Domain.Model.ClientQuotaPolicy.ForTier(Autheris.Domain.Model.ClientTier.Standard),
                1, 100, 99, 0, null);
        });

        var scopeFactory = new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor());
        using var smallManager = new WebSqlStatementManager(
            scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(1),
            maxSessionsPerUser: 2,
            maxTotalSessions: 3);

        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<StatementExecutionStatus>[] initial = [];
        try
        {
            initial = Enumerable.Range(1, 3)
                .Select(i =>
                {
                    var u = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, $"user-{i}")], "TestAuth"));
                    var sid = new Sid($"user-{i}");
                    return Task.Run(() => smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest($"SELECT {i}"), u, sid, TestTenant, TimeSpan.FromSeconds(5), ct: testCts.Token));
                })
                .ToArray();

            await allSlotsEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

            var extraUser = new ClaimsPrincipal(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim(ClaimTypes.PrimarySid, "user-extra")], "TestAuth"));
            await Should.ThrowAsync<Autheris.Domain.Exceptions.GatewayThrottledException>(() =>
                smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 99"), extraUser, new Sid("user-extra"), TestTenant, TimeSpan.FromSeconds(5), ct: testCts.Token)
                    .WaitAsync(TimeSpan.FromSeconds(5)));

            Volatile.Read(ref enteredAdmission).ShouldBe(3);
        }
        finally
        {
            gate.TrySetResult(true);
        }

        var completed = await Task.WhenAll(initial).WaitAsync(TimeSpan.FromSeconds(5));
        completed.ShouldAllBe(s => s.State == "FINISHED");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_AdmissionDenialExceptionAndCancellation_ReleaseReservedSlots()
    {
        int call = 0;
        var std = Autheris.Domain.Model.ClientQuotaPolicy.ForTier(Autheris.Domain.Model.ClientTier.Standard);
        var quota = new StubQueryCostQuota((_, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            int current = Interlocked.Increment(ref call);
            return current switch
            {
                1 => Task.FromResult(new Autheris.Application.Common.Quota.QueryCostAdmission(
                    Autheris.Application.Common.Quota.QueryCostOutcome.OverCost, "user", std, 0, 10, 0, 0, null)),
                2 => Task.FromResult(new Autheris.Application.Common.Quota.QueryCostAdmission(
                    Autheris.Application.Common.Quota.QueryCostOutcome.QuotaExhausted, "user", std, 0, 100, 0, 7, null)),
                3 => Task.FromException<Autheris.Application.Common.Quota.QueryCostAdmission>(new InvalidOperationException("quota backend down")),
                _ => Task.FromResult(new Autheris.Application.Common.Quota.QueryCostAdmission(
                    Autheris.Application.Common.Quota.QueryCostOutcome.Admitted, "user", std, 1, 100, 99, 0, null))
            };
        });

        var scopeFactory = new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor());
        using var smallManager = new WebSqlStatementManager(
            scopeFactory,
            NullLogger<WebSqlStatementManager>.Instance,
            options: null,
            retentionPeriod: TimeSpan.FromMinutes(1),
            maxSessionsPerUser: 1,
            maxTotalSessions: 1);

        await Should.ThrowAsync<TrinoSqlEngine.Ast.Emit.SqlCostExceededException>(() =>
            smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1)));

        await Should.ThrowAsync<TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException>(() =>
            smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1)));

        await Should.ThrowAsync<InvalidOperationException>(() =>
            smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1)));

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Should.ThrowAsync<OperationCanceledException>(() =>
            smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1), ct: cts.Token));

        var ok = await smallManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        ok.State.ShouldBe("FINISHED");
    }

    [Fact]
    public async Task SubmitOrWaitAsync_BufferedResultExceedingDefaultByteBudget_FailsWithSqlLimitExceeded_AndRetainsNoData()
    {
        // Reuse a single 8 MiB UTF-16 string across 10 rows so heap allocation stays small while total accounted bytes exceed 64 MiB.
        var sharedWideCell = new string('w', 4 * 1024 * 1024);
        var rows = Enumerable.Range(0, 10)
            .Select(_ => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["wide"] = sharedWideCell })
            .ToList();
        var oversizedResult = new GovernedSqlResult("SELECT wide FROM t", ["wide"], rows, rows.Count, 10);

        _sqlExecutionService.ExecuteQueryBufferedAsync(Arg.Any<GovernedSqlQueryRequest>(), TestUser, TestTenant, Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(oversizedResult));

        var request = new GovernedSqlQueryRequest("SELECT wide FROM t");
        var status = await _manager.SubmitOrWaitAsync(request, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        status.Data.ShouldBeNull();
        status.Columns.ShouldBeNull();
        status.ErrorCode.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
        status.ErrorMessage.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded));

        var polled = await _manager.GetStatusOrWaitAsync(status.StatementId, TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1));
        polled.State.ShouldBe("FAILED");
        polled.Data.ShouldBeNull();
        polled.ErrorCode.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
    }

    [Fact]
    public async Task WriteWebSqlStatementResponseAsync_WhenFailedWithLimitExceeded_ReportsSqlLimitExceeded()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new System.IO.MemoryStream();
        var status = new StatementExecutionStatus(
            "stmt-limit",
            "FAILED",
            null,
            null,
            5,
            Failure: new SqlFailure(
                SqlFailureKind.InvalidQuery,
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded),
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded));

        await Autheris.Api.Endpoints.WebSqlEndpoints.WriteWebSqlStatementResponseAsync(context, status, CancellationToken.None);

        context.Response.Body.Seek(0, System.IO.SeekOrigin.Begin);
        using var doc = await System.Text.Json.JsonDocument.ParseAsync(context.Response.Body);
        var error = doc.RootElement.GetProperty("error");
        error.GetProperty("errorName").GetString().ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
        error.GetProperty("message").GetString().ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded));
    }

    private static Autheris.Application.Common.Quota.QueryCostAdmission AdmittedOutcome() =>
        new(Autheris.Application.Common.Quota.QueryCostOutcome.Admitted, "user",
            Autheris.Domain.Model.ClientQuotaPolicy.ForTier(Autheris.Domain.Model.ClientTier.Standard), 50, 100, 50, 0, null);

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetadataStatementFailure_SettlesTheAdmissionOnce()
    {
        var quota = new CountingQueryCostQuota();
        // no discovery service in the scope: the Trino metadata emulation throws after the admission
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var status = await manager.SubmitOrWaitAsync(
            new GovernedSqlQueryRequest("SHOW CATALOGS", Transport: SqlTransports.Trino), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FAILED");
        quota.Admitted.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    public async Task SuccessfulStatement_SettlesTheAdmissionOnce()
    {
        var quota = new CountingQueryCostQuota();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var status = await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FINISHED");
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubmitThatFailsBeforeTheSessionStarts_SettlesTheAdmission()
    {
        WebSqlStatementManager? manager = null;
        // the manager is disposed while the submit is admitted: the session is never started
        var quota = new CountingQueryCostQuota(onAdmit: () => manager!.Dispose());
        manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        await Should.ThrowAsync<ObjectDisposedException>(() =>
            manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(1)));

        quota.Admitted.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SubmitCostEstimate_UsesTheClientTokenPolicy_AndTheSharedAnalysis()
    {
        var quota = new CountingQueryCostQuota();
        var cache = new SqlStage1AnalysisCache();
        var engine = TrinoSqlEngine.FastSqlEngine.Default;
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, engine, new StubSqlExecutor(), cache),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest("SELECT 1553"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        quota.LastEstimatedCost.ShouldBeGreaterThan(1);
        // the governed pipeline that runs next finds the analysis of the same text under the same token options
        cache.Count.ShouldBe(1);
        var cached = await cache.AnalyzeAsync(engine, "SELECT 1553", Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        cache.Count.ShouldBe(1);
        cached.StatementType.ShouldBe(TrinoSqlEngine.Analysis.SqlStatementType.Select);
    }

    [Fact]
    public async Task StatementRejectedByTheClientTokenPolicy_IsAdmittedAtTheMinimum_AndLeftToThePipeline()
    {
        var quota = new CountingQueryCostQuota();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        // a JDBC metadata filter: the backslash escape is rejected by the client analysis, the Trino metadata emulation accepts it
        var status = await manager.SubmitOrWaitAsync(
            new GovernedSqlQueryRequest("SELECT table_name FROM system.jdbc.tables WHERE table_name LIKE 'o%' ESCAPE '\\'"),
            TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        status.State.ShouldBe("FINISHED");
        quota.LastEstimatedCost.ShouldBe(1);
        quota.Settled.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ParameterizedStatement_IsCostedFromTheTextThePipelineAnalyzes_NotAdmittedAtTheMinimum()
    {
        // the raw text with an @name placeholder does not parse; the governed pipeline analyses the normalized text. The estimate must come
        // from that text, or an expensive parameterized statement would run on an admission of 1 (the pipeline reuses the admission).
        const string Join = "SELECT * FROM a CROSS JOIN b CROSS JOIN c WHERE a.id = ";
        var literalQuota = new CountingQueryCostQuota();
        using (var literalManager = new WebSqlStatementManager(
            new StubScopeFactory(literalQuota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor()),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1)))
        {
            await literalManager.SubmitOrWaitAsync(new GovernedSqlQueryRequest(Join + "1"), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));
        }

        var quota = new CountingQueryCostQuota();
        var cache = new SqlStage1AnalysisCache();
        using var manager = new WebSqlStatementManager(
            new StubScopeFactory(quota, TrinoSqlEngine.FastSqlEngine.Default, new StubSqlExecutor(), cache),
            NullLogger<WebSqlStatementManager>.Instance,
            retentionPeriod: TimeSpan.FromMinutes(1));

        var parameters = new Dictionary<string, object?> { ["p"] = 1 };
        await manager.SubmitOrWaitAsync(new GovernedSqlQueryRequest(Join + "@p", parameters), TestUser, TestOwner, TestTenant, TimeSpan.FromSeconds(2));

        literalQuota.LastEstimatedCost.ShouldBeGreaterThan(1);
        quota.LastEstimatedCost.ShouldBe(literalQuota.LastEstimatedCost);
        // the pipeline that runs next finds the analysis of exactly the text it analyses
        var normalized = GovernedSqlExecutionService.NormalizeClientParameters(Join + "@p", parameters, out _);
        cache.Count.ShouldBe(1);
        await cache.AnalyzeAsync(TrinoSqlEngine.FastSqlEngine.Default, normalized, Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, CancellationToken.None);
        cache.Count.ShouldBe(1);
    }

    private sealed class CountingQueryCostQuota(Action? onAdmit = null) : Autheris.Application.Common.Quota.IQueryCostQuota
    {
        private int _admitted;
        private int _settled;

        public int Admitted => Volatile.Read(ref _admitted);

        public int Settled => Volatile.Read(ref _settled);

        public int LastEstimatedCost { get; private set; }

        public Task<Autheris.Application.Common.Quota.QueryCostAdmission> AdmitAsync(Autheris.Application.Common.Quota.QueryCostRequest request, CancellationToken ct)
        {
            Interlocked.Increment(ref _admitted);
            LastEstimatedCost = request.EstimatedCost;
            onAdmit?.Invoke();
            return Task.FromResult(AdmittedOutcome());
        }

        public Task<Autheris.Domain.Model.CostQuotaResult?> SettleAsync(Autheris.Application.Common.Quota.QueryCostAdmission admission, int actualCost, CancellationToken ct)
        {
            if (admission.TryMarkSettled())
            {
                Interlocked.Increment(ref _settled);
            }

            return Task.FromResult<Autheris.Domain.Model.CostQuotaResult?>(null);
        }

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class StubQueryCostQuota(
        Func<Autheris.Application.Common.Quota.QueryCostRequest, CancellationToken, Task<Autheris.Application.Common.Quota.QueryCostAdmission>> admit)
        : Autheris.Application.Common.Quota.IQueryCostQuota
    {
        public Task<Autheris.Application.Common.Quota.QueryCostAdmission> AdmitAsync(Autheris.Application.Common.Quota.QueryCostRequest request, CancellationToken ct) =>
            admit(request, ct);

        public Task<Autheris.Domain.Model.CostQuotaResult?> SettleAsync(Autheris.Application.Common.Quota.QueryCostAdmission admission, int actualCost, CancellationToken ct) =>
            Task.FromResult<Autheris.Domain.Model.CostQuotaResult?>(null);

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class StubSqlExecutor : IGovernedSqlExecutionService
    {
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult(new GovernedSqlResult(request.Sql, ["col"], [new Dictionary<string, object?> { ["col"] = 1 }], 1, 1));

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class StubScopeFactory(
        Autheris.Application.Common.Quota.IQueryCostQuota quota,
        TrinoSqlEngine.ISqlEngine engine,
        IGovernedSqlExecutionService executor,
        SqlStage1AnalysisCache? analysisCache = null) : IServiceScopeFactory
    {
        public IServiceScope CreateScope() => new Scope(new Provider(quota, engine, executor, analysisCache));

        private sealed class Scope(IServiceProvider provider) : IServiceScope
        {
            public IServiceProvider ServiceProvider => provider;
            public void Dispose() { }
        }

        private sealed class Provider(
            Autheris.Application.Common.Quota.IQueryCostQuota quota,
            TrinoSqlEngine.ISqlEngine engine,
            IGovernedSqlExecutionService executor,
            SqlStage1AnalysisCache? analysisCache) : IServiceProvider
        {
            public object? GetService(Type serviceType) =>
                serviceType == typeof(SqlStage1AnalysisCache) ? analysisCache :
                serviceType == typeof(Autheris.Application.Common.Quota.IQueryCostQuota) ? quota :
                serviceType == typeof(TrinoSqlEngine.ISqlEngine) ? engine :
                serviceType == typeof(IGovernedSqlExecutionService) ? executor : null;
        }
    }

    private sealed class FakeTableMetadataRepository : Autheris.Application.Common.Interfaces.ITableMetadataRepository
    {
        public Task<Autheris.Domain.Model.TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult<Autheris.Domain.Model.TableMetadata?>(null);
        public Task<IReadOnlyList<Autheris.Domain.Model.TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Autheris.Domain.Model.TableMetadata>>([]);
        public Task<Autheris.Domain.Model.TableMetadata> UpsertTableMetadataAsync(Autheris.Domain.Model.TableMetadata metadata, CancellationToken ct = default) => Task.FromResult(metadata);
        public Task<Autheris.Domain.Model.TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<Autheris.Domain.Model.TableIndexDefinition> indexes,
            IReadOnlyList<Autheris.Domain.Model.KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => Task.FromResult<Autheris.Domain.Model.TableKeyDefinitionChange?>(null);
    }
}
