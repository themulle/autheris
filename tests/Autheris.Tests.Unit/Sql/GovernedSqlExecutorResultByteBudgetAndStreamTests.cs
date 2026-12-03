namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

public sealed class GovernedSqlExecutorResultByteBudgetAndStreamTests
{
    private const string Tenant = "tenant_a";
    private const string DataSource = "sales";

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-LOW1433"),
            new Claim("tenant_id", Tenant)
        ], "TestAuth")));

    private static (GovernedSqlExecutionService Service, GovernedSqlExecutor Executor, List<AuditLogEntry> Audits) CreatePipeline(
        Func<DbDataReader> createReader)
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier(DataSource, "public", "items"),
            Table = new Table
            {
                TableName = "items",
                SchemaName = "public",
                SourceName = DataSource,
                SourceType = "PostgreSql",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "payload", DataType = "varchar" }
            ]
        };

        var repo = Substitute.For<ITableMetadataRepository>();
        repo.StubTables([table]);
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<TableMetadata?>(ci.Arg<TableIdentifier>().TableName == "items" ? table : null));

        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<DateTimeOffset>(),
                Arg.Any<TenantId?>(),
                Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>([]));

        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(
                Arg.Any<Sid>(),
                Arg.Any<IReadOnlySet<Sid>>(),
                Arg.Any<IReadOnlySet<string>>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<Consent>>(),
                Arg.Any<DatabaseDialect>(),
                callerScopes: Arg.Any<IReadOnlySet<string>?>())
            .Returns(ci => TableAccessDecision.Allowed(
                ci.ArgAt<TableIdentifier>(3),
                new Dictionary<string, ColumnAccessLevel>(),
                null,
                hasUnconstrainedColumnAllow: true));

        var audits = new List<AuditLogEntry>();
        var auditRepo = Substitute.For<IAuditLogRepository>();
        auditRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(audits.Add), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);

        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = DataSource,
                AllowedDataSources = [DataSource],
                DefaultMaxRows = 1000,
                MaxAllowedRows = 10000
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    [DataSource] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSql",
                        ConnectionString = "Host=localhost;Database=sales"
                    }
                }
            }
        });

        var factory = new SpySqlConnectionFactory(_ =>
        {
            var cmd = new SpyDbCommand
            {
                OnExecuteReader = (_, _) => createReader()
            };
            return new SpyDbConnection(cmd);
        });

        var rewriter = new GovernedSqlRewriter(
            options,
            resolution,
            repo,
            clientIpResolver: null,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            policyFactory: GovernedTestSupport.PolicyFactory(repo, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options));

        var auditWriter = new Autheris.Application.Audit.AuditWriter(auditRepo, NullLogger<Autheris.Application.Audit.AuditWriter>.Instance);
        var executor = new GovernedSqlExecutor(
            rewriter,
            options,
            auditWriter,
            GovernedTestSupport.Guard,
            connectionFactory: factory,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutor>.Instance,
            sessionInitializer: Substitute.For<IDbSessionContextInitializer>());

        var service = GovernedSqlExecutionServiceFactory.Create(
            options,
            auditRepo,
            executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo,
            connectionFactory: factory,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            policyFactory: GovernedTestSupport.PolicyFactory(repo, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options),
            sessionInitializer: Substitute.For<IDbSessionContextInitializer>(),
            auditWriter: auditWriter);

        return (service, executor, audits);
    }

    [Fact]
    public async Task ExecuteQueryBufferedAsync_WhenResultByteBudgetOmitted_EnforcesDefault64MbCap_WithSqlLimitExceeded()
    {
        // Reuse a single 8 MiB UTF-16 string across 10 rows so memory stays small while accounted UTF-16 bytes exceed 64 MiB.
        var wideValue = new string('a', 4 * 1024 * 1024);
        var (service, _, audits) = CreatePipeline(() =>
        {
            int row = 0;
            return new SpyDbDataReader
            {
                ConfiguredFieldCount = 2,
                ConfiguredHasRows = true,
                OnRead = _ => ++row <= 10,
                OnGetName = i => i == 0 ? "id" : "payload",
                OnGetFieldType = i => i == 0 ? typeof(int) : typeof(string),
                OnGetValue = i => i == 0 ? row : wideValue
            };
        });

        var ex = await Should.ThrowAsync<SqlLimitExceededException>(() =>
            service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
                CreateUser(),
                new TenantId(Tenant)));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(422);
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.LimitExceeded);
        mapping.Limit.ShouldBe(nameof(SqlLimitKind.ResultBytes));

        audits.ShouldContain(a =>
            a.EventType == AuditEventTypes.QueryExecutionError &&
            a.DetailsJson.Contains(GovernedSqlErrorCodes.LimitExceeded, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExecuteQueryBufferedAsync_WhenBinaryColumnExceedsBudget_ThrowsSqlLimitExceeded()
    {
        var blob = new byte[4096];
        var (service, _, _) = CreatePipeline(() =>
        {
            int row = 0;
            return new SpyDbDataReader
            {
                ConfiguredFieldCount = 1,
                ConfiguredHasRows = true,
                OnRead = _ => ++row <= 2,
                OnGetName = _ => "payload",
                OnGetFieldType = _ => typeof(byte[]),
                OnGetValue = _ => blob
            };
        });

        var tightBudget = new ResultByteBudget(
            MaxValueBytes: 1024,
            MaxTotalBytes: 2048,
            ChunkedStringRead: false,
            LimitKind: SqlLimitKind.ResultBytes,
            CountAllCellTypes: true);

        var ex = await Should.ThrowAsync<SqlLimitExceededException>(() =>
            service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT payload FROM items") { ResultByteBudget = tightBudget },
                CreateUser(),
                new TenantId(Tenant)));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
    }

    [Fact]
    public async Task StreamRowsAsync_EarlyBreak_CancelsAndAwaitsProducerBeforeExit_WithNoUnobservedException()
    {
        var producerExited = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancellationObserved = false;

        var (_, executor, _) = CreatePipeline(() =>
        {
            int row = 0;
            return new BlockingAfterFirstRowReader(
                onFirstRow: () => ++row == 1,
                onWaitCanceled: () =>
                {
                    cancellationObserved = true;
                    producerExited.TrySetResult(true);
                },
                onDispose: () => producerExited.TrySetResult(true));
        });

        int seen = 0;
        await foreach (var row in executor.StreamRowsAsync(
            new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
            CreateUser(),
            new TenantId(Tenant)))
        {
            seen++;
            row["id"].ShouldBe(1);
            break;
        }

        seen.ShouldBe(1);
        // The producer must have completed BEFORE await foreach returned from DisposeAsync.
        producerExited.Task.IsCompletedSuccessfully.ShouldBeTrue();
        cancellationObserved.ShouldBeTrue();
    }

    [Fact]
    public async Task StreamRowsAsync_EarlyBreakWhenProducerFaultedOnSecondRow_ObservesAndPropagatesFault()
    {
        var secondRowFaulted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var (_, executor, _) = CreatePipeline(() => new FaultingSecondRowReader(() => secondRowFaulted.TrySetResult(true)));

        await Should.ThrowAsync<InvalidOperationException>(async () =>
        {
            await foreach (var row in executor.StreamRowsAsync(
                new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
                CreateUser(),
                new TenantId(Tenant)))
            {
                row["id"].ShouldBe(1);
                await secondRowFaulted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                break;
            }
        });
    }

    [Fact]
    public async Task StreamRowsAsync_ServiceDelegation_AwaitsProducerOnEarlyBreakAndPropagatesFaults()
    {
        var producerExited = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var (service, _, _) = CreatePipeline(() =>
        {
            int row = 0;
            return new BlockingAfterFirstRowReader(
                onFirstRow: () => ++row == 1,
                onWaitCanceled: () => producerExited.TrySetResult(true),
                onDispose: () => producerExited.TrySetResult(true));
        });

        await foreach (var _ in service.StreamRowsAsync(
            new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
            CreateUser(),
            new TenantId(Tenant)))
        {
            break;
        }

        producerExited.Task.IsCompletedSuccessfully.ShouldBeTrue();

        var (faultService, _, _) = CreatePipeline(() => new FaultingSecondRowReader());
        var received = new List<int>();
        await Should.ThrowAsync<InvalidOperationException>(async () =>
        {
            await foreach (var row in faultService.StreamRowsAsync(
                new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
                CreateUser(),
                new TenantId(Tenant)))
            {
                received.Add((int)row["id"]!);
            }
        });

        received.ShouldBe([1]);
    }

    [Fact]
    public async Task StreamRowsAsync_CallerTokenCanceled_AwaitsProducerAndThrowsOperationCanceled()
    {
        var producerExited = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cts = new CancellationTokenSource();

        var (service, _, _) = CreatePipeline(() =>
        {
            int row = 0;
            return new BlockingAfterFirstRowReader(
                onFirstRow: () => ++row == 1,
                onWaitCanceled: () => producerExited.TrySetResult(true),
                onDispose: () => producerExited.TrySetResult(true));
        });

        await Should.ThrowAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in service.StreamRowsAsync(
                new GovernedSqlQueryRequest("SELECT id, payload FROM items"),
                CreateUser(),
                new TenantId(Tenant),
                cts.Token))
            {
                await cts.CancelAsync();
            }
        });

        producerExited.Task.IsCompletedSuccessfully.ShouldBeTrue();
    }

    private sealed class BlockingAfterFirstRowReader(
        Func<bool> onFirstRow,
        Action onWaitCanceled,
        Action onDispose) : DbDataReader
    {
        public override int FieldCount => 2;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => -1;
        public override int Depth => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));

        public override bool Read() => onFirstRow();

        public override async Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            if (onFirstRow())
            {
                return true;
            }

            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
                return false;
            }
            catch (OperationCanceledException)
            {
                onWaitCanceled();
                throw;
            }
        }

        public override ValueTask DisposeAsync()
        {
            onDispose();
            return base.DisposeAsync();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                onDispose();
            }
            base.Dispose(disposing);
        }

        public override string GetName(int ordinal) => ordinal == 0 ? "id" : "payload";
        public override int GetOrdinal(string name) => string.Equals(name, "id", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        public override object GetValue(int ordinal) => ordinal == 0 ? 1 : "row1";
        public override int GetValues(object[] values) => 0;
        public override bool IsDBNull(int ordinal) => false;
        public override Type GetFieldType(int ordinal) => ordinal == 0 ? typeof(int) : typeof(string);
        public override string GetDataTypeName(int ordinal) => ordinal == 0 ? "int" : "varchar";
        public override bool NextResult() => false;
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override bool GetBoolean(int ordinal) => false;
        public override byte GetByte(int ordinal) => 0;
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
        public override char GetChar(int ordinal) => 'a';
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
        public override DateTime GetDateTime(int ordinal) => DateTime.UtcNow;
        public override decimal GetDecimal(int ordinal) => 0;
        public override double GetDouble(int ordinal) => 0;
        public override float GetFloat(int ordinal) => 0;
        public override Guid GetGuid(int ordinal) => Guid.Empty;
        public override short GetInt16(int ordinal) => 0;
        public override int GetInt32(int ordinal) => 1;
        public override long GetInt64(int ordinal) => 1;
        public override string GetString(int ordinal) => "row1";
    }

    private sealed class FaultingSecondRowReader(Action? onFault = null) : DbDataReader
    {
        private int _reads;
        public override int FieldCount => 2;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => -1;
        public override int Depth => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));

        public override bool Read()
        {
            if (++_reads == 1)
            {
                return true;
            }

            onFault?.Invoke();
            throw new InvalidOperationException("boom");
        }

        public override Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            if (++_reads == 1)
            {
                return Task.FromResult(true);
            }

            onFault?.Invoke();
            return Task.FromException<bool>(new InvalidOperationException("boom"));
        }

        public override string GetName(int ordinal) => ordinal == 0 ? "id" : "payload";
        public override int GetOrdinal(string name) => string.Equals(name, "id", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        public override object GetValue(int ordinal) => ordinal == 0 ? 1 : "row1";
        public override int GetValues(object[] values) => 0;
        public override bool IsDBNull(int ordinal) => false;
        public override Type GetFieldType(int ordinal) => ordinal == 0 ? typeof(int) : typeof(string);
        public override string GetDataTypeName(int ordinal) => ordinal == 0 ? "int" : "varchar";
        public override bool NextResult() => false;
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override bool GetBoolean(int ordinal) => false;
        public override byte GetByte(int ordinal) => 0;
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
        public override char GetChar(int ordinal) => 'a';
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
        public override DateTime GetDateTime(int ordinal) => DateTime.UtcNow;
        public override decimal GetDecimal(int ordinal) => 0;
        public override double GetDouble(int ordinal) => 0;
        public override float GetFloat(int ordinal) => 0;
        public override Guid GetGuid(int ordinal) => Guid.Empty;
        public override short GetInt16(int ordinal) => 0;
        public override int GetInt32(int ordinal) => 1;
        public override long GetInt64(int ordinal) => 1;
        public override string GetString(int ordinal) => "row1";
    }
}
