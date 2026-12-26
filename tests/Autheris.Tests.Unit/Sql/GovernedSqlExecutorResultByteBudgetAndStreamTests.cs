namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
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
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

public sealed class GovernedSqlExecutorResultByteBudgetAndStreamTests
{
    private const string DataSource = "sales";

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-LOW1433")        ], "TestAuth")));

    private static (GovernedSqlExecutionService Service, GovernedSqlExecutor Executor, InMemoryAuditLogRepository AuditRepo) CreatePipeline(
        Func<DbDataReader> createReader,
        Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget? inFlightBudget = null)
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

        var repo = new SingleTableMetadataRepository(table);
        var consents = new EmptyConsentRepository();
        var resolution = new AllowAllConsentResolutionService();
        var auditRepo = new InMemoryAuditLogRepository();
        var sessionInitializer = new NoOpDbSessionContextInitializer();

        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = DataSource,
                DefaultMaxRows = 1000,
                MaxAllowedRows = 10000
            },
            DataSources = new SqlDataSourceOptions
            {
                Allowlist = [DataSource],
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

        var auditWriter = new AuditWriter(auditRepo, NullLogger<AuditWriter>.Instance);
        var executor = new GovernedSqlExecutor(
            rewriter,
            options,
            auditWriter,
            GovernedTestSupport.Guard,
            connectionFactory: factory,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutor>.Instance,
            sessionInitializer: sessionInitializer,
            inFlightBudget: inFlightBudget);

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
            sessionInitializer: sessionInitializer,
            auditWriter: auditWriter);

        return (service, executor, auditRepo);
    }

    [Fact]
    public async Task ExecuteQueryBufferedAsync_WhenResultByteBudgetOmitted_EnforcesDefault64MbCap_WithSqlLimitExceeded()
    {
        // Reuse a single 8 MiB UTF-16 string across 10 rows so memory stays small while accounted UTF-16 bytes exceed 64 MiB.
        var wideValue = new string('a', 4 * 1024 * 1024);
        var (service, _, auditRepo) = CreatePipeline(() =>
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
                CreateUser()));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(422);
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.LimitExceeded);
        mapping.Limit.ShouldBe(nameof(SqlLimitKind.ResultBytes));

        auditRepo.Entries.ShouldContain(a =>
            a.EventType == AuditEventTypes.QueryExecutionError &&
            a.DetailsJson.Contains(GovernedSqlErrorCodes.LimitExceeded, StringComparison.Ordinal));
    }

    private static Func<DbDataReader> WideRows(int rows, string value) => () =>
    {
        int row = 0;
        return new SpyDbDataReader
        {
            ConfiguredFieldCount = 2,
            ConfiguredHasRows = true,
            OnRead = _ => ++row <= rows,
            OnGetName = i => i == 0 ? "id" : "payload",
            OnGetFieldType = i => i == 0 ? typeof(int) : typeof(string),
            OnGetValue = i => i == 0 ? row : value
        };
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExecuteQueryBufferedAsync_WhenGlobalInFlightBudgetIsExhausted_FailsClosedAndReturnsTheReservation()
    {
        // #2011: 20 rows of 128 KiB each exceed a 1 MiB process-wide budget long before the 64 MiB per-request cap.
        var budget = new Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget(1024 * 1024);
        var (_, executor, _) = CreatePipeline(WideRows(20, new string('b', 64 * 1024)), budget);

        var ex = await Should.ThrowAsync<SqlLimitExceededException>(() =>
            executor.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SELECT id, payload FROM items"), CreateUser()));

        ex.Kind.ShouldBe(SqlLimitKind.ResultBytes);
        ex.Maximum.ShouldBe(budget.MaxBytes);
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExecuteQueryBufferedAsync_WithinGlobalInFlightBudget_ReturnsRowsAndReleasesTheReservation()
    {
        var budget = new Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget(1024 * 1024);
        var (_, executor, _) = CreatePipeline(WideRows(3, new string('c', 1024)), budget);

        var result = await executor.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SELECT id, payload FROM items"), CreateUser());

        result.Rows.Count.ShouldBe(3);
        budget.CurrentBytes.ShouldBe(0);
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
                CreateUser()));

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
            CreateUser()))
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
                CreateUser()))
            {
                row["id"].ShouldBe(1);
                await secondRowFaulted.Task.WaitAsync(TimeSpan.FromSeconds(30));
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
            CreateUser()))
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
                CreateUser()))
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
                var waitForCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = cancellationToken.Register(
                    static state => ((TaskCompletionSource)state!).TrySetCanceled(),
                    waitForCancel);
                await waitForCancel.Task.ConfigureAwait(false);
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

    internal sealed class SingleTableMetadataRepository(TableMetadata table) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier tableId, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(string.Equals(tableId.TableName, table.Identifier.TableName, StringComparison.OrdinalIgnoreCase) ? table : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([table]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier tableId,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    internal sealed class EmptyConsentRepository : IConsentRepository
    {
        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);

        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) => Task.FromResult(consent);
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => Task.FromResult<Consent?>(null);
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) =>
            Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage([], null));
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    internal sealed class AllowAllConsentResolutionService : IConsentResolutionService
    {
        public TableAccessDecision ResolveAccess(
            Sid userSid,
            IReadOnlySet<Sid> subjectGroupSids,
            IReadOnlySet<string> userRoles,
            TableIdentifier table,
            IReadOnlyList<Consent> activeConsents,
            DatabaseDialect dialect = DatabaseDialect.SqlServer,
            IReadOnlySet<Sid>? allUserSids = null,
            IReadOnlySet<string>? callerScopes = null) =>
            TableAccessDecision.Allowed(
                table,
                new Dictionary<string, ColumnAccessLevel>(),
                null,
                hasUnconstrainedColumnAllow: true);
    }

    internal sealed class NoOpDbSessionContextInitializer : IDbSessionContextInitializer
    {
        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, DatabaseDialect dialect, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);

        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, string? provider, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);

        public Task InitializeSessionAsync(DbConnection connection, DbTransaction? tx, DatabaseDialect dialect, string? userSid = null, string? purpose = null, CancellationToken ct = default) =>
            Task.CompletedTask;
    }
}
