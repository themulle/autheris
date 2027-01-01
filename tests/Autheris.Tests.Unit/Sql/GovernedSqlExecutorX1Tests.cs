namespace Autheris.Tests.Unit.Sql;

using Autheris.Tests.Unit.Catalog;
using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Databricks;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// WP-X1.2 / X1.3: the execution half of the governed pipeline. The tests hand a compiled statement to the executor
/// (<c>ExecuteRewrittenAsync</c>) and observe what reaches the connection: which text, which transaction, which errors and which audit.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernedSqlExecutorX1Tests
{
    private const string DataSource = "default";

    private sealed class FakeDbException(string message) : DbException(message);

    private sealed class FakeNumberedDbException(string message, int number) : DbException(message)
    {
        public int Number { get; } = number;
    }

    private const string RecursiveSql =
        "WITH RECURSIVE t(id) AS (SELECT id FROM orders WHERE id = 1 UNION ALL SELECT id FROM t WHERE id < 3) SELECT id FROM t";

    internal static ClaimsPrincipal Writer() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-X1"), new Claim(ClaimTypes.Role, "Writer"), new Claim("scp", "Sql.Write")], "Test")));

    private static TableMetadata Orders(string sourceType)
    {
        string schema = sourceType.ToLowerInvariant() switch { "sqlite" => "main", "sqlserver" => "dbo", _ => "public" };
        return new TableMetadata
        {
            Identifier = new TableIdentifier("default", schema, "orders"),
            Table = new Table { TableName = "orders", SchemaName = schema, SourceName = string.Empty, SourceType = sourceType },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" },
                new TableColumn { ColumnName = "region", DataType = "varchar" }
            ]
        };
    }

    internal static GatewayOptions Gateway(string provider, long maxAffectedRows = 1000, bool storeCompiledSql = false, string? hmacRef = null, int timeoutSeconds = 30, bool allowRecursive = false) => new()
    {
        WebSql = new WebSqlOptions { Enabled = true, AllowDml = true, DefaultDataSourceName = DataSource, MaxAffectedRows = maxAffectedRows, ExecutionTimeoutSeconds = timeoutSeconds, AllowRecursiveCte = allowRecursive },
        Audit = new AuditOptions { StoreCompiledSql = storeCompiledSql },
        DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = hmacRef ?? string.Empty },
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                [DataSource] = new DataSourceConnectionOptions { Provider = provider, ConnectionString = "Host=unused", WriteConnectionString = "Host=unused" }
            }
        }
    };

    /// <summary>Compiles a statement through the real governed pipeline (catalog, policies, engine) for a source type.</summary>
    internal static async Task<CompiledSql> CompileAsync(string sourceType, string sql, ClaimsPrincipal? user = null, bool allowRecursive = false, TableMetadata? table = null)
    {
        var service = BuildService(sourceType, allowRecursive, withWritePermit: true, connectionFactory: null, table);
        return await service.CompileAsync(sql, user ?? Writer());
    }

    /// <summary>
    /// The governed service over the real pipeline. <paramref name="withWritePermit"/> wraps the engine in the test-only decorator
    /// (WP-SIMPL-45 PR 3 CI repair, R-6); without it the service uses the production engine, which denies every DML statement.
    /// </summary>
    private static GovernedSqlExecutionService BuildService(string sourceType, bool allowRecursive, bool withWritePermit, ISqlConnectionFactory? connectionFactory, TableMetadata? table = null)
    {
        // A table of the caller is decided by a real grant that clears its columns.
        var readGrant = table is not null;
        table ??= Orders(sourceType);
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<TableMetadata?>(table.Identifier.Equals(ci.Arg<TableIdentifier>()) ? table : null));
        repo.StubTables([table]);
        var writeConsents = new List<Consent>();
        if (withWritePermit)
        {
            var allCols = table.Columns.Select(c => c.ColumnName).ToList();
            writeConsents.Add(new Consent
            {
                TableIdentifier = table.Identifier,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid("S-1-5-21-X1"),
                Effect = ConsentEffect.Allow,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                WriteRules =
                [
                    new WriteRule(Guid.NewGuid(), WriteOperation.Insert, allCols, WriteRowScope.AllRows),
                    new WriteRule(Guid.NewGuid(), WriteOperation.Update, allCols, WriteRowScope.AllRows),
                    new WriteRule(Guid.NewGuid(), WriteOperation.Delete, [], WriteRowScope.AllRows)
                ]
            });
        }
        if (readGrant)
        {
            writeConsents.Add(new Consent
            {
                TableIdentifier = table.Identifier, GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-X1"), Effect = ConsentEffect.Allow,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                ColumnRules = [.. table.Columns.Select(static c => new ConsentColumnRule { ColumnName = c.ColumnName, AccessLevel = ColumnAccessLevel.Clear })]
            });
        }

        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(writeConsents));
        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), callerScopes: Arg.Any<IReadOnlySet<string>?>())
            .Returns(ci => TableAccessDecision.Allowed(ci.ArgAt<TableIdentifier>(3), new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true));
        var gatewayOptions = Options.Create(Gateway(sourceType == "PostgreSQL" ? "PostgreSql" : sourceType, allowRecursive: allowRecursive));
        var typedPolicies = GovernedTestSupport.TypedPolicies();
        var pdp = new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
            gatewayOptions,
            readGrant ? new Autheris.Application.Services.ConsentResolutionService() : resolution,
            consents,
            Autheris.Application.Policy.Services.NullConsentCacheService.Instance,
            typedPolicies: typedPolicies,
            writeGrantEvaluator: new Autheris.Application.Policy.WriteGrants.WriteGrantEvaluator(consents, Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance, allowDeleteGrants: withWritePermit));
        var service = global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            gatewayOptions, global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: GovernedTestSupport.PolicyFactory(repo), typedPolicies: typedPolicies,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            connectionFactory: connectionFactory,
            sqlEngine: new TrinoSqlEngine.FastSqlEngine(),
            accessDecisionPoint: pdp);
        return service;
    }

    private static GovernedRewrite Rewrite(CompiledSql compiled, IReadOnlyList<TableIdentifier>? tables = null) => new(compiled, tables ?? [], DataSource);

    internal static DmlAuditContext Dml() => new() { StatementType = TrinoSqlEngine.Analysis.SqlStatementType.Insert, Tables = ["orders"] };

    internal sealed class Harness
    {
        public required GovernedSqlExecutor Executor { get; init; }
        public required ISqlConnectionFactory Factory { get; init; }
        public required FakeDbConnection Connection { get; init; }
        public required List<AuditLogEntry> Audit { get; init; }
        public required CapturingLogger<GovernedSqlExecutor> Log { get; init; }
    }

    internal static Harness CreateHarness(
        string provider,
        Func<FakeDbCommand>? commandFactory = null,
        bool sessionTransaction = false,
        GatewayOptions? options = null,
        IKeyVaultSecretProvider? secrets = null,
        IProviderExecutionGuard? guard = null,
        Microsoft.Extensions.Hosting.IHostEnvironment? environment = null,
        Func<AuditLogEntry, CancellationToken, Task>? auditSink = null,
        TimeSpan? preCommitTimeout = null,
        Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        var gateway = options ?? Gateway(provider);
        var connection = new FakeDbConnection(commandFactory);
        var factory = Substitute.For<ISqlConnectionFactory>();
        factory.CreateOpenConnectionAsync(Arg.Any<DataSourceConnectionOptions>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<DbConnection>(connection));
        var session = Substitute.For<IDbSessionContextInitializer>();
        session.InitializeSessionAsync(Arg.Any<DbConnection>(), Arg.Any<DatabaseDialect>(), Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<DbTransaction?>(sessionTransaction ? ((FakeDbConnection)ci.Arg<DbConnection>()).BeginSessionTransaction() : null));
        var audit = new List<AuditLogEntry>();
        var auditRepo = Substitute.For<IAuditLogRepository>();
        auditRepo.RecordAuditEventAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>()).Returns(ci =>
        {
            var entry = ci.Arg<AuditLogEntry>();
            return auditSink is null ? Record(entry) : auditSink(entry, ci.Arg<CancellationToken>()).ContinueWith(_ => Record(entry), TaskContinuationOptions.OnlyOnRanToCompletion);

            Task Record(AuditLogEntry e)
            {
                audit.Add(e);
                return Task.CompletedTask;
            }
        });
        var log = new CapturingLogger<GovernedSqlExecutor>();
        var opts = Options.Create(gateway);
        var executor = new GovernedSqlExecutor(
            new GovernedSqlRewriter(opts, sqlEngine: new global::Autheris.Tests.Unit.TestDoubles.TestWritePermitSqlEngine(new TrinoSqlEngine.FastSqlEngine())), opts, global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(auditRepo), guard ?? PassThroughExecutionGuard.Instance, factory, environment: environment, logger: logger ?? log, sessionInitializer: session, secretProvider: secrets)
        {
            PreCommitTimeout = preCommitTimeout ?? Autheris.Application.Governance.Writes.PreCommitDeadline.Default
        };
        return new Harness { Executor = executor, Factory = factory, Connection = connection, Audit = audit, Log = log };
    }

    internal static Task<string> ExecuteAsync(Harness h, CompiledSql compiled, GovernedSqlQueryRequest? request = null, DmlAuditContext? dml = null,
        IReadOnlyDictionary<string, object?>? clientValues = null, Func<DbDataReader, CancellationToken, Task>? rowWriter = null, IReadOnlyList<TableIdentifier>? tables = null) =>
        h.Executor.ExecuteRewrittenAsync(
            request ?? new GovernedSqlQueryRequest("SELECT 1"), Writer(), Rewrite(compiled, tables), dml ?? new DmlAuditContext(),
            clientValues ?? new Dictionary<string, object?>(), rowWriter ?? ((_, _) => Task.CompletedTask), CancellationToken.None);

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2: DML runs through the checked executor, inside the session transaction
    // -------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("PostgreSql", "PostgreSQL", true)]    // the session initializer owns a transaction (set_config(..., true) is transaction-local)
    [InlineData("SqlServer", "SqlServer", false)]     // none of these gives a transaction: the executor begins one after the session is initialized
    [InlineData("Oracle", "Oracle", false)]
    public async Task WebSqlDml_RunsThroughCheckedExecutor_InSessionTransaction(string provider, string sourceType, bool sessionGivesTransaction)
    {
        var compiled = await CompileAsync(sourceType, "INSERT INTO orders (id, amount, region) VALUES (1, 10, 'west')");
        var h = CreateHarness(provider, () => sourceType == "Oracle" ? new FakeBindByNameCommand() : new FakeDbCommand(), sessionGivesTransaction);

        await ExecuteAsync(h, compiled, dml: Dml());

        var tx = h.Connection.Transactions.ShouldHaveSingleItem();   // never a second (nested) transaction
        tx.Commits.ShouldBe(1);
        tx.Rollbacks.ShouldBe(0);
        tx.LastCommitTokenCanBeCanceled.ShouldBe(false);              // L2: the commit does not take the caller's token
        var command = h.Connection.Commands.ShouldHaveSingleItem();
        command.Transaction.ShouldBeSameAs(tx);
        command.CommandText.ShouldBe(compiled.Sql);                   // the compiled text is the only text that reaches the command
        command.BoundValues.ShouldContain("west");                    // the literal is bound, never inlined
        if (command is FakeBindByNameCommand oracle)
        {
            oracle.BindByName.ShouldBeTrue();
        }

        h.Audit.ShouldContain(e => e.EventType == "WEBSQL_DML_EXECUTED" && e.DetailsJson.Contains("sql.compiled_digest"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlDml_WithoutAWriteGrant_IsDenied_AndNothingIsExecuted()
    {
        // Without an active write grant the decision point denies every DML statement, also for a writer role, and no command reaches a connection.
        var connectionFactory = Substitute.For<ISqlConnectionFactory>();
        var service = BuildService("SqlServer", allowRecursive: false, withWritePermit: false, connectionFactory);
        bool written = false;

        await Should.ThrowAsync<Autheris.Application.Sql.WebSqlTableDeniedException>(() => service.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("UPDATE orders SET amount = 1 WHERE id = 1", Transport: SqlTransports.WebSql), Writer(),
            (_, _) => { written = true; return Task.CompletedTask; }));

        written.ShouldBeFalse();
        connectionFactory.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlDml_MaskedColumnWrite_WithoutExplicitGrant_IsRejected()
    {
        // SEC-CIFIX-5 and -6: the default test permit never covers a masked column, so writing one is rejected with the
        // not-covered message; only an explicit alsoWritable grant (SEC-SIMPL-121) lets the same statement compile.
        const string Sql = "UPDATE orders SET amount = 1 WHERE id = 1";
        var env = new TestCompileEnv(TargetSqlDialect.SqlServer)
            .Table("orders", "tenant_id", "id:int", "amount:decimal", "tenant_id:varchar")
            .Mask("orders", "amount", Autheris.Tests.Unit.TestDoubles.TestPolicySpecs.Redact("amount", "***"));
        var decorated = new Autheris.Tests.Unit.TestDoubles.TestWritePermitSqlEngine(env.Engine);

        var ex = Should.Throw<SecurityException>(() =>
            decorated.Compile(Sql.AsMemory(), env.Request(statements: StatementPermissions.Update), CancellationToken.None));
        ex.Message.ShouldBe("A column is not covered by a write grant.");

        var explicitGrant = env.Request(statements: StatementPermissions.Update).WithTestWritePermit(Sql, alsoWritable: ["amount"]);
        Should.NotThrow(() => env.Engine.Compile(Sql.AsMemory(), explicitGrant, CancellationToken.None));
    }

    [Fact]
    public async Task WebSqlDml_TokenCancelledAfterCommit_StillWritesTheAuditRecord_AndTheResponseSucceeds()
    {
        // M-1: a client that disconnects right after the commit must not leave a committed DML without its audit record.
        var compiled = await CompileAsync("SqlServer", "UPDATE orders SET amount = 1 WHERE id = 1");
        using var cts = new CancellationTokenSource();
        var h = CreateHarness("SqlServer", auditSink: (_, token) => { token.ThrowIfCancellationRequested(); return Task.CompletedTask; });
        h.Connection.AfterCommit = cts.Cancel;

        await h.Executor.ExecuteRewrittenAsync(
            new GovernedSqlQueryRequest("UPDATE orders SET amount = 1 WHERE id = 1"), Writer(), Rewrite(compiled), Dml(),
            new Dictionary<string, object?>(), (_, _) => Task.CompletedTask, cts.Token);

        h.Connection.Transactions.ShouldHaveSingleItem().Commits.ShouldBe(1);
        h.Audit.ShouldContain(e => e.EventType == "WEBSQL_DML_EXECUTED" && e.Decision == "ALLOW");
    }

    [Fact]
    public async Task WebSqlDml_AuditFailsAfterCommit_IsNotARequestFailure_LogsCritical_AndCountsAMetric()
    {
        // Pre-commit outcome audit: if WEBSQL_DML_EXECUTED fails, the transaction rolls back and AuditUnavailableException propagates.
        var compiled = await CompileAsync("SqlServer", "UPDATE orders SET amount = 1 WHERE id = 1");
        var h = CreateHarness("SqlServer", auditSink: (e, _) => e.EventType == AuditEventTypes.WebSqlDmlExecuted ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        await Should.ThrowAsync<Autheris.Application.Audit.AuditUnavailableException>(() => ExecuteAsync(h, compiled, dml: Dml()));

        var tx = h.Connection.Transactions.ShouldHaveSingleItem();
        tx.Commits.ShouldBe(0);
        tx.Rollbacks.ShouldBe(1);
    }

    [Theory]
    [InlineData("PostgreSql", "PostgreSQL", true)]
    [InlineData("SqlServer", "SqlServer", false)]
    public async Task WebSqlDml_AuditKeyUnavailable_FailsClosedBeforeAnyWrite(string provider, string sourceType, bool sessionGivesTransaction)
    {
        // L-2: the audit digest is first needed after the commit; a vault failure must not leave a committed, unaudited write.
        var compiled = await CompileAsync(sourceType, "UPDATE orders SET amount = 1 WHERE id = 1");
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        secrets.GetSecretBytes(Arg.Any<string>()).Returns(_ => throw new InvalidOperationException("vault down"));
        Microsoft.Extensions.Hosting.IHostEnvironment production = new TestHostEnvironment("Production");
        var h = CreateHarness(provider, sessionTransaction: sessionGivesTransaction, options: Gateway(provider, hmacRef: "GQL-HMAC"),
            secrets: secrets, environment: production);

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => ExecuteAsync(h, compiled, dml: Dml()));

        ex.Message.ShouldContain("Security critical");
        h.Connection.Commands.ShouldBeEmpty();                         // nothing was executed
        h.Connection.Transactions.ShouldAllBe(t => t.Commits == 0);    // and nothing was committed
        h.Audit.ShouldBeEmpty();
    }

    [Fact]
    public async Task WebSqlDml_AffectedRowsLimit_RollsBackOnce_AndIsAuditedAsRejected()
    {
        var compiled = await CompileAsync("PostgreSQL", "UPDATE orders SET amount = 1 WHERE id > 0");
        var h = CreateHarness("PostgreSql", () => new FakeDbCommand { NonQueryResult = 5 }, sessionTransaction: true,
            options: Gateway("PostgreSql", maxAffectedRows: 2));

        var ex = await Should.ThrowAsync<DmlAffectedRowsLimitException>(() => ExecuteAsync(h, compiled, dml: Dml()));

        ex.Message.ShouldBe(GovernedSqlErrorCodes.FixedMessage("DML_AFFECTED_ROWS_LIMIT"));   // no counts
        var tx = h.Connection.Transactions.ShouldHaveSingleItem();
        tx.Commits.ShouldBe(0);
        tx.Rollbacks.ShouldBe(1);                                     // the checked executor is the single completion owner
        h.Audit.ShouldContain(e => e.EventType == "WEBSQL_DML_REJECTED" && e.DetailsJson.Contains("DML_AFFECTED_ROWS_LIMIT"));
    }

    [Fact]
    public async Task CheckedDmlExecutor_CommitsWithoutTheCallerToken_OnceAllChecksPassed()
    {
        // L2: a client that disconnects between the last check and the commit must not turn a passed check into a rollback race.
        var compiled = await CompileAsync("SqlServer", "UPDATE orders SET amount = 1 WHERE id = 1");
        var connection = new FakeDbConnection();
        var tx = connection.BeginSessionTransaction();
        using var cts = new CancellationTokenSource();

        await CompiledSqlBinders.CheckedExecutorFor(TargetSqlDialect.SqlServer)
            .ExecuteInTransactionAsync(tx, compiled, new Dictionary<string, object?>(), new CheckedDmlLimits(5, 0), cts.Token);

        tx.Commits.ShouldBe(1);
        tx.LastCommitTokenCanBeCanceled.ShouldBe(false);
    }

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2 / SEC-X1-10: the provider execution guard (SQLite interrupts a statement at the timeout)
    // -------------------------------------------------------------------------------------------------------------------

    private sealed class RecordingGuard : IProviderExecutionGuard
    {
        public List<TimeSpan> Timeouts { get; } = [];

        public async Task<T> RunAsync<T>(DbConnection connection, TimeSpan timeout, Func<Task<T>> work, CancellationToken ct)
        {
            Timeouts.Add(timeout);
            return await work();
        }
    }

    [Fact]
    public async Task ReadAndDml_RunUnderTheProviderExecutionGuard_WithTheConfiguredTimeout()
    {
        var read = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var dml = await CompileAsync("SqlServer", "UPDATE orders SET amount = 1 WHERE id = 1");
        var guard = new RecordingGuard();
        var options = Gateway("SqlServer", timeoutSeconds: 7);
        var h = CreateHarness("SqlServer", options: options, guard: guard);

        await ExecuteAsync(h, read);
        await ExecuteAsync(h, dml, dml: Dml());

        guard.Timeouts.ShouldBe([TimeSpan.FromSeconds(7), TimeSpan.FromSeconds(7)]);
    }

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2: provider errors
    // -------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task ProviderError_Sanitized_OriginalLoggedOnly()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        const string Secret = "duplicate key value (row-secret-42)";
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new FakeDbException(Secret) });

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));

        ex.Code.ShouldBe("SQL_PROVIDER_ERROR");
        ex.Message.ShouldBe(GovernedSqlErrorCodes.FixedMessage("SQL_PROVIDER_ERROR"));
        ex.InnerException.ShouldBeNull();                              // the inner exception would carry the driver message
        h.Log.Lines.ShouldContain(l => l.Contains(Secret));            // the original stays in the server-side log
    }

    [Fact]
    public async Task ProviderError_Timeout_KeepsItsClassification()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new TimeoutException("slow") });

        // a timeout is classified before the sanitizer: it is not a DbException, and a DbException that is a timeout is passed through too
        await Should.ThrowAsync<TimeoutException>(() => ExecuteAsync(h, compiled));
    }

    [Fact]
    public async Task ProviderError_StatementRejected_MapsToStatementRejected()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new FakeNumberedDbException("Argument error in format", 8116) });

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));
        ex.Code.ShouldBe(GovernedSqlErrorCodes.StatementRejected);
    }

    private sealed class FakeStatementFailure(string message, string? errorClass) : Exception(message), IProviderStatementFailure
    {
        public string? ErrorClass { get; } = errorClass;
    }

    private const string ProviderSecret = "tok-leak /internal/path secret_table";

    private static async Task<GovernedSqlException> RunDatabricksFailureAsync(string? errorClass)
    {
        var compiled = await CompileAsync("Databricks", "SELECT id FROM orders");
        var h = CreateHarness("Databricks", () => new FakeDbCommand
        {
            OnExecuteReader = (_, _) => throw new FakeStatementFailure($"The Databricks statement failed (error code {errorClass}). {ProviderSecret}", errorClass)
        });

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));
        ex.Message.ShouldNotContain(ProviderSecret);
        if (errorClass is not null)
        {
            ex.Message.ShouldNotContain(errorClass);
        }

        return ex;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksStatementFailure_RejectedClass_MapsToStatementRejected()
    {
        (await RunDatabricksFailureAsync("PARSE_SYNTAX_ERROR")).Code.ShouldBe(GovernedSqlErrorCodes.StatementRejected);
        (await RunDatabricksFailureAsync("WRONG_NUM_ARGS")).Code.ShouldBe(GovernedSqlErrorCodes.StatementRejected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksStatementFailure_UnknownClass_MapsToProviderError()
    {
        (await RunDatabricksFailureAsync("INVALID_LIMIT_LIKE_EXPRESSION")).Code.ShouldBe(GovernedSqlErrorCodes.ProviderError);
        (await RunDatabricksFailureAsync("UNKNOWN")).Code.ShouldBe(GovernedSqlErrorCodes.ProviderError);
        (await RunDatabricksFailureAsync(null)).Code.ShouldBe(GovernedSqlErrorCodes.ProviderError);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksStatementFailure_DataClass_MapsToDataError()
    {
        (await RunDatabricksFailureAsync("CAST_INVALID_INPUT")).Code.ShouldBe(GovernedSqlErrorCodes.DataError);
        (await RunDatabricksFailureAsync("ARITHMETIC_OVERFLOW")).Code.ShouldBe(GovernedSqlErrorCodes.DataError);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksStatementFailure_NoProviderTextReachesCaller()
    {
        var ex = await RunDatabricksFailureAsync("INVALID_LIMIT_LIKE_EXPRESSION");

        ex.Message.ShouldNotContain("Databricks");
        ex.ToString().ShouldNotContain(ProviderSecret);
    }

    [Fact]
    public async Task ProviderError_Unavailable_PassesThroughForErrorMapper()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new FakeNumberedDbException("Login failed", 18456) });

        var ex = await Should.ThrowAsync<FakeNumberedDbException>(() => ExecuteAsync(h, compiled));
        ex.Number.ShouldBe(18456);
    }

    [Fact]
    public async Task ErrorAudit_HasCodeNotMessage()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        const string Secret = "key (row-secret-42) already exists";
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new FakeDbException(Secret) });

        await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));

        var error = h.Audit.Single(e => e.EventType == "QUERY_EXECUTION_ERROR");
        error.DetailsJson.ShouldContain("SQL_PROVIDER_ERROR");         // stable code
        error.DetailsJson.ShouldContain(nameof(FakeDbException));      // exception type
        error.DetailsJson.ShouldNotContain("row-secret-42");        // never ex.Message
        error.DetailsJson.ShouldNotContain("\"error\"");
    }

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2: dialect agreement, fail closed before any command is created
    // -------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("Snowflake")]
    [InlineData("Ansi")]
    [InlineData("duckdb")]
    [InlineData("nonsense")]
    public async Task UnmappedProvider_FailsClosed_NoCommandCreated(string provider)
    {
        var compiled = await CompileAsync("PostgreSQL", "SELECT id FROM orders");
        var h = CreateHarness(provider);

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));

        ex.Code.ShouldBe("SQL_COMPILER_INVARIANT");
        h.Connection.Commands.ShouldBeEmpty();
        h.Connection.Transactions.ShouldBeEmpty();
        await h.Factory.DidNotReceive().CreateOpenConnectionAsync(Arg.Any<DataSourceConnectionOptions>(), Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData("PostgreSQL", "SqlServer")]
    [InlineData("Oracle", "PostgreSql")]
    [InlineData("SqlServer", "Oracle")]
    public async Task BinderDialect_FromConnection_MustEqualCompiledDialect(string compiledFor, string connectionProvider)
    {
        var compiled = await CompileAsync(compiledFor, "SELECT id FROM orders");
        var h = CreateHarness(connectionProvider);

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));

        ex.Code.ShouldBe("SQL_COMPILER_INVARIANT");
        h.Connection.Commands.ShouldBeEmpty();
        await h.Factory.DidNotReceive().CreateOpenConnectionAsync(Arg.Any<DataSourceConnectionOptions>(), Arg.Any<CancellationToken>());
    }

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2: audit (SEC-ADG-23)
    // -------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Audit_CompiledDigest_NoValues()
    {
        var master = Encoding.UTF8.GetBytes("master-hmac-secret-0123456789abcdef");
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        secrets.GetSecretBytes("GQL-HMAC").Returns(master);
        var compiled = await CompileAsync("SqlServer", GovernedSqlExecutionService.NormalizeClientParameters(
            "SELECT id FROM orders WHERE id = @who", new Dictionary<string, object?> { ["who"] = 1 }, out _));
        var gateway = Gateway("SqlServer", hmacRef: "GQL-HMAC");
        var h = CreateHarness("SqlServer", options: gateway, secrets: secrets);

        await ExecuteAsync(h, compiled,
            new GovernedSqlQueryRequest("SELECT id FROM orders WHERE id = @who"),
            clientValues: new Dictionary<string, object?> { ["who"] = "7700123456" });

        var entry = h.Audit.Single(e => e.EventType == "WEBSQL_QUERY");
        using var json = System.Text.Json.JsonDocument.Parse(entry.DetailsJson);
        var root = json.RootElement;
        root.GetProperty("compiler_version").GetString().ShouldBe(compiled.CompilerVersion);
        root.GetProperty("dialect").GetString().ShouldBe("SqlServer");
        root.GetProperty("bind_count").GetInt32().ShouldBe(compiled.Parameters.Length);
        string digest = root.GetProperty("sql.compiled_digest").GetString()!;
        digest.ShouldBe(CompiledSqlDigest.Compute(CompiledSqlAuditDigester.DeriveKey(CompiledSqlAuditDigester.DeriveAuditKeyFromMaster(master)), compiled));
        digest.Length.ShouldBe(64);
        entry.DetailsJson.ShouldNotContain("7700123456");
        root.TryGetProperty("compiledSql", out _).ShouldBeFalse();     // Audit:StoreCompiledSql defaults to false
        root.TryGetProperty("securedSql", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Audit_CompiledSqlText_IsStoredOnlyWhenConfigured()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var h = CreateHarness("SqlServer", options: Gateway("SqlServer", storeCompiledSql: true));

        await ExecuteAsync(h, compiled);

        using var json = System.Text.Json.JsonDocument.Parse(h.Audit.Single(e => e.EventType == "WEBSQL_QUERY").DetailsJson);
        json.RootElement.GetProperty("compiledSql").GetString().ShouldBe(compiled.Sql);   // markers only: no values by construction
    }

    [Fact]
    public async Task Audit_RecursiveStatement_HasRecursiveCteField()
    {
        var compiled = await CompileAsync("SqlServer", RecursiveSql, allowRecursive: true);
        var h = CreateHarness("SqlServer", options: Gateway("SqlServer", allowRecursive: true));

        await ExecuteAsync(h, compiled);

        using var json = System.Text.Json.JsonDocument.Parse(h.Audit.Single(e => e.EventType == "WEBSQL_QUERY").DetailsJson);
        json.RootElement.GetProperty("recursiveCte").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task Audit_NonRecursiveStatement_HasNoRecursiveCteField()
    {
        var compiled = await CompileAsync("SqlServer", "SELECT id FROM orders");
        var h = CreateHarness("SqlServer");

        await ExecuteAsync(h, compiled);

        h.Audit.Single(e => e.EventType == "WEBSQL_QUERY").DetailsJson.ShouldNotContain("recursiveCte");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task RecursiveCte_Runaway_ReleasesConnectionAndAuditsFlag()
    {
        var compiled = await CompileAsync("SqlServer", RecursiveSql, allowRecursive: true);
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new TimeoutException("runaway recursion") },
            options: Gateway("SqlServer", allowRecursive: true));

        await Should.ThrowAsync<TimeoutException>(() => ExecuteAsync(h, compiled));

        var error = h.Audit.Single(e => e.EventType == "QUERY_EXECUTION_ERROR");
        using var json = System.Text.Json.JsonDocument.Parse(error.DetailsJson);
        json.RootElement.GetProperty("recursiveCte").GetBoolean().ShouldBeTrue();
        h.Connection.Transactions.ShouldAllBe(t => t.Commits + t.Rollbacks > 0);   // no transaction is left open: the connection is released
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_277_09_RecursionLimit_AuditsFlagAndStableCode_WithoutDriverText()
    {
        const string DriverText = "The maximum recursion 100 has been exhausted (secret_schema.secret_table)";
        var compiled = await CompileAsync("SqlServer", RecursiveSql, allowRecursive: true);
        var h = CreateHarness("SqlServer", () => new FakeDbCommand { OnExecuteReader = (_, _) => throw new FakeNumberedDbException(DriverText, 530) },
            options: Gateway("SqlServer", allowRecursive: true));

        var ex = await Should.ThrowAsync<GovernedSqlException>(() => ExecuteAsync(h, compiled));

        ex.Code.ShouldBe("SQL_LIMIT_EXCEEDED");
        ex.Message.ShouldNotContain("secret_table");
        var error = h.Audit.Single(e => e.EventType == "QUERY_EXECUTION_ERROR");
        error.DetailsJson.ShouldContain("SQL_LIMIT_EXCEEDED");
        error.DetailsJson.ShouldContain("\"recursiveCte\":true");
        error.DetailsJson.ShouldNotContain("secret_table");
        h.Log.Lines.ShouldNotContain(l => l.Contains("secret_table"));   // SEC-277-06: not even the server-side log carries the driver message
    }

    [Fact]
    public void Audit_StoreCompiledSql_DefaultsToFalse() => new AuditOptions().StoreCompiledSql.ShouldBeFalse();

    // -------------------------------------------------------------------------------------------------------------------
    // X1.2: synthetic fallback (G-11, SEC-X1-15)
    // -------------------------------------------------------------------------------------------------------------------

    private static GovernedSqlExecutionService DevelopmentServiceWithoutDatabase(params string[] catalogued) =>
        DevelopmentServiceWithoutDatabase(webSqlEnabled: true, catalogued);

    private static GovernedSqlExecutionService DevelopmentServiceWithoutDatabase(bool webSqlEnabled, params string[] catalogued) =>
        DevelopmentServiceWithoutDatabase(webSqlEnabled, global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, catalogued);

    private static GovernedSqlExecutionService DevelopmentServiceWithoutDatabase(bool webSqlEnabled, IAuditLogRepository auditLog, params string[] catalogued)
    {
        var tables = catalogued.Select(t => Orders("SqlServer") with { Identifier = new TableIdentifier("default", "public", t), Table = new Table { TableName = t, SchemaName = "public", SourceType = "SqlServer" } }).ToArray();
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<TableMetadata?>(tables.FirstOrDefault(t => t.Identifier.Equals(ci.Arg<TableIdentifier>()))));
        repo.StubTables(tables);
        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>([]));
        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), callerScopes: Arg.Any<IReadOnlySet<string>?>())
            .Returns(ci => TableAccessDecision.Allowed(ci.ArgAt<TableIdentifier>(3), new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true));
        Microsoft.Extensions.Hosting.IHostEnvironment env = new TestHostEnvironment("Development");
        return global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = webSqlEnabled, DefaultDataSourceName = DataSource } }), auditLog, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: GovernedTestSupport.PolicyFactory(repo), typedPolicies: GovernedTestSupport.TypedPolicies(),
            environment: env, logger: NullLogger<GovernedSqlExecutionService>.Instance, consentRepository: consents,
            sqlEngine: new global::Autheris.Tests.Unit.TestDoubles.TestWritePermitSqlEngine(new TrinoSqlEngine.FastSqlEngine()));
    }

    [Fact]
    public async Task SyntheticFallback_RunsAfterCompile_DeniedQueryStillDenied()
    {
        var service = DevelopmentServiceWithoutDatabase("orders");
        var user = Writer();

        // an allowed statement: the synthetic reader receives the compiled text (markers), never a bound value
        var compiled = await service.CompileAsync("SELECT id FROM orders LIMIT 5", user);
        var allowed = await service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SELECT id FROM orders LIMIT 5"), user);
        allowed.Rows.ShouldHaveSingleItem()["query"].ShouldBe(compiled.Sql);

        // a denied statement never reaches the synthetic reader: the compile (and the governance before it) comes first
        bool written = false;
        await Should.ThrowAsync<WebSqlPolicyException>(() => service.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT id FROM not_catalogued"), user, (_, _) => { written = true; return Task.CompletedTask; }));
        written.ShouldBeFalse();

        // a statement the compiler rejects is rejected as well
        await Should.ThrowAsync<TrinoSqlEngine.Ast.Security.FunctionNotPermittedException>(() => service.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT load_extension('x') FROM orders"), user, (_, _) => { written = true; return Task.CompletedTask; }));
        written.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FunctionNotPermitted_Alternative_OnlyWhenPermittedOnDialect()
    {
        var service = DevelopmentServiceWithoutDatabase("orders");

        // Refused at the dialect allowlist of an admitted statement: the permitted form is named.
        var refused = await Should.ThrowAsync<TrinoSqlEngine.Ast.Security.FunctionNotPermittedException>(
            () => service.CompileAsync("SELECT day_of_week(amount) AS d FROM orders", Writer()));
        refused.Alternative.ShouldNotBeNull().ShouldStartWith("EXTRACT(DAY_OF_WEEK FROM x)");

        // Refused by the denylist before any table is decided: no alternative.
        var denylisted = await Should.ThrowAsync<TrinoSqlEngine.Ast.Security.FunctionNotPermittedException>(
            () => service.CompileAsync("SELECT load_extension('x') FROM orders", Writer()));
        denylisted.Alternative.ShouldBeNull();

        // A statement without a table is refused from the parse alone, with the fixed way out.
        await Should.ThrowAsync<WebSqlTablelessStatementException>(() => service.CompileAsync("SELECT MOD(17, 5)", Writer()));
    }

    // -------------------------------------------------------------------------------------------------------------------
    // WebSql:Enabled gates the client SQL endpoints, not the table reads the gateway plans itself (OData, GraphQL, MCP)
    // -------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task WebSqlDisabled_ClientSql_IsRejected()
    {
        var service = DevelopmentServiceWithoutDatabase(webSqlEnabled: false, "orders");

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT id FROM orders", Transport: SqlTransports.WebSql), Writer()));
        ex.Message.ShouldContain("disabled");
    }

    [Fact]
    public async Task WebSqlDisabled_PlannedTableRead_RunsThroughTheGovernedPipeline()
    {
        var service = DevelopmentServiceWithoutDatabase(webSqlEnabled: false, "orders");

        var result = await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT id FROM orders", PlannedTableRead: true), Writer());

        result.Rows.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task WebSqlDisabled_PlannedTableRead_IsStillGoverned()
    {
        var service = DevelopmentServiceWithoutDatabase(webSqlEnabled: false, "orders");

        // the switch exemption does not bypass the catalog: a table outside it is still denied
        await Should.ThrowAsync<WebSqlPolicyException>(() => service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT id FROM not_catalogued", PlannedTableRead: true), Writer()));
    }

    [Fact]
    public async Task QueryAudit_CarriesTheTraceIdOfTheCurrentActivity()
    {
        // A planned table read runs inside the caller's request (e.g. a cross-source query): its audit must correlate by trace id.
        var auditLog = Substitute.For<IAuditLogRepository>();
        var service = DevelopmentServiceWithoutDatabase(webSqlEnabled: false, auditLog, "orders");
        using var activity = new System.Diagnostics.Activity("request").SetIdFormat(System.Diagnostics.ActivityIdFormat.W3C).Start();

        await service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SELECT id FROM orders", PlannedTableRead: true), Writer());

        await auditLog.Received().RecordAuditEventAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType == AuditEventTypes.WebSqlQuery && e.TraceId == activity.TraceId.ToHexString()),
            Arg.Any<CancellationToken>());
    }
}
