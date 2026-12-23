namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;

/// <summary>Records every formatted log message and exception text, to prove that no list value reaches a log (SEC-128-07).</summary>
internal sealed class ListCapturingLogger<T> : ILogger<T>
{
    public List<string> Entries { get; } = [];

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        Entries.Add(formatter(state, exception) + (exception is null ? string.Empty : " | " + exception));
}

/// <summary>
/// The governed pipeline against an in-memory SQLite database (orders: id, status, amount, tenant_id; tenant_a ids 1-5, tenant_b ids 6-7)
/// or against a recording connection, for the client list tests of REQ-SQL-128.
/// </summary>
internal sealed class ClientListFixture : IAsyncDisposable
{
    public const string TenantA = "tenant_a";
    public const string TenantB = "tenant_b";
    public const string WriterRole = "WebSqlWriter";

    private ClientListFixture(string connectionString, GovernedSqlExecutionService service, List<AuditLogEntry> entries)
    {
        _entries = entries;
        ConnectionString = connectionString;
        Service = service;
    }

    public string ConnectionString { get; }

    public GovernedSqlExecutionService Service { get; }

    public static Task<ClientListFixture> CreateAsync(
        int? maxListValues = null,
        int? maxLists = null,
        ListCapturingLogger<GovernedSqlExecutionService>? logger = null,
        Func<DbConnection>? openConnection = null,
        IFederatedQueryExecutionService? federated = null,
        bool crossSourceCatalog = false,
        string provider = "PostgreSql",
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null,
        bool statusRowPolicy = false)
    {
        const string connectionString = "Host=unused;Database=clientlist";

        var webSql = new WebSqlOptions
        {
            MaxListParameterValues = maxListValues ?? 1000,
            MaxListParameters = maxLists ?? 8,
            Enabled = true,
            AllowDml = true,
            CrossSource = new CrossSourceOptions { Enabled = crossSourceCatalog },
            DefaultMaxRows = 2000,
            MaxAllowedRows = 5000,
            MaxAffectedRows = 1000
        };
        var options = new GatewayOptions
        {
            WebSql = webSql,
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["default"] = new DataSourceConnectionOptions { Provider = provider, ConnectionString = connectionString, WriteConnectionString = connectionString, DefaultSchema = provider switch { "PostgreSql" => "public", "SqlServer" => "dbo", _ => "main" } }
                }
            }
        };

        string schema = provider switch { "PostgreSql" => "public", "SqlServer" => "dbo", _ => "main" };
        var orders = new TableMetadata
        {
            Identifier = new TableIdentifier("default", schema, "orders"),
            Table = new Table { TableName = "orders", SchemaName = schema, SourceName = string.Empty, SourceType = provider, DataSourceType = crossSourceCatalog ? DataSourceType.HttpDeclarative : DataSourceType.Sql },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "status", DataType = "varchar" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" },
                new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }
            ]
        };

        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult<TableMetadata?>(ci.Arg<TableIdentifier>().Equals(orders.Identifier) ? orders : null));

        var writeConsent = new Consent
        {
            TableIdentifier = orders.Identifier,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-21-LIST-USER"),
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            WriteRules =
            [
                new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "status", "amount", "tenant_id"], WriteRowScope.AllRows),
                new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["id", "status", "amount", "tenant_id"], WriteRowScope.AllRows),
                new WriteRule(Guid.NewGuid(), WriteOperation.Delete, [], WriteRowScope.AllRows)
            ]
        };

        var consentRepository = Substitute.For<IConsentRepository>();
        consentRepository.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>([writeConsent]));

        var consentResolution = Substitute.For<IConsentResolutionService>();
        consentResolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>(), callerScopes: Arg.Any<IReadOnlySet<string>?>())
            .Returns(ci =>
            {
                var allowed = TableAccessDecision.Allowed(ci.ArgAt<TableIdentifier>(3), new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);
                return statusRowPolicy
                    ? allowed.WithAdditionalRowPolicy(Autheris.Tests.Unit.GraphQL.TypedTreeRowPolicy.Text("status", TrinoSqlEngine.Ast.Nodes.BinaryOperator.Equal, "open"))
                    : allowed;
            });

        var fixtureEntries = new List<AuditLogEntry>();
        var audit = Substitute.For<IAuditLogRepository>();
        audit.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(e => fixtureEntries.Add(e)), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);

        var connectionFactory = Substitute.For<ISqlConnectionFactory>();
        connectionFactory.CreateOpenConnectionAsync(Arg.Any<DataSourceConnectionOptions>(), Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                if (openConnection is not null)
                {
                    return openConnection();
                }

                var connection = new CallbackDbConnection((_, _) => new StubDbDataReader([], []));
                await connection.OpenAsync();
                return (DbConnection)connection;
            });

        var pdp = new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
            Options.Create(options),
            consentResolution,
            consentRepository,
            Autheris.Application.Policy.Services.NullConsentCacheService.Instance,
            typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            writeGrantEvaluator: new Autheris.Application.Policy.WriteGrants.WriteGrantEvaluator(consentRepository, Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance, allowDeleteGrants: true));

        var service = global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(options), executionGuard: GovernedTestSupport.Guard,
            consentResolution: consentResolution,
            tableRepository: repo, policyFactory: global::Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(repo), typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            auditLogRepository: audit,
            connectionFactory: connectionFactory,
            clientIpResolver: null,
            environment: null,
            logger: (ILogger<GovernedSqlExecutionService>?)logger ?? NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consentRepository,
            secretProvider: null,
            federatedExecutionService: federated,
            timeZoneState: timeZoneState,
            sqlEngine: new TrinoSqlEngine.FastSqlEngine(),
            accessDecisionPoint: pdp);
        return Task.FromResult(new ClientListFixture(connectionString, service, fixtureEntries));
    }

    private readonly List<AuditLogEntry> _entries;

    public IReadOnlyList<AuditLogEntry> Audit => _entries;

    public static ClaimsPrincipal User(bool writer = true)
    {
        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-LIST-USER"),
                new Claim(ClaimTypes.Role, writer ? WriterRole : "Reader"),
                new Claim("scp", "Sql.Write")
            ],
            "Test")));
    }

    public static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    public static GovernedSqlQueryRequest Request(string sql, IReadOnlyDictionary<string, object?>? parameters, string? transport = SqlTransports.WebSql, bool planned = false) =>
        new(sql, parameters, Transport: transport, PlannedTableRead: planned);

    public async Task<GovernedSqlResult> QueryAsync(string sql, IReadOnlyDictionary<string, object?>? parameters, string? transport = SqlTransports.WebSql, bool planned = false) =>
        await Service.ExecuteQueryBufferedAsync(Request(sql, parameters, transport, planned), User());

    public async Task<long[]> IdsAsync(string sql, IReadOnlyDictionary<string, object?>? parameters) =>
        (await QueryAsync(sql, parameters)).Rows.Select(r => Convert.ToInt64(r["id"], System.Globalization.CultureInfo.InvariantCulture)).ToArray();

    public Task ExecuteAsync(string sql, IReadOnlyDictionary<string, object?>? parameters, string? transport = SqlTransports.WebSql) =>
        Service.ExecuteGovernedQueryAsync(Request(sql, parameters, transport), User(), (_, _) => Task.CompletedTask);

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
