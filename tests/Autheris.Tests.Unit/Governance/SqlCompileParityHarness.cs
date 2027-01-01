namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Autheris.Tests.Unit.TestSupport;

/// <summary>
/// Query analysis wired to a real governed SQL service over the same catalog and consents, so a test can compare the analysis
/// verdict with the refusal execution gives for the same principal and statement.
/// </summary>
internal sealed class SqlCompileParityHarness
{
    public const string DataSource = "demo";
    public const string Table = "demo.main.t";

    public InMemoryAuditLogRepository Audit { get; } = new();
    public SpySqlConnectionFactory Connections { get; } = new();
    public RecordingCostQuota CostQuota { get; } = new();
    public GovernedSqlExecutionService Governed { get; }
    public QueryAnalysisService Analysis { get; }

    public SqlCompileParityHarness(ISqlCompileParityCheck? compileCheck = null, params Consent[] consents)
        : this(compileCheck, groupSidResolver: null, realmRegistry: null, consents, executes: false)
    {
    }

    public static SqlCompileParityHarness WithResolver(
        Autheris.Application.Identity.IGroupSidResolver groupSidResolver,
        Autheris.Application.Identity.IIdentityRealmRegistry realmRegistry,
        params Consent[] consents) =>
        new(compileCheck: null, groupSidResolver, realmRegistry, consents, executes: false);

    /// <summary>
    /// A harness whose statements also run: without the quota that forbids it. No connection is configured, so the development reader answers
    /// one row whose column <c>query</c> holds the compiled text.
    /// </summary>
    public static SqlCompileParityHarness Executing(params Consent[] consents) =>
        new(compileCheck: null, groupSidResolver: null, realmRegistry: null, consents, executes: true);

    /// <summary>Like <see cref="Executing"/>, over another definition of the table <see cref="Table"/> (for example with a masking rule).</summary>
    public static SqlCompileParityHarness ExecutingOn(TableMetadata table, params Consent[] consents) =>
        new(compileCheck: null, groupSidResolver: null, realmRegistry: null, consents, executes: true, table);

    private SqlCompileParityHarness(
        ISqlCompileParityCheck? compileCheck,
        Autheris.Application.Identity.IGroupSidResolver? groupSidResolver,
        Autheris.Application.Identity.IIdentityRealmRegistry? realmRegistry,
        Consent[] consents,
        bool executes,
        TableMetadata? table = null)
    {
        var tables = new InMemoryTableMetadataRepository([table ?? DemoTable()]);
        var consentRepository = new InMemoryConsentRepository(consents);
        Governed = GovernedSqlExecutionServiceFactory.Create(
            Options.Create(new GatewayOptions
            {
                WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = DataSource, DefaultMaxRows = 100, MaxAllowedRows = 500 }
            }),
            Audit,
            executionGuard: Autheris.Tests.Unit.GovernedTestSupport.Guard,
            consentResolution: new ConsentResolutionService(),
            tableRepository: tables,
            policyFactory: Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(tables),
            typedPolicies: Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            connectionFactory: Connections,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consentRepository,
            costQuota: executes ? null : CostQuota);
        Analysis = new QueryAnalysisService(
            tables,
            consentRepository,
            AnalysisDecisions.Over(consentRepository),
            Audit,
            compileCheck: compileCheck ?? new GovernedSqlCompileParityCheck(Governed),
            groupSidResolver: groupSidResolver,
            realmRegistry: realmRegistry);
    }

    public static ClaimsPrincipal Caller(string sid = "S-1-USER", params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, sid),
            new(ClaimTypes.PrimarySid, sid)
        };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")));
    }

    /// <summary>A simulated target exactly as the analyze endpoint builds it: unmarked (no pipeline resolution marker).</summary>
    public static ClaimsPrincipal Target(string sid, IEnumerable<string>? roles = null) =>
        QueryAnalysisService.CreateSimulatedTargetPrincipal(sid, roles);

    /// <summary>Allow consent: id, region and amount clear, masked_col masked, secret_col denied.</summary>
    public static Consent AllowConsent(string sid = "S-1-USER", GranteeType granteeType = GranteeType.User) => new()
    {
        TableIdentifier = new TableIdentifier("demo", "main", "t"),
        Effect = ConsentEffect.Allow,
        GranteeType = granteeType,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(5),
        ColumnRules =
        [
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "tenant_id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "masked_col", AccessLevel = ColumnAccessLevel.Mask },
            new ConsentColumnRule { ColumnName = "secret_col", AccessLevel = ColumnAccessLevel.Deny }
        ]
    };

    internal static TableMetadata DemoTable() => new()
    {
        Identifier = new TableIdentifier("demo", "main", "t"),
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = DataSource,
            SchemaName = "main",
            TableName = "t",
            SourceType = "PostgreSQL",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "region", DataType = "text" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" },
            new TableColumn { ColumnName = "masked_col", DataType = "text" },
            new TableColumn { ColumnName = "secret_col", DataType = "text" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    public Task<QueryAnalysisResult> AnalyzeAsync(string sql, ClaimsPrincipal caller, ClaimsPrincipal? target = null) =>
        Analysis.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, DataSource, "q1")], caller, target);

    /// <summary>The refusal execution gives for the statement, or null when execution accepts it.</summary>
    public async Task<SqlErrorMapping?> ExecutionRefusalAsync(string sql, ClaimsPrincipal principal)
    {
        try
        {
            await Governed.ValidateAsync(sql, principal, DataSource, CancellationToken.None);
            return null;
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out _))
        {
            SqlCompilerErrorMapper.TryMap(ex, out var mapping);
            return mapping;
        }
    }
}

/// <summary>Compile check double: records the calls and answers with a fixed failure, a fixed exception or success.</summary>
internal sealed class FakeCompileParityCheck(SqlCompileParityFailure? failure = null, Exception? exception = null) : ISqlCompileParityCheck
{
    public int Calls { get; private set; }

    public Task<SqlCompileParityFailure?> CheckAsync(string sql, ClaimsPrincipal principal, string? dataSourceName, CancellationToken ct)
    {
        Calls++;
        return exception is null ? Task.FromResult(failure) : Task.FromException<SqlCompileParityFailure?>(exception);
    }
}

internal sealed class StubGroupSidResolver(Autheris.Application.Identity.GroupResolution resolution) : Autheris.Application.Identity.IGroupSidResolver
{
    public ValueTask<Autheris.Application.Identity.GroupResolution> ResolveAsync(
        ClaimsPrincipal normalized,
        Autheris.Domain.Identity.IdentityRealm realm,
        string scheme,
        CancellationToken ct) => ValueTask.FromResult(resolution);
}
