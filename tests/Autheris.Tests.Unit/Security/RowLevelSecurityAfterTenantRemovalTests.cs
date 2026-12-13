namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Streaming.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Issue #1851 (tenant removal): the automatic tenant-column filter is gone, but a per-table row filter (a consent row filter)
/// must still restrict the rows on every channel. These are the in-process halves of the regression test: the shared governed
/// SQL pipeline (WebSQL, and through the governed data query service REST and the MCP <c>query_dataset</c> tool) and the change
/// event enforcer that GraphQL subscriptions and CDC webhooks deliver through. The end-to-end half over real data is
/// <c>RowFilterChannelParityTests.RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval</c> (integration).
/// All collaborators are production components or hand-written in-memory fakes; the caller carries no tenant claim.
/// </summary>
[Trait("Category", "Security")]
public sealed class RowLevelSecurityAfterTenantRemovalTests
{
    private const string CallerSid = "S-1-5-21-RLS-NO-TENANT";
    private const string DataSource = "default";
    private const string AllowedRegion = "EU";
    private static readonly TableIdentifier Orders = new(DataSource, "public", "orders");

    private static TableMetadata OrdersMeta() => new()
    {
        Identifier = Orders,
        Table = new Table
        {
            TableName = "orders",
            SchemaName = "public",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "int" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    /// <summary>The per-table row filter under test: the caller may only read rows of region EU.</summary>
    private static Consent RegionConsent() => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = Orders,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(CallerSid),
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1),
        RowFilters =
        [
            new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = "\"" + AllowedRegion + "\"" }
        ]
    };

    /// <summary>A caller with a subject, a role and complete groups, and no tenant claim of any kind.</summary>
    private static ClaimsPrincipal Caller() =>
        global::Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, CallerSid), new Claim(ClaimTypes.Role, "Reader")], "Test")));

    private static GatewayOptions Gateway() => new()
    {
        WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = DataSource, DefaultMaxRows = 100, MaxAllowedRows = 500 },
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                [DataSource] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "Host=unused" }
            }
        }
    };

    /// <summary>The production policy chain: consent store, consent resolution, decision cache and decision point.</summary>
    private sealed class PolicyChain
    {
        public PolicyChain()
        {
            Options = Microsoft.Extensions.Options.Options.Create(Gateway());
            Metadata = new InMemoryTableMetadataRepository(OrdersMeta());
            Consents = new InMemoryConsentRepository(RegionConsent());
            Resolution = new ConsentResolutionService();
            DecisionPoint = new AccessDecisionPoint(Options, Resolution, Consents, new InMemoryConsentCacheService());
        }

        public IOptions<GatewayOptions> Options { get; }

        public InMemoryTableMetadataRepository Metadata { get; }

        public InMemoryConsentRepository Consents { get; }

        public ConsentResolutionService Resolution { get; }

        public AccessDecisionPoint DecisionPoint { get; }

        /// <summary>The governed SQL service every SQL channel executes through (no connection: statements are compiled only).</summary>
        public GovernedSqlExecutionService GovernedSql() =>
            GovernedSqlExecutionServiceFactory.Create(
                Options,
                NullAuditLogRepository.Instance,
                executionGuard: GovernedTestSupport.Guard,
                consentResolution: Resolution,
                tableRepository: Metadata,
                policyFactory: GovernedTestSupport.PolicyFactory(Metadata),
                typedPolicies: GovernedTestSupport.TypedPolicies(),
                logger: NullLogger<GovernedSqlExecutionService>.Instance,
                consentRepository: Consents,
                sqlEngine: new TrinoSqlEngine.FastSqlEngine(),
                accessDecisionPoint: DecisionPoint);
    }

    /// <summary>The cross-source branch is not taken for a single-source SQL table; reaching it fails the test.</summary>
    private sealed class UnusedFederatedExecution : IFederatedQueryExecutionService
    {
        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            Func<DbDataReader, CancellationToken, Task> rowWriter,
            CancellationToken ct = default) =>
            throw new InvalidOperationException("The federated branch must not run for a single-source table.");

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            CancellationToken ct = default) =>
            throw new InvalidOperationException("The federated branch must not run for a single-source table.");

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new InvalidOperationException("The federated branch must not run for a single-source table.");
    }

    /// <summary>
    /// The statement a channel hands to the governed SQL service, compiled by the real rewriter (consent resolution, decision point,
    /// typed row policy): the compiled statement is what reaches the database.
    /// </summary>
    private static async Task<CompiledSql> CompileThroughChannelAsync(string channel)
    {
        var chain = new PolicyChain();
        var governed = chain.GovernedSql();
        var caller = Caller();

        switch (channel)
        {
            case "websql":
                // WebSQL, MCP query_sql, async query jobs and the Trino protocol hand the client statement to this service.
                return await governed.CompileAsync("SELECT id, region, amount FROM default.public.orders", caller);

            case "rest":
            case "mcp-query-dataset":
            {
                // REST table reads and the MCP query_dataset tool plan the read with the governed data query service; its
                // single-source branch executes the planned statement through the governed SQL service.
                CompiledSql? compiled = null;
                var capture = new StubGovernedSqlExecutionService
                {
                    OnBuffered = async (request, user, ct) =>
                    {
                        compiled = await governed.CompileAsync(request.Sql, user, ct);
                        return new GovernedSqlResult(request.Sql, ["id", "region", "amount"], [], 0, 0);
                    }
                };
                var service = new GovernedDataQueryService(
                    chain.Metadata, chain.DecisionPoint, capture, new UnusedFederatedExecution(), StubColumnMaskingProvider.Null);

                await service.ExecuteQueryAsync(
                    new DatasetQueryRequest(
                        Orders,
                        SelectColumns: ["id", "region", "amount"],
                        Limit: 10,
                        Transport: channel == "rest" ? SqlTransports.Rest : SqlTransports.Mcp),
                    new RequestContext(caller));

                capture.Requests.ShouldHaveSingleItem().PlannedTableRead.ShouldBeTrue();
                return compiled.ShouldNotBeNull();
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(channel), channel, "unknown channel");
        }
    }

    [Theory]
    [InlineData("websql")]
    [InlineData("rest")]
    [InlineData("mcp-query-dataset")]
    public async Task RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval(string channel)
    {
        CompiledSql compiled;
        try { compiled = await CompileThroughChannelAsync(channel); }
        catch (Autheris.Application.Sql.WebSqlPolicyException ex) { throw new InvalidOperationException("DBG deny=" + ex.AuditDenyCode + " reason=" + ex.AuditPolicyReason, ex); }

        // The consent row filter is part of the compiled statement exactly once, with its value bound as a policy parameter.
        compiled.Parameters.Count(p => p.Origin == ParameterOrigin.Policy && Equals(p.Value, AllowedRegion))
            .ShouldBe(1, $"channel '{channel}': the row filter value must be bound once; SQL: {compiled.Sql}");
        compiled.Sql.ShouldContain("WHERE", Case.Insensitive, $"channel '{channel}': {compiled.Sql}");
        compiled.Sql.ShouldContain("region", Case.Insensitive, $"channel '{channel}': {compiled.Sql}");
        compiled.Sql.ShouldNotContain("'" + AllowedRegion + "'", customMessage: $"channel '{channel}': the policy value is never inlined");
        // No tenant predicate replaced or accompanies the per-table filter.
        compiled.Sql.ShouldNotContain("tenant", Case.Insensitive, $"channel '{channel}': {compiled.Sql}");
    }

    // ---- Change events: GraphQL subscriptions and CDC webhooks both deliver through the stream enforcer ---------------------

    /// <summary>A virtual filter (an access profile binding) applying to the caller; change events cannot evaluate its subquery.</summary>
    private sealed class ApplyingVirtualFilter : IMandatoryRowFilterResolver
    {
        public ValueTask<MandatoryFilterOutcome> ResolveAsync(MandatoryFilterQuery query, CancellationToken ct = default) =>
            ValueTask.FromResult(new MandatoryFilterOutcome(
                false, null, "EXISTS (SELECT 1 FROM public.client c WHERE c.id = autheris_target.id)", ["not_delivered_cranes"]));

        public ValueTask<bool> HasActiveProfilesAsync(CancellationToken ct = default) => ValueTask.FromResult(true);
    }

    private static StreamRlsPolicyEnforcer StreamEnforcer(IMandatoryRowFilterResolver? virtualFilters = null)
    {
        var chain = new PolicyChain();
        return StreamRlsPolicyEnforcerTestFactory.Create(
            chain.DecisionPoint,
            chain.Metadata,
            StubColumnMaskingProvider.Null,
            new FakeEpochValidationService(),
            chain.Consents,
            chain.Resolution,
            new InMemoryConsentCacheService(),
            options: chain.Options,
            mandatoryFilters: virtualFilters ?? NullMandatoryRowFilterResolver.Instance);
    }

    private static CdcEvent ChangeEvent(int id, string region, CdcOperation operation = CdcOperation.Insert)
    {
        var row = new Dictionary<string, object?> { ["id"] = id, ["region"] = region, ["amount"] = id * 10 };
        return new CdcEvent(
            EventId: "evt-" + id,
            Table: Orders,
            Operation: operation,
            Before: operation == CdcOperation.Delete ? row : null,
            After: operation == CdcOperation.Delete ? null : row,
            Timestamp: DateTimeOffset.UtcNow);
    }

    [Theory]
    [InlineData(CdcOperation.Insert)]
    [InlineData(CdcOperation.Update)]
    [InlineData(CdcOperation.Delete)]
    public async Task RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval_Cdc(CdcOperation operation)
    {
        var enforcer = StreamEnforcer();
        var subscriber = Caller();
        var events = new[]
        {
            ChangeEvent(1, "EU", operation),
            ChangeEvent(2, "US", operation),
            ChangeEvent(3, "EU", operation),
            ChangeEvent(4, "APAC", operation)
        };

        var delivered = new List<int>();
        foreach (var change in events)
        {
            var decision = await enforcer.EvaluateAndMaskAsync(change, subscriber);
            if (decision.IsAllowed)
            {
                decision.MaskedPayload.ShouldNotBeNull();
                decision.MaskedPayload["region"].ShouldBe(AllowedRegion);
                delivered.Add((int)decision.MaskedPayload["id"]!);
            }
            else
            {
                decision.FilterReason.ShouldBe("Filtered by row-level security", $"event {change.EventId}");
            }
        }

        delivered.ShouldBe([1, 3], ignoreOrder: true, customMessage: $"operation {operation}: only rows of the per-table row filter are delivered");
    }

    [Fact]
    public async Task RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval_Cdc_VirtualFilterFailsClosed()
    {
        // The David case of the integration fixture is a virtual filter: a change event cannot evaluate its subquery, so nothing
        // is delivered, not even an event that the consent row filter alone would admit.
        var enforcer = StreamEnforcer(new ApplyingVirtualFilter());

        var decision = await enforcer.EvaluateAndMaskAsync(ChangeEvent(1, AllowedRegion), Caller());

        decision.IsAllowed.ShouldBeFalse();
        decision.MaskedPayload.ShouldBeNull();
    }
}
