using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Changes;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Federation;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Connectors;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpMiddlewareAndTriggersSecurityTests
{
    [Fact]
    public async Task RestProcedureEndpoint_EnforcesStepUp_AfterVisibilityAndActiveCheck()
    {
        var fx = new HitLHttpTestFixture();

        // 1. Agent without ticket -> 403 STEP_UP_REQUIRED + ticketId
        var (status1, body1) = await fx.InvokeRestProcedureAsync(fx.AgentAlice, "hr_get_salaries");
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 2. Approved ticket -> 200 OK
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeRestProcedureAsync(fx.AgentAlice, "hr_get_salaries", ticketId: ticketId);
        status2.ShouldBe(StatusCodes.Status200OK);
        body2.GetProperty("rows").GetArrayLength().ShouldBe(1);

        // 3. Replay -> 403 ACCESS_DENIED
        var (statusReplay, bodyReplay) = await fx.InvokeRestProcedureAsync(fx.AgentAlice, "hr_get_salaries", ticketId: ticketId);
        statusReplay.ShouldBe(StatusCodes.Status403Forbidden);
        bodyReplay.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");

        // 4. A token without a restricted scope is challenged too (#1720)
        var (statusHuman, bodyHuman) = await fx.InvokeRestProcedureAsync(fx.HumanCarol, "hr_get_salaries");
        statusHuman.ShouldBe(StatusCodes.Status403Forbidden);
        bodyHuman.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");

        // 5. Unauthorized procedure -> indistinguishable 404 (no oracle)
        var (statusDenied, _) = await fx.InvokeRestProcedureAsync(fx.AgentAlice, "hr_get_ungranted");
        statusDenied.ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task ColumnClassification_And_CustomStepUpLevel_And_Toggle_BehaveConsistently()
    {
        // 1. Column classification PII_SPECIAL triggers step-up even when ProtectionClass is Internal
        var fx = new HitLHttpTestFixture();
        var (status1, body1) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.ClassifiedTable);
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString()!;
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.ClassifiedTable, ticketId: ticketId);
        status2.ShouldBe(StatusCodes.Status200OK, body2.ToString());

        // 2. Custom SensitivityLevelDefinition with RequiresStepUpAuth = true triggers step-up
        var customTable = new TableIdentifier("pg", "hr", "custom_stepup");
        var customOpts = new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "pg" },
            DataSources = new SqlDataSourceOptions
            {
                RequireTenantColumn = false,
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["pg"] = new() { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=hr" }
                }
            },
            Classification = new ClassificationOptions
            {
                SensitivityLevels =
                [
                    new("CUSTOM_APPROVAL_LEVEL", "Custom", "Step-up test", 3, RequiresStepUpAuth: true, MaxConsentTtlDays: 7, ProtectionClass: ProtectionClass.Confidential)
                ]
            },
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://hitl-test-key" },
            HitLStepUp = new HitLStepUpOptions { Enabled = true, RequireDifferentApprover = true, RequireTotp2Fa = false }
        };
        var fxCustom = new HitLHttpTestFixture(customOpts);
        fxCustom.MetadataRepo.Add(new TableMetadata
        {
            Identifier = customTable,
            Table = new Table { SourceName = "pg", SchemaName = "hr", TableName = "custom_stepup", IsActive = true },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>
            {
                ["id"] = [new ColumnClassification { TableColumnId = "id", Code = "CUSTOM_APPROVAL_LEVEL", Source = "test" }]
            }
        });
        fxCustom.ConsentRepo.Add(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = fxCustom.MetadataRepo.Peek(customTable)!.Table.Id,
            TableIdentifier = customTable,
            Effect = ConsentEffect.Allow,
            TenantId = new TenantId("default"),
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("agent-alice"),
            ValidFrom = fxCustom.TimeProvider.GetUtcNow().AddDays(-1),
            ValidTo = fxCustom.TimeProvider.GetUtcNow().AddDays(30),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });
        var (customStatus, customBody) = await fxCustom.InvokeRestDataAsync(fxCustom.AgentAlice, customTable);
        customStatus.ShouldBe(StatusCodes.Status403Forbidden);
        customBody.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");

        // 3. Disabled HitLStepUp allows restricted token without challenge
        var disabledOpts = new GatewayOptions
        {
            WebSql = customOpts.WebSql,
            DataSources = customOpts.DataSources,
            DataMasking = customOpts.DataMasking,
            HitLStepUp = new HitLStepUpOptions { Enabled = false }
        };
        var fxDisabled = new HitLHttpTestFixture(disabledOpts);
        var (disabledStatus, _) = await fxDisabled.InvokeWebSqlAsync(fxDisabled.AgentAlice, "SELECT id, salary FROM pg.hr.salaries");
        disabledStatus.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task SqlValidatePreflight_DoesNotConsumeTicket_OrCreateChallenge()
    {
        var fx = new HitLHttpTestFixture();
        var ticketCtx = new HitLStepUpTicketContext();
        var sqlSvc = fx.CreateSqlService(ticketCtx);

        // Dry-run ValidateAsync does NOT trigger challenge or consume ticket
        await Should.NotThrowAsync(() => sqlSvc.ValidateAsync("SELECT id, salary FROM pg.hr.salaries", fx.AgentAlice, new TenantId("default")));
        fx.ApprovalService.GetPendingTickets().ShouldBeEmpty();
    }

    [Fact]
    public async Task EdgeHeaderStripping_GatewayExceptionHandler_And_AgentOutputGuard_PreserveStepUpProblemDetails()
    {
        var fx = new HitLHttpTestFixture();

        // 1. EdgeHeaderStrippingMiddleware preserves X-Autheris-HitL-Ticket while stripping X-Autheris-Roles
        string? observedTicket = null;
        string? observedRoles = "present";
        var edgeMiddleware = new EdgeHeaderStrippingMiddleware(ctx =>
        {
            observedTicket = ctx.Request.Headers[HitLStepUpTicketContext.TicketHeaderName].ToString();
            observedRoles = ctx.Request.Headers["X-Autheris-Roles"].FirstOrDefault();
            return Task.CompletedTask;
        }, fx.Options);

        var edgeCtx = new DefaultHttpContext();
        edgeCtx.Request.Headers[HitLStepUpTicketContext.TicketHeaderName] = "hitl-test-ticket-123";
        edgeCtx.Request.Headers["X-Autheris-Roles"] = "Admin";
        await edgeMiddleware.InvokeAsync(edgeCtx);
        observedTicket.ShouldBe("hitl-test-ticket-123");
        observedRoles.ShouldBeNull();

        // 2. GatewayExceptionHandler serializes HitLStepUpRequiredException as 403 ProblemDetails with code=STEP_UP_REQUIRED & ticketId
        var excHandler = new GatewayExceptionHandler(NullLogger<GatewayExceptionHandler>.Instance);
        var problemCtx = new DefaultHttpContext();
        problemCtx.Request.Path = "/api/v1/data/pg/hr/salaries";
        var problemBody = new MemoryStream();
        problemCtx.Response.Body = problemBody;

        var handled = await excHandler.TryHandleAsync(
            problemCtx,
            new HitLStepUpRequiredException("hitl-abc-999", HitLHttpTestFixture.SecretTable),
            CancellationToken.None);
        handled.ShouldBeTrue();
        problemCtx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        problemBody.Position = 0;
        var problemJson = await JsonDocument.ParseAsync(problemBody);
        problemJson.RootElement.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        problemJson.RootElement.GetProperty("ticketId").GetString().ShouldBe("hitl-abc-999");

        // 3. AgentOutputGuardMiddleware passes through 403 application/problem+json STEP_UP_REQUIRED intact for Agent.Read
        var guard = new AgentOutputGuard(new SemanticPromptGuardrail(), fx.Options);
        var agentCtx = new DefaultHttpContext { User = fx.AgentAlice };
        agentCtx.Request.Path = "/api/v1/sql";
        var agentOut = new MemoryStream();
        agentCtx.Response.Body = agentOut;
        var outputGuard = new AgentOutputGuardMiddleware(
            async c => await excHandler.TryHandleAsync(
                c,
                new HitLStepUpRequiredException("hitl-abc-999", HitLHttpTestFixture.SecretTable),
                CancellationToken.None),
            guard,
            fx.Options,
            NullLogger<AgentOutputGuardMiddleware>.Instance);
        await outputGuard.InvokeAsync(agentCtx);
        agentCtx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        agentOut.Position = 0;
        var guardedDoc = await JsonDocument.ParseAsync(agentOut);
        guardedDoc.RootElement.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        guardedDoc.RootElement.GetProperty("ticketId").GetString().ShouldBe("hitl-abc-999");
    }

    [Fact]
    public async Task ChangeDetection_Analytics_And_OlapStaging_EnforceStepUpAfterAbac()
    {
        var fx = new HitLHttpTestFixture();

        // 1. ChangeDetection
        var changeTicketCtx = new HitLStepUpTicketContext();
        var changeSvc = new GovernedChangeDetectionService(
            fx.MetadataRepo,
            fx.Pdp,
            new NoChangeLogVersionProvider(),
            StubColumnMaskingProvider.Null,
            fx.AuditRepo,
            transportGate: HitLHttpTestFixture.AllowingGate.Instance,
            hitlStepUpEnforcer: fx.CreateEnforcer(changeTicketCtx));
        var changeEx = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            changeSvc.CheckTableModifiedAsync(HitLHttpTestFixture.SecretTable, fx.AgentAlice, new TenantId("default")));
        await fx.ApproveAsync(changeEx.TicketId, approverSid: "sec-approver");
        var changeCtx2 = new HitLStepUpTicketContext();
        changeCtx2.SetSuppliedTicketId(changeEx.TicketId);
        var changeSvc2 = new GovernedChangeDetectionService(
            fx.MetadataRepo,
            fx.Pdp,
            new NoChangeLogVersionProvider(),
            StubColumnMaskingProvider.Null,
            fx.AuditRepo,
            transportGate: HitLHttpTestFixture.AllowingGate.Instance,
            hitlStepUpEnforcer: fx.CreateEnforcer(changeCtx2));
        var changeResult = await changeSvc2.CheckTableModifiedAsync(HitLHttpTestFixture.SecretTable, fx.AgentAlice, new TenantId("default"));
        changeResult.SupportsChangeTracking.ShouldBeFalse();

        // 2. GovernedAggregationService
        var aggTicketCtx = new HitLStepUpTicketContext();
        var aggSvc = new GovernedAggregationService(
            fx.MetadataRepo,
            fx.AuditRepo,
            fx.Pdp,
            gatewayExecutionService: fx.CreateGatewayExecutionService(aggTicketCtx),
            sqlExecutionService: fx.CreateSqlService(aggTicketCtx),
            auditWriter: fx.AuditWriter,
            transportGate: HitLHttpTestFixture.AllowingGate.Instance,
            protectionProvider: fx.ProtectionProvider,
            hitlStepUpEnforcer: fx.CreateEnforcer(aggTicketCtx));
        var aggQuery = new AggregationQuery(
            HitLHttpTestFixture.SecretTable,
            GroupBy: null,
            Aggregates: [new AggregateSelection(AggregateFunction.Count, "*")]);
        var aggEx = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            aggSvc.ExecuteAggregationAsync(fx.AgentAlice, aggQuery));
        aggEx.TicketId.ShouldNotBeNullOrWhiteSpace();

        // 3. OlapStagingService
        var olapTicketCtx = new HitLStepUpTicketContext();
        var connectors = new InMemoryConnectorRegistry();
        connectors.RegisterConnector("pg", new StubAutherisConnector("pg", tables: [fx.MetadataRepo.Peek(HitLHttpTestFixture.SecretTable)!]));
        var olapSvc = new OlapStagingService(
            new ThrowingDuckDbEngine(),
            fx.MetadataRepo,
            connectors,
            new PassthroughAccessResolver(fx.Pdp),
            StubColumnMaskingProvider.Null,
            fx.Options,
            fx.AuditWriter,
            NullLogger<OlapStagingService>.Instance,
            new FederationGate(fx.Options),
            TrinoSqlEngine.FastSqlEngine.Default,
            new OlapRequestLimiter(fx.Options),
            transportGate: HitLHttpTestFixture.AllowingGate.Instance,
            hitlStepUpEnforcer: fx.CreateEnforcer(olapTicketCtx));
        var olapOutcome = await olapSvc.ExecuteAsync(
            fx.AgentAlice,
            SecurityPrincipalContext.FromPrincipal(fx.AgentAlice, new TenantId("default")),
            new OlapQueryCommand("SELECT id, salary FROM salaries", ["pg.hr.salaries"]),
            isDevelopment: false,
            traceId: "trace-olap-1",
            CancellationToken.None);
        olapOutcome.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        olapOutcome.ErrorCode.ShouldBe("STEP_UP_REQUIRED");
        olapOutcome.TicketId.ShouldNotBeNullOrWhiteSpace();
    }

    private sealed class ThrowingDuckDbEngine : IDuckDbOlapEngine
    {
        public void Dispose() { }
        public Task<OlapQueryResult> ExecuteOlapQueryAsync(OlapQueryRequest request, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<OlapQueryResult> ExecuteGeneratedAsync(GeneratedOlapQuery query, IReadOnlyList<OlapTableSource> sources, int? limit = null, CancellationToken ct = default) => throw new NotImplementedException();
    }

    private sealed class PassthroughAccessResolver(IAccessDecisionPoint pdp) : ICrossDomainAccessResolver
    {
        public Task<TableAccessDecision> ResolveAccessAsync(ClaimsPrincipal principal, TableIdentifier table, TableMetadata metadata, TenantId? tenantId = null, CancellationToken ct = default) =>
            pdp.DecideReadAsync(metadata, SecurityPrincipalContext.FromPrincipal(principal, tenantId), AccessTransport.Olap, requestedColumns: null, NullLogger.Instance, ct);
    }
}
