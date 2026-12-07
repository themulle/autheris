using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Exceptions;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpParitySecurityTests
{
    [Fact]
    public async Task WebSql_Select_EnforcesStepUpForEveryCaller_AfterAbac_WithSingleUseBinding()
    {
        var fx = new HitLHttpTestFixture();
        const string sql = "SELECT id, salary FROM pg.hr.salaries";

        // 1. Restricted-scope token (Agent.Read) on step-up table WITHOUT ticket -> 403 STEP_UP_REQUIRED + ticketId
        var (status1, body1) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql);
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString();
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 2. Sending the unapproved (pending) ticket still fails closed with STEP_UP_REQUIRED
        var (statusPending, bodyPending) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketId: ticketId);
        statusPending.ShouldBe(StatusCodes.Status403Forbidden);
        bodyPending.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");

        // 3. Approve bound ticket (different approver) -> succeeds with 200 and rows
        await fx.ApproveAsync(ticketId!, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketId: ticketId);
        status2.ShouldBe(StatusCodes.Status200OK);
        body2.GetProperty("rows").GetArrayLength().ShouldBe(1);

        // 4. Replay of the already-consumed single-use ticket fails closed with 403 ACCESS_DENIED
        var (statusReplay, bodyReplay) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketId: ticketId);
        statusReplay.ShouldBe(StatusCodes.Status403Forbidden);
        bodyReplay.GetProperty("code").GetString().ShouldNotBe("STEP_UP_REQUIRED");

        // 5. Wrong user cannot use Alice's approved ticket
        var (_, bobChallenge) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql);
        var secondTicket = bobChallenge.GetProperty("ticketId").GetString()!;
        await fx.ApproveAsync(secondTicket, approverSid: "sec-approver");
        var (statusBob, bodyBob) = await fx.InvokeWebSqlAsync(fx.AgentBob, sql, ticketId: secondTicket);
        statusBob.ShouldBe(StatusCodes.Status403Forbidden);
        bodyBob.GetProperty("code").GetString().ShouldNotBe("STEP_UP_REQUIRED");

        // 6. A token without a restricted scope (Apps.Read) is challenged too (#1720) and gets no rows
        var (statusHuman, bodyHuman) = await fx.InvokeWebSqlAsync(fx.HumanCarol, sql);
        statusHuman.ShouldBe(StatusCodes.Status403Forbidden);
        bodyHuman.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        bodyHuman.TryGetProperty("rows", out _).ShouldBeFalse();

        // 7. Restricted-scope token WITHOUT ABAC grant returns standard denial (NO STEP_UP_REQUIRED oracle)
        var (statusDenied, bodyDenied) = await fx.InvokeWebSqlAsync(fx.AgentAlice, "SELECT id FROM pg.hr.secret_ungranted");
        statusDenied.ShouldBe(StatusCodes.Status403Forbidden);
        bodyDenied.GetProperty("code").GetString().ShouldBe("SQL_POLICY_DENIED");
        bodyDenied.TryGetProperty("ticketId", out _).ShouldBeFalse();
        fx.ApprovalService.GetPendingTickets().ShouldNotContain(t => t.TargetTable.Equals(HitLHttpTestFixture.UngrantedSecretTable));

        // 8. Multi-table query combining permitted step-up table and ungranted table returns SQL_POLICY_DENIED first (no oracle)
        var (statusMultiDenied, bodyMultiDenied) = await fx.InvokeWebSqlAsync(
            fx.AgentAlice,
            "SELECT s.id FROM pg.hr.salaries s JOIN pg.hr.secret_ungranted u ON s.id = u.id");
        statusMultiDenied.ShouldBe(StatusCodes.Status403Forbidden);
        bodyMultiDenied.GetProperty("code").GetString().ShouldBe("SQL_POLICY_DENIED");

        // 9. View totalCount runs count + data in ONE HTTP request and succeeds with single-use approved ticket
        var viewJson = JsonSerializer.Serialize(new
        {
            sql,
            view = new { totalCount = true }
        });
        var (statusView1, bodyView1) = await fx.InvokeWebSqlRawAsync(fx.AgentAlice, viewJson);
        statusView1.ShouldBe(StatusCodes.Status403Forbidden);
        var viewTicket = bodyView1.GetProperty("ticketId").GetString()!;
        await fx.ApproveAsync(viewTicket, approverSid: "sec-approver");
        var (statusView2, bodyView2) = await fx.InvokeWebSqlRawAsync(fx.AgentAlice, viewJson, ticketId: viewTicket);
        statusView2.ShouldBe(StatusCodes.Status200OK);
        bodyView2.GetProperty("totalCount").GetInt64().ShouldBe(1);
    }

    [Fact]
    public async Task WebSql_Call_EnforcesStepUpOnUnderlyingTables_AfterVisibilityAndActiveCheck()
    {
        var fx = new HitLHttpTestFixture();
        const string callSql = "CALL hr_get_salaries()";

        // 1. Restricted token without ticket -> 403 STEP_UP_REQUIRED + ticketId
        var (status1, body1) = await fx.InvokeWebSqlAsync(fx.AgentAlice, callSql);
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 2. Approved ticket -> 200 OK
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeWebSqlAsync(fx.AgentAlice, callSql, ticketId: ticketId);
        status2.ShouldBe(StatusCodes.Status200OK);
        body2.GetProperty("rows").GetArrayLength().ShouldBe(1);

        // 3. Replay -> 403 denied
        var (statusReplay, bodyReplay) = await fx.InvokeWebSqlAsync(fx.AgentAlice, callSql, ticketId: ticketId);
        statusReplay.ShouldBe(StatusCodes.Status403Forbidden);
        bodyReplay.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");

        // 4. A token without a restricted scope is challenged too (#1720)
        var (statusHuman, bodyHuman) = await fx.InvokeWebSqlAsync(fx.HumanCarol, callSql);
        statusHuman.ShouldBe(StatusCodes.Status403Forbidden);
        bodyHuman.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");

        // 5. Procedure over ungranted table -> indistinguishable 404 (no STEP_UP_REQUIRED existence oracle)
        var (statusDenied, bodyDenied) = await fx.InvokeWebSqlAsync(fx.AgentAlice, "CALL hr_get_ungranted()");
        statusDenied.ShouldBe(StatusCodes.Status404NotFound);
        bodyDenied.GetProperty("code").GetString().ShouldNotBe("STEP_UP_REQUIRED");
        bodyDenied.TryGetProperty("ticketId", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task WebSql_Materialize_EnforcesStepUpAfterAbac_WithSingleUseBinding()
    {
        var fx = new HitLHttpTestFixture();
        const string sql = "SELECT id, salary FROM pg.hr.salaries";

        // 1. Materialize with Agent.Read without ticket -> 403 STEP_UP_REQUIRED + ticketId
        var (status1, body1) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, materialize: true);
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 2. Approved ticket -> 200 handle returned
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketId: ticketId, materialize: true);
        status2.ShouldBe(StatusCodes.Status200OK);
        body2.GetProperty("handle").GetString().ShouldNotBeNullOrWhiteSpace();

        // 3. Replay fails closed
        var (statusReplay, _) = await fx.InvokeWebSqlAsync(fx.AgentAlice, sql, ticketId: ticketId, materialize: true);
        statusReplay.ShouldBe(StatusCodes.Status403Forbidden);

        // 4. A token without a restricted scope is challenged too (#1720) and gets no handle
        var (statusHuman, bodyHuman) = await fx.InvokeWebSqlAsync(fx.HumanCarol, sql, materialize: true);
        statusHuman.ShouldBe(StatusCodes.Status403Forbidden);
        bodyHuman.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        bodyHuman.TryGetProperty("handle", out _).ShouldBeFalse();

        // 5. Ungranted table returns SQL_POLICY_DENIED (no STEP_UP_REQUIRED oracle)
        var (statusDenied, bodyDenied) = await fx.InvokeWebSqlAsync(fx.AgentAlice, "SELECT id FROM pg.hr.secret_ungranted", materialize: true);
        statusDenied.ShouldBe(StatusCodes.Status403Forbidden);
        bodyDenied.GetProperty("code").GetString().ShouldBe("SQL_POLICY_DENIED");
    }

    [Fact]
    public async Task RestDataApi_EnforcesStepUpAfterAbac_WithSingleUseBinding()
    {
        var fx = new HitLHttpTestFixture();

        // 1. Agent.Read without ticket -> 403 STEP_UP_REQUIRED + ticketId
        var (status1, body1) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable);
        status1.ShouldBe(StatusCodes.Status403Forbidden);
        body1.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");
        var ticketId = body1.GetProperty("ticketId").GetString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 2. Approved ticket -> 200 data returned
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var (status2, body2) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: ticketId);
        status2.ShouldBe(StatusCodes.Status200OK);
        body2.GetProperty("data").GetArrayLength().ShouldBe(1);

        // 3. Replay fails closed
        var (statusReplay, bodyReplay) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: ticketId);
        statusReplay.ShouldBe(StatusCodes.Status403Forbidden);
        bodyReplay.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");

        // 4. Wrong-table ticket rejected on SecretTable even for Alice
        var (_, otherChallenge) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.SecondSecretTable);
        var otherTicket = otherChallenge.GetProperty("ticketId").GetString()!;
        await fx.ApproveAsync(otherTicket, approverSid: "sec-approver");
        var (statusWrongTable, _) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: otherTicket);
        statusWrongTable.ShouldBe(StatusCodes.Status403Forbidden);

        // 5. A token without a restricted scope is challenged too (#1720)
        var (statusHuman, bodyHuman) = await fx.InvokeRestDataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable);
        statusHuman.ShouldBe(StatusCodes.Status403Forbidden);
        bodyHuman.GetProperty("code").GetString().ShouldBe("STEP_UP_REQUIRED");

        // 6. Ungranted table -> ACCESS_DENIED (no STEP_UP_REQUIRED oracle)
        var (statusDenied, bodyDenied) = await fx.InvokeRestDataAsync(fx.AgentAlice, HitLHttpTestFixture.UngrantedSecretTable);
        statusDenied.ShouldBe(StatusCodes.Status403Forbidden);
        bodyDenied.GetProperty("code").GetString().ShouldBe("ACCESS_DENIED");
        bodyDenied.TryGetProperty("ticketId", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task GraphQl_TreeAndFlatQueries_EnforceStepUpAndPreserveErrorExtensions()
    {
        var fx = new HitLHttpTestFixture();
        var treeRoot = new TreeQueryNode(HitLHttpTestFixture.SecretTable, ["id", "salary"]);

        // 1. Dynamic tree query without ticket -> HitLStepUpRequiredException -> ErrorSanitizingFilter emits STEP_UP_REQUIRED + ticketId
        var stepUpEx = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, treeRoot, opId: "op-1"));
        stepUpEx.TicketId.ShouldNotBeNullOrWhiteSpace();

        var sanitized = fx.ErrorSanitizingFilter.OnError(
            ErrorBuilder.New().SetMessage("raw").SetException(stepUpEx).Build());
        sanitized.Code.ShouldBe("STEP_UP_REQUIRED");
        sanitized.Message.ShouldBe(HitLStepUpRequiredException.FixedMessage);
        sanitized.Extensions.ShouldNotBeNull();
        sanitized.Extensions!["ticketId"].ShouldBe(stepUpEx.TicketId);

        // 2. Approved ticket -> returns rows cleanly
        await fx.ApproveAsync(stepUpEx.TicketId, approverSid: "sec-approver");
        using var doc = await fx.InvokeGraphQlTreeAsync(fx.AgentAlice, treeRoot, opId: "op-2", ticketId: stepUpEx.TicketId);
        doc.RootElement.GetArrayLength().ShouldBe(1);

        // 3. Replay on new operation -> fails closed with GatewayForbiddenException (never STEP_UP_REQUIRED)
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, treeRoot, opId: "op-3", ticketId: stepUpEx.TicketId));

        // 4. A token without a restricted scope is challenged too (#1720)
        await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.HumanCarol, treeRoot, opId: "op-4"));

        // 5. Ungranted table -> GatewayForbiddenException BEFORE HitL (no challenge created)
        var ungrantedRoot = new TreeQueryNode(HitLHttpTestFixture.UngrantedSecretTable, ["id"]);
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, ungrantedRoot, opId: "op-5"));

        // 6. Flat table query via GatewayExecutionService -> enforces same rule
        var flatEx = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable));
        await fx.ApproveAsync(flatEx.TicketId, approverSid: "sec-approver");
        var page = await fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: flatEx.TicketId);
        page.Rows.Count.ShouldBe(1);

        // 7. AggregateFailureMapper maps HitLStepUpRequiredException before GatewayForbiddenException
        var mappedAgg = AggregateFailureMapper.ForAggregate(flatEx)!;
        mappedAgg.Errors[0].Code.ShouldBe("STEP_UP_REQUIRED");
        mappedAgg.Errors[0].Extensions!["ticketId"].ShouldBe(flatEx.TicketId);
    }

    [Fact]
    public async Task OData_EntitySet_EnforcesStepUpAfterAbac_AndMetadataRemainsUnaffected()
    {
        var fx = new HitLHttpTestFixture();

        // 1. Service document for Agent.Read does NOT trigger step-up challenges
        var svcDoc = await fx.ODataHandler.GetServiceDocumentAsync("https://gw.test/odata", fx.AgentAlice, CancellationToken.None);
        svcDoc.ShouldNotBeNull();
        fx.ApprovalService.GetPendingTickets().ShouldBeEmpty();

        // 2. OData entity set query without ticket -> 403 STEP_UP_REQUIRED + ticketId
        var res1 = await fx.InvokeODataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable);
        res1.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        res1.ErrorCode.ShouldBe("STEP_UP_REQUIRED");
        var json1 = JsonSerializer.SerializeToElement(res1.Payload);
        var ticketId = json1.GetProperty("error").GetProperty("ticketId").GetString()!;
        ticketId.ShouldNotBeNullOrWhiteSpace();

        // 3. Approved ticket -> 200 OK with rows
        await fx.ApproveAsync(ticketId, approverSid: "sec-approver");
        var res2 = await fx.InvokeODataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: ticketId);
        res2.StatusCode.ShouldBe(StatusCodes.Status200OK);

        // 4. Replay -> 403 ACCESS_DENIED
        var resReplay = await fx.InvokeODataAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, ticketId: ticketId);
        resReplay.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        resReplay.ErrorCode.ShouldBe("ACCESS_DENIED");

        // 5. A token without a restricted scope is challenged too (#1720)
        var resHuman = await fx.InvokeODataAsync(fx.HumanCarol, HitLHttpTestFixture.SecretTable);
        resHuman.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        resHuman.ErrorCode.ShouldBe("STEP_UP_REQUIRED");

        // 6. Ungranted table -> 403 ACCESS_DENIED (no STEP_UP_REQUIRED oracle)
        var resDenied = await fx.InvokeODataAsync(fx.AgentAlice, HitLHttpTestFixture.UngrantedSecretTable);
        resDenied.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        resDenied.ErrorCode.ShouldNotBe("STEP_UP_REQUIRED");
    }
}
