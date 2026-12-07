namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class McpQuerySqlProcedureCallTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("CALL auftraege_im_gebiet(gebiet => 'Nord')")]
    [InlineData("EXEC auftraege_im_gebiet")]
    [InlineData("CALL auftraege_im_gebiet(); SELECT 1")]
    [InlineData("CALL auftraege_im_gebiet(/* comment */ @g)")]
    public async Task QuerySql_CallWithInlineLiteralOrInvalidSyntax_FailsClosedWithSyntaxError(string badSql)
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Procedure service must never be called."));

        var (guardrail, _, audit, sqlService, _) = CreatePipeline(registry, proc);
        var args = JsonSerializer.Serialize(new { sql = badSql });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());

        result.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(result).ShouldBe("SQL_SYNTAX_ERROR");
        proc.CallCount.ShouldBe(0);
        sqlService.CallCount.ShouldBe(0);
        audit.Entries.ShouldContain(e => e.Decision == "DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallWhenUnderlyingTableRestricted_EnforcesHitLStepUp()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var restrictedMeta = ActiveTable(OrdersTable, classification: "RESTRICTED");
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(["auftrag_id"], [new Dictionary<string, object?> { ["auftrag_id"] = 99 }], 1, false, 1)));

        var (guardrail, _, _, _, hitl) = CreatePipeline(
            registry,
            proc,
            tables: [restrictedMeta],
            options: EnabledOptions(hitlEnabled: true));

        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @gebiet)",
            parameters = new Dictionary<string, object?> { ["gebiet"] = "Nord" }
        });

        var blocked = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session(sid: "S-1-5-REQUESTER"));

        blocked.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(blocked).ShouldBe(McpErrorCodes.StepUpRequired);
        proc.CallCount.ShouldBe(0);

        var ticketId = McpErrorEnvelopeAssert.Error(blocked.ContentJson).GetProperty("ticketId").GetString()!;
        var approved = await hitl.ApproveStepUpRequestAsync(
            ticketId,
            new HitLApproverContext("S-1-5-APPROVER", ["S-1-5-APPROVER"], TestTenant.Value!));
        approved.IsApproved.ShouldBeTrue();

        var allowed = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args, ApprovalTicketId: ticketId),
            Session(sid: "S-1-5-REQUESTER"));

        allowed.IsSuccess.ShouldBeTrue();
        proc.CallCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallUnknownUnauthorizedInactiveAndNoConsent_IndistinguishableWithoutOracle()
    {
        var secret = MakeRegionProcedure("secret_proc", SecretTable);
        var inactive = MakeRegionProcedure("inactive_proc", InactiveTable);
        var consentDenied = MakeRegionProcedure("no_consent_proc", OrdersTable);
        var registry = ActiveRegistry(secret, inactive, consentDenied);

        var inactiveMeta = ActiveTable(InactiveTable, isActive: false);

        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new KeyNotFoundException("Not visible."));

        var (guardrail, _, _, _, _) = CreatePipeline(
            registry,
            proc,
            decide: req => req.Object.Identifier.Equals(SecretTable)
                ? TableAccessDecision.Denied(req.Object.Identifier, "DENIED")
                : TableAccessDecision.Allowed(req.Object.Identifier, new Dictionary<string, ColumnAccessLevel>()),
            tables: [ActiveTable(OrdersTable), ActiveTable(SecretTable), inactiveMeta]);

        async Task<string> RunAsync(string name)
        {
            var args = JsonSerializer.Serialize(new
            {
                sql = $"CALL {name}(gebiet => @g)",
                parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
            });
            var res = await guardrail.ExecuteToolWithGuardrailAsync(
                new McpToolCallRequest(McpDatasetTools.QuerySql, args),
                Session());
            res.IsSuccess.ShouldBeFalse();
            McpErrorEnvelopeAssert.Code(res).ShouldBe(McpErrorCodes.ResourceNotFound);
            return res.ContentJson;
        }

        var unknownJson = await RunAsync("unknown_proc");
        var secretJson = await RunAsync("secret_proc");
        var inactiveJson = await RunAsync("inactive_proc");
        var consentJson = await RunAsync("no_consent_proc");

        secretJson.ShouldBe(unknownJson);
        inactiveJson.ShouldBe(unknownJson);
        consentJson.ShouldBe(unknownJson);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallWhenProceduresDisabledOrServiceMissing_FailsClosedWithPolicyDenied()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must not execute when disabled."));
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
        });

        var disabledOpts = EnabledOptions(proceduresEnabled: false);
        var (disabledGuardrail, disabledHandler, _, sqlDisabled, _) = CreatePipeline(registry, proc, options: disabledOpts);

        var guardrailRes = await disabledGuardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());
        guardrailRes.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(guardrailRes).ShouldBe("SQL_POLICY_DENIED");
        proc.CallCount.ShouldBe(0);
        sqlDisabled.CallCount.ShouldBe(0);

        var handlerDisabledJson = await disabledHandler.ExecuteToolAsync(QuerySqlTool, args, Session());
        McpErrorEnvelopeAssert.Code(handlerDisabledJson).ShouldBe("SQL_POLICY_DENIED");

        // Null IProcedureExecutionService directly on handler fails closed with SQL_POLICY_DENIED even if switch is enabled.
        var (_, noServiceHandler, _, _, _) = CreatePipeline(registry, procedureService: null);
        var noServiceJson = await noServiceHandler.ExecuteToolAsync(QuerySqlTool, args, Session());
        McpErrorEnvelopeAssert.Code(noServiceJson).ShouldBe("SQL_POLICY_DENIED");

        // Null registry in guardrail fails closed even if option flag is true.
        var (noRegistryGuardrail, _, _, _, _) = CreatePipeline(registry, proc, wireRegistryIntoGuardrail: false);
        var noRegistryRes = await noRegistryGuardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());
        noRegistryRes.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(noRegistryRes).ShouldBe("SQL_POLICY_DENIED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallWithReservedOrMissingParameters_AndReadOnlyWriteProcedure_FailsClosedUniformly()
    {
        var secret = MakeRegionProcedure("secret_missing", SecretTable);
        var write = MakeRegionProcedure("write_orders", OrdersTable, ProcedureMode.Write);
        var registry = ActiveRegistry(MakeRegionProcedure(), write, secret);
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never execute."));

        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc);

        var reservedArgs = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @__rls_ks_tenant)",
            parameters = new Dictionary<string, object?> { ["__rls_ks_tenant"] = "t2" }
        });
        var reservedRes = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, reservedArgs),
            Session());
        reservedRes.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(reservedRes).ShouldBe("SQL_POLICY_VIOLATION");

        // Missing bound placeholder gives identical SQL_PARAMETER_MISSING across unknown and unauthorized procedures (zero oracle).
        var (oracleGuardrail, _, _, _, _) = CreatePipeline(
            registry,
            proc,
            decide: req => req.Object.Identifier.Equals(SecretTable)
                ? TableAccessDecision.Denied(req.Object.Identifier, "DENIED")
                : TableAccessDecision.Allowed(req.Object.Identifier, new Dictionary<string, ColumnAccessLevel>()),
            tables: [ActiveTable(OrdersTable), ActiveTable(SecretTable)]);

        var missingUnknown = await oracleGuardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, """{"sql":"CALL no_such_proc(@p)"}"""),
            Session());
        var missingDenied = await oracleGuardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, """{"sql":"CALL secret_missing(@p)"}"""),
            Session());
        missingUnknown.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(missingUnknown).ShouldBe("SQL_PARAMETER_MISSING");
        missingDenied.ContentJson.ShouldBe(missingUnknown.ContentJson);

        // Read-only MCP session invoking write procedure is rejected with RESOURCE_NOT_FOUND without executing proc.
        var writeArgs = JsonSerializer.Serialize(new
        {
            sql = "CALL write_orders(gebiet => @g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
        });
        var writeRes = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, writeArgs),
            Session(readOnly: true));
        writeRes.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(writeRes).ShouldBe(McpErrorCodes.ResourceNotFound);
        proc.CallCount.ShouldBe(0);
    }

    private static string WriteCallArgs() => JsonSerializer.Serialize(new
    {
        sql = "CALL write_orders(gebiet => @g)",
        parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
    });

    private static GovernedProcedureResult OneRowResult() =>
        new(["auftrag_id"], [new Dictionary<string, object?> { ["auftrag_id"] = 1 }], 1, false, 1);

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallWriteProcedure_WhenDmlDisallowed_FailsClosedLikeUnknown()
    {
        var registry = ActiveRegistry(MakeRegionProcedure("write_orders", OrdersTable, ProcedureMode.Write));
        var proc = new StubProcedureExecutionService((name, _, _, _) =>
            name == "no_such_proc"
                ? throw new KeyNotFoundException("Not visible.")
                : throw new InvalidOperationException("Must never execute."));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc, options: EnabledOptions(allowDml: false));

        var unknown = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, WriteCallArgs().Replace("write_orders", "no_such_proc")),
            Session());
        var write = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, WriteCallArgs()),
            Session());

        write.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(write).ShouldBe(McpErrorCodes.ResourceNotFound);
        write.ContentJson.ShouldBe(unknown.ContentJson);
        proc.CallCount.ShouldBe(1); // only the unknown-procedure probe reaches the service
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallWriteProcedure_WhenDmlAllowed_Executes()
    {
        var registry = ActiveRegistry(MakeRegionProcedure("write_orders", OrdersTable, ProcedureMode.Write));
        var proc = new StubProcedureExecutionService((_, _, _, _) => Task.FromResult(OneRowResult()));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc, options: EnabledOptions(allowDml: true));

        var res = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, WriteCallArgs()),
            Session());

        res.IsSuccess.ShouldBeTrue();
        proc.CallCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_ReadOnlyHint_ConsistentWithWriteProcedureGate()
    {
        McpToolAnnotations.For(McpDatasetTools.QuerySql, readOnlySession: false, sqlDmlAllowed: false).ReadOnly.ShouldBeTrue();

        var registry = ActiveRegistry(MakeRegionProcedure("write_orders", OrdersTable, ProcedureMode.Write));
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never execute."));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc, options: EnabledOptions(allowDml: false));

        var res = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, WriteCallArgs()),
            Session(readOnly: false));

        res.IsSuccess.ShouldBeFalse();
        proc.CallCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallResultAboveRowCap_IsTruncatedToCap()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (var i = 0; i < 500; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["auftrag_id"] = i });
        }

        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(["auftrag_id"], rows, 500, false, 1)));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc, options: EnabledOptions(maxResultRows: 100));
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
        });

        var res = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());

        res.IsSuccess.ShouldBeTrue();
        using var doc = JsonDocument.Parse(res.ContentJson);
        doc.RootElement.GetProperty("rows").GetArrayLength().ShouldBe(100);
        doc.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(100);
        doc.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_CallMaskedProcedureResult_ReportsMaskedColumns()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var proc = new StubProcedureExecutionService((_, _, _, _) => Task.FromResult(new GovernedProcedureResult(
            ["auftrag_id", "kunde_email"],
            [new Dictionary<string, object?> { ["auftrag_id"] = 42, ["kunde_email"] = "***" }],
            1,
            false,
            1,
            HasMaskedValues: true,
            ColumnDescriptions:
            [
                new Autheris.Application.Sql.SqlResultColumn("auftrag_id", typeof(int)),
                new Autheris.Application.Sql.SqlResultColumn("kunde_email", typeof(string))
            ],
            MaskedColumns: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "kunde_email" })));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc);
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
        });

        var res = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());

        res.IsSuccess.ShouldBeTrue();
        res.IsMasked.ShouldBeTrue();
        using var doc = JsonDocument.Parse(res.ContentJson);
        var cols = doc.RootElement.GetProperty("columns");
        cols[0].GetProperty("masked").GetBoolean().ShouldBeFalse();
        cols[1].GetProperty("masked").GetBoolean().ShouldBeTrue();
        doc.RootElement.GetProperty("rows")[0].GetProperty("kunde_email").GetString().ShouldBe("***");
    }

    private static StubProcedureExecutionService StepUpRaisingProcedure() =>
        new((_, _, _, _) => throw new Autheris.Domain.Exceptions.HitLStepUpRequiredException(
            "tkt-0003abcd", new Autheris.Domain.Common.TableIdentifier("salesdb", "sales", "auftraege")));

    private static void ShouldBeStepUpWithTicketAndNoRows(McpToolCallResult result)
    {
        result.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(result).ShouldBe(McpErrorCodes.StepUpRequired);
        var error = McpErrorEnvelopeAssert.Error(result.ContentJson);
        error.GetProperty("ticketId").GetString().ShouldBe("tkt-0003abcd");
        error.GetProperty("challengeId").GetString().ShouldBe("tkt-0003abcd");
        error.GetProperty("message").GetString().ShouldBe(McpErrorCodes.FixedMessage(McpErrorCodes.StepUpRequired));
        result.ContentJson.ShouldNotContain("\"rows\"");
        result.ContentJson.ShouldNotContain("auftraege");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_Call_ExecutionTimeStepUp_ReturnsTicketWithoutRows()
    {
        var proc = StepUpRaisingProcedure();
        var (guardrail, _, _, _, _) = CreatePipeline(ActiveRegistry(MakeRegionProcedure()), proc);
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @gebiet)",
            parameters = new Dictionary<string, object?> { ["gebiet"] = "Nord" }
        });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());

        proc.CallCount.ShouldBe(1);
        ShouldBeStepUpWithTicketAndNoRows(result);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CallProcedure_ExecutionTimeStepUp_ReturnsTicketWithoutRows()
    {
        var proc = StepUpRaisingProcedure();
        var (guardrail, _, _, _, _) = CreatePipeline(ActiveRegistry(MakeRegionProcedure()), proc);
        var args = JsonSerializer.Serialize(new { procedure_name = "auftraege_im_gebiet", arguments = new { gebiet = "Nord" } });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.CallProcedure, args), Session());

        proc.CallCount.ShouldBe(1);
        ShouldBeStepUpWithTicketAndNoRows(result);
    }
}
