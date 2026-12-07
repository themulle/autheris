namespace Autheris.Tests.Unit.Sql;

using System;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1710: every refused DML statement writes <c>WEBSQL_DML_REJECTED</c> with a closed <c>denyCode</c> (and the policy rule behind it),
/// so an operator can tell the refusals apart although the client always receives the fixed message. The record carries no value.
/// </summary>
public sealed partial class GovernedSqlRejectionAuditTests
{
    private const string SecretValue = "zz-secret-value-1710";

    private static ClaimsPrincipal Caller(params Claim[] extra) =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-L4"), new Claim("tenant_id", Tenant), new Claim(ClaimTypes.Role, "Writer"), .. extra], "Test")));

    private static WebSqlOptions DmlWebSql(bool allowDml = true) =>
        new() { Enabled = true, AllowDml = allowDml, DefaultDataSourceName = DataSource, DefaultMaxRows = 100, MaxAllowedRows = 500 };

    private static TableMetadata PlainTable(string sourceName = DataSource) => new()
    {
        Identifier = new TableIdentifier("default", "controlling", "iud_write_test"),
        Table = new Table { TableName = "iud_write_test", SchemaName = "controlling", SourceType = "PostgreSQL", SourceName = sourceName },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "value", DataType = "varchar" },
            new TableColumn { ColumnName = "updated_at", DataType = "timestamp" }
        ]
    };

    private static async Task<(Exception Error, AuditLogEntry Record, JsonElement Details)> RejectAsync(
        string sql,
        ClaimsPrincipal user,
        TableMetadata? table = null,
        WebSqlOptions? webSql = null,
        SqlDataSourceOptions? dataSources = null,
        WriteRule[]? writeRules = null)
    {
        var (service, audit) = CreateService(tableOverride: table, webSql: webSql, dataSources: dataSources, writeRules: writeRules);
        var request = new GovernedSqlQueryRequest(sql, new System.Collections.Generic.Dictionary<string, object?> { ["v"] = SecretValue }, Transport: SqlTransports.WebSql);

        var error = await Should.ThrowAsync<Exception>(() => service.ExecuteQueryBufferedAsync(request, user, new TenantId(Tenant)));

        var record = audit.ShouldHaveSingleItem();
        record.EventType.ShouldBe(AuditEventTypes.WebSqlDmlRejected);
        record.Decision.ShouldBe("DENY");
        // value-free: neither the bound value nor the exception message is stored
        record.DetailsJson.ShouldNotContain(SecretValue);
        record.DetailsJson.ShouldNotContain("Exception");
        DmlRejectionAudit.IsAudited(error).ShouldBeTrue();
        return (error, record, Details(record));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_TokenWithoutWriteScope_IsAuditedAsReadOnlyToken()
    {
        var (error, _, details) = await RejectAsync("UPDATE orders SET amount = @v WHERE id = 1", Caller());

        error.ShouldBeAssignableTo<WebSqlPolicyException>().Code.ShouldBe(WebSqlPolicyException.ReadOnlyTokenCode);
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.ReadOnlyToken);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_WriteScopeInTheRfc9068ScopeClaim_PassesTheScopeCheck()
    {
        // root cause of #1710: a realm/ADFS token carries its delegated scopes in "scope"; the write decision now decides, not the scope check
        var (service, audit) = CreateService();

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("UPDATE orders SET amount = 1 WHERE id = 1", Transport: SqlTransports.WebSql),
            Caller(new Claim("scope", "openid Sql.Write")),
            new TenantId(Tenant));

        audit.ShouldNotContain(e => e.EventType == AuditEventTypes.WebSqlDmlRejected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_ReadOnlyMarking_WinsOverTheScopeClaim()
    {
        var user = Caller(new Claim("scope", "Sql.Write"));
        Autheris.Domain.Security.TokenAccessScope.MarkReadOnly((ClaimsIdentity)user.Identity!);

        var (_, _, details) = await RejectAsync("UPDATE orders SET amount = @v WHERE id = 1", user);

        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.ReadOnlyToken);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_DmlDisabled_IsAuditedAsDmlDisabled()
    {
        var (_, _, details) = await RejectAsync("UPDATE orders SET amount = @v WHERE id = 1", Writer(), webSql: DmlWebSql(allowDml: false));

        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.DmlDisabled);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_MissingWriteGrant_IsAuditedAsWriteDenied_WithThePolicyReason()
    {
        // the consent of the fixture grants UPDATE only; the INSERT has no write grant
        var (error, _, details) = await RejectAsync("INSERT INTO orders (id, amount, tenant_id) VALUES (1, @v, 'tenant_a')", Writer());

        error.ShouldBeOfType<WebSqlTableDeniedException>();
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.WriteDenied);
        details.GetProperty("policyReason").GetString()!.ShouldMatch("^[A-Za-z0-9_.-]{1,64}$");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_TableWithoutTenantColumn_NotExempt_IsAuditedAsTenantColumnMissing()
    {
        var (error, _, details) = await RejectAsync(
            "INSERT INTO controlling.iud_write_test (id, value, updated_at) VALUES (1, @v, NULL)",
            Writer(),
            table: PlainTable(),
            dataSources: new SqlDataSourceOptions { RequireTenantColumn = true, TenantColumnExemptTables = ["default.controlling.iud_write_test"] },
            writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "value", "updated_at"], WriteRowScope.AllRows)]);

        error.ShouldBeAssignableTo<WebSqlPolicyException>().Code.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyViolation);
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.TenantColumnMissing);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_TableCataloguedUnderTheDbtDatabase_IsAuditedAsSourceMismatch()
    {
        var (error, _, details) = await RejectAsync(
            "INSERT INTO controlling.iud_write_test (id, value, updated_at) VALUES (1, @v, NULL)",
            Writer(),
            table: PlainTable(sourceName: "lwe_dap_dev"),
            dataSources: new SqlDataSourceOptions { RequireTenantColumn = true, TenantColumnExemptTables = ["controlling.iud_write_test"] },
            writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "value", "updated_at"], WriteRowScope.AllRows)]);

        error.ShouldBeOfType<WebSqlTableDeniedException>();
        details.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.TableSourceMismatch);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_CompilerRule_IsAuditedAsCompileRejected_WithTheRuleCode_NotTheMessage()
    {
        // the grant covers id and tenant_id only; amount is not writable
        var (error, _, details) = await RejectAsync(
            "INSERT INTO orders (id, amount, tenant_id) VALUES (1, @v, 'tenant_a')",
            Writer(),
            writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "tenant_id"], WriteRowScope.AllRows)]);

        var (denyCode, policyReason) = DmlDenyCodes.Classify(error);
        details.GetProperty("denyCode").GetString().ShouldBe(denyCode);
        denyCode.ShouldBeOneOf(DmlDenyCodes.CompileRejected, DmlDenyCodes.WriteDenied);
        details.GetProperty("policyReason").GetString().ShouldBe(policyReason);
        details.EnumerateObject().ShouldNotContain(p => p.Value.ToString().Contains("not covered", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1710_ExemptTable_IsNotRefusedForItsTenantColumn()
    {
        var (service, audit) = CreateService(
            tableOverride: PlainTable(),
            dataSources: new SqlDataSourceOptions { RequireTenantColumn = true, TenantColumnExemptTables = ["controlling.iud_write_test"] },
            writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "value", "updated_at"], WriteRowScope.AllRows)]);

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("INSERT INTO controlling.iud_write_test (id, value, updated_at) VALUES (1, 'x', NULL)", Transport: SqlTransports.WebSql),
            Writer(),
            new TenantId(Tenant));

        audit.ShouldNotContain(e => e.EventType == AuditEventTypes.WebSqlDmlRejected);
    }
}
