namespace Autheris.Tests.Unit.Sql;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Audit;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// #1801: governed DML needs a transaction (affected-row cap, check option, write budget and pre-commit audit roll back), and Delta has
/// none. A DML statement on a Databricks source is refused as a policy decision before any connection, budget or intent record.
/// </summary>
[Trait("Category", "Security")]
public sealed class DatabricksDmlRefusalTests
{
    [Theory]
    [InlineData("INSERT INTO orders (id, amount, tenant_id) VALUES (1, 10, 'tenant_a')")]
    [InlineData("UPDATE orders SET amount = 1 WHERE id = 1")]
    [InlineData("DELETE FROM orders WHERE id = 1")]
    public async Task WebSqlDml_OnDatabricks_IsRefusedBeforeAnyConnection_AndAuditedAsPolicyDenial(string sql)
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("Databricks", sql);
        var h = GovernedSqlExecutorX1Tests.CreateHarness("Databricks");

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        h.Factory.ReceivedCalls().ShouldBeEmpty();                // no connection, so no transaction and no command
        h.Connection.Commands.ShouldBeEmpty();
        h.Connection.Transactions.ShouldBeEmpty();
        h.Audit.ShouldNotContain(e => e.EventType == AuditEventTypes.WebSqlDmlIntent);
        h.Audit.ShouldNotContain(e => e.EventType == AuditEventTypes.WebSqlDmlFailed);
        var rejected = h.Audit.ShouldHaveSingleItem();
        rejected.EventType.ShouldBe(AuditEventTypes.WebSqlDmlRejected);
        rejected.Decision.ShouldBe("DENY");
        using var details = JsonDocument.Parse(rejected.DetailsJson!);
        details.RootElement.GetProperty("denyCode").GetString().ShouldBe(DmlDenyCodes.DmlNotSupportedForSource);
        details.RootElement.GetProperty("reason").GetString().ShouldBe(DmlDenyCodes.DmlNotSupportedForSource);
    }

    [Fact]
    public async Task WebSqlDml_OnDatabricks_IsRefusedEvenWithoutAnAffectedRowCap()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("Databricks", "UPDATE orders SET amount = 1 WHERE id = 1");
        var h = GovernedSqlExecutorX1Tests.CreateHarness("Databricks", options: GovernedSqlExecutorX1Tests.Gateway("Databricks", maxAffectedRows: 0));

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled, dml: GovernedSqlExecutorX1Tests.Dml()));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        h.Factory.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    public async Task WebSqlRead_OnDatabricks_IsNotAffected()
    {
        var compiled = await GovernedSqlExecutorX1Tests.CompileAsync("Databricks", "SELECT id FROM orders");
        var h = GovernedSqlExecutorX1Tests.CreateHarness("Databricks");

        await GovernedSqlExecutorX1Tests.ExecuteAsync(h, compiled);

        h.Connection.Commands.ShouldHaveSingleItem().CommandText.ShouldBe(compiled.Sql);
    }

    [Fact]
    public void WebSqlRefusal_MapsTo403WithTheFixedMessage()
    {
        var ex = new WebSqlPolicyException("internal text with dbx_source", GovernedSqlErrorCodes.DmlNotSupportedForSource)
        {
            AuditDenyCode = DmlDenyCodes.DmlNotSupportedForSource
        };

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        mapped.Title.ShouldBe("DML is not supported on this data source: it has no transactional affected-row check.");
        mapped.Title.ShouldNotContain("dbx");
        DmlDenyCodes.Classify(ex).DenyCode.ShouldBe(DmlDenyCodes.DmlNotSupportedForSource);
    }

    [Fact]
    public void RefusalCode_IsIdenticalAcrossWebSqlRestAndGraphQl()
    {
        BoundedRowWriteErrorCodes.DmlNotSupportedForSource.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        DmlDenyCodes.DmlNotSupportedForSource.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        GovernedSqlErrorCodes.DmlNotSupportedForSource.ShouldBe("DML_NOT_SUPPORTED_FOR_SOURCE");
    }

    [Fact]
    public void GovernedDmlSupport_AdmitsOnlyTransactionalDialects()
    {
        var admitted = Enum.GetValues<TargetSqlDialect>().Where(GovernedDmlSupport.IsTransactional).ToArray();

        admitted.ShouldBe(
            [TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql, TargetSqlDialect.Oracle, TargetSqlDialect.DuckDb],
            ignoreOrder: true);
        GovernedDmlSupport.IsTransactional(TargetSqlDialect.Databricks).ShouldBeFalse();
        GovernedDmlSupport.IsTransactional((TargetSqlDialect)999).ShouldBeFalse();
    }
}
