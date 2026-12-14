using Autheris.Tests.Unit.Policy;
namespace Autheris.Tests.Unit.Sql;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.GraphQL;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>DML authorization: every write target is denied until a dedicated write decision exists; policy dependency tables are refused first.</summary>
[Trait("Category", "Security")]
public sealed class WebSqlDmlGuardTests
{
    private static ClaimsPrincipal Principal(params string[] roles)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, "S-1-5-21-DML-WRITER"), new("scp", "Sql.Write") };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")));
    }

    private static Task Run(GovernedSqlExecutionService service, ClaimsPrincipal user, string sql) =>
        service.ExecuteGovernedQueryAsync(new GovernedSqlQueryRequest(sql, Transport: SqlTransports.WebSql), user, (_, _) => Task.CompletedTask);

    [Theory]
    [InlineData("WebSqlWriter")]
    [InlineData("WebSqlWriter", "GatewayAdmin")]
    [InlineData("WebSqlWriter", "GovernanceAdmin")]
    public async Task SEC_36_SP3a_01_Dml_is_refused_for_every_role_while_no_write_decision_exists(params string[] roles)
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: false);

        await Should.ThrowAsync<WebSqlTableDeniedException>(() => Run(service, Principal(roles), "DELETE FROM orders WHERE id = 1"));

        (await fixture.ScalarAsync("SELECT COUNT(*) FROM orders")).ShouldBe(7);
    }

    [Fact]
    public async Task SEC_36_SP3a_Dml_on_row_filter_dependency_table_is_refused()
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: false, withDependency: true);

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => Run(service, Principal("WebSqlWriter"), "DELETE FROM consents WHERE id = 1"));

        // The dependency refusal carries its own code, so the later deny-all decision cannot mask a broken guard.
        ex.ShouldNotBeOfType<WebSqlTableDeniedException>();
        ex.Code.ShouldBe(GovernedSqlErrorCodes.PolicyViolation);
    }

    [Fact]
    public async Task SEC_36_ORDER_02_Dependency_refusal_holds_against_a_permissive_write_decision()
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: true, withDependency: true);

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => Run(service, Principal("WebSqlWriter"), "DELETE FROM consents WHERE id = 1"));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.PolicyViolation);
    }

    [Fact]
    public void SEC_36_ORDER_02_Dependency_guard_matches_by_resolved_table_only()
    {
        var policies = new[] { SecuredTreeHarness.ExistsPolicy() };

        DmlPolicyDependencyGuard.IsReadByRowPolicy(policies, new TableIdentifier("default", "main", "consents"), "default").ShouldBeTrue();
        DmlPolicyDependencyGuard.IsReadByRowPolicy(policies, new TableIdentifier("default", "main", "orders"), "default").ShouldBeFalse();
        DmlPolicyDependencyGuard.IsReadByRowPolicy([null], new TableIdentifier("default", "main", "consents"), "default").ShouldBeFalse();
    }

    [Fact]
    public async Task SEC_36_SP3a_Dependency_held_by_a_table_without_columns_is_still_refused()
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: true, columnlessHolder: true);

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() => Run(service, Principal("WebSqlWriter"), "DELETE FROM consents WHERE id = 1"));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.PolicyViolation);
    }

    [Fact]
    public async Task SEC_36_ORDER_01_Write_decision_denies_dml_on_a_plain_table()
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: false, plainTable: true);

        await Should.ThrowAsync<WebSqlTableDeniedException>(() => Run(service, Principal("WebSqlWriter"), "DELETE FROM plain WHERE id = 1"));
    }

    // The DML parser does not accept these multi-table shapes at all (rejected before any table is resolved), which is fail-closed.
    [Theory]
    [InlineData("UPDATE orders SET amount = 0 FROM plain WHERE orders.id = plain.id")]
    [InlineData("DELETE FROM orders USING plain WHERE orders.id = plain.id")]
    [InlineData("WITH p AS (SELECT id FROM plain) DELETE FROM orders WHERE id IN (SELECT id FROM p)")]
    public async Task SEC_36_SP3b_01_Unsupported_multi_table_dml_shapes_are_rejected_without_executing(string sql)
    {
        await using var fixture = await BypassSemanticsAndDmlGuardrailTests.DmlFixture.CreateAsync();
        var service = BypassSemanticsAndDmlGuardrailTests.CreateDmlService(fixture, permissiveWrite: true, plainTable: true);

        await Should.ThrowAsync<System.ArgumentException>(() => Run(service, Principal("WebSqlWriter"), sql));

        (await fixture.ScalarAsync("SELECT COUNT(*) FROM orders")).ShouldBe(7);
    }
}
