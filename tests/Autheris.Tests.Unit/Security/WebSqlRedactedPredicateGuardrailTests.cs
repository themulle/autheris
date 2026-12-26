namespace Autheris.Tests.Unit.Security;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Befund 3.6 / Wunsch 8: WHERE, HAVING and ORDER BY on denied or statically masked columns used to run against the
/// replacement value (NULL or '***'): text comparisons silently returned 0 rows, numeric comparisons failed with 500.
/// Such predicates are now rejected up front with a policy violation (403).
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlRedactedPredicateGuardrailTests
{

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-WEBSQL-USER")            ],
            "Test")));

    private static TableMetadata CreateTable(string table) => new()
    {
        Identifier = new TableIdentifier("default", "dbo", table),
        Table = new Table { TableName = table, SchemaName = "dbo", SourceType = "SqlServer" },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "email", DataType = "varchar" },
            new TableColumn { ColumnName = "salary", DataType = "int" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>
        {
            ["email"] = new() { RuleType = "REDACT", Replacement = "***" }
        }
    };

    /// <param name="redacted">Tables whose <c>email</c> is masked and <c>salary</c> denied; all other tables see every column in clear.</param>
    private static GovernedSqlExecutionService CreateService(Dictionary<string, TableMetadata> tables, ISet<string> redacted)
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var id = ci.Arg<TableIdentifier>();
                return Task.FromResult(tables.TryGetValue(id.TableName, out var t) ? t : null);
            });

        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(Array.Empty<Consent>()));

        var resolution = Substitute.For<IConsentResolutionService>();
        resolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>())
            .Returns(ci =>
            {
                var tableId = ci.ArgAt<TableIdentifier>(3);
                bool isRedacted = redacted.Contains(tableId.TableName);
                var columnAccess = new Dictionary<string, ColumnAccessLevel>
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["tenant_id"] = ColumnAccessLevel.Clear,
                    ["email"] = isRedacted ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear,
                    ["salary"] = isRedacted ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear
                };
                return TableAccessDecision.Allowed(tableId, columnAccess, null, hasUnconstrainedColumnAllow: false);
            });

        Microsoft.Extensions.Hosting.IHostEnvironment env = new TestHostEnvironment("Development");

        return global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 500 } }), global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: global::Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(repo), typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            connectionFactory: null,
            clientIpResolver: null,
            environment: env,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            secretProvider: null);
    }

    private static GovernedSqlExecutionService CreateSingleTableService() =>
        CreateService(
            new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["people"] = CreateTable("people") },
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "people" });

    [Theory]
    [InlineData("SELECT id FROM dbo.people WHERE email = 'anna@example.com'", "email")]
    [InlineData("SELECT id FROM dbo.people WHERE email LIKE 'a%'", "email")]
    [InlineData("SELECT id FROM dbo.people p WHERE p.salary > 5000", "salary")]
    [InlineData("SELECT id FROM dbo.people WHERE id = 1 AND salary IS NOT NULL", "salary")]
    [InlineData("SELECT id, COUNT(*) FROM dbo.people GROUP BY id HAVING MAX(salary) > 1", "salary")]
    [InlineData("SELECT id FROM dbo.people ORDER BY email", "email")]
    [InlineData("SELECT id FROM dbo.people p ORDER BY p.salary DESC", "salary")]
    [InlineData("SELECT id FROM dbo.people WHERE id IN (SELECT id FROM dbo.people WHERE salary > 1)", "salary")]
    [InlineData("SELECT COUNT(*) FILTER (WHERE email = 'anna@example.com') FROM dbo.people", "email")]
    [InlineData("SELECT id, row_number() OVER (ORDER BY salary) FROM dbo.people", "salary")]
    [InlineData("SELECT id FROM dbo.people WHERE people.email = 'a'", "email")]
    [InlineData("SELECT id FROM dbo.people WHERE dbo.people.email = 'a'", "email")]
    [InlineData("SELECT id FROM dbo.people WHERE \"dbo\".\"people\".email = 'a'", "email")]
    [InlineData("SELECT id FROM dbo.people ORDER BY dbo.\"people\".salary", "salary")]
    public async Task Predicate_OnRedactedColumn_IsRejectedWithPolicyViolation(string sql, string column)
    {
        var service = CreateSingleTableService();

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        ex.Message.ShouldContain($"'{column}'");
        ex.Message.ShouldContain("filter predicate (WHERE/HAVING/ORDER BY)");
    }

    [Theory]
    [InlineData("SELECT id, email FROM dbo.people")]
    [InlineData("SELECT id, email FROM dbo.people WHERE id > 10 ORDER BY id")]
    [InlineData("SELECT id, COUNT(*) FROM dbo.people GROUP BY id HAVING COUNT(*) > 1")]
    public async Task RedactedColumn_OnlyProjected_IsAllowed(string sql)
    {
        var service = CreateSingleTableService();

        var rewritten = await service.RewriteSqlAsync(sql, CreateUser());

        rewritten.ShouldNotBeNull();
    }

    [Fact]
    public async Task QualifiedPredicate_OnClearColumnOfOtherTable_WithSameName_IsRejectedFailClosed()
    {
        // X1 (ast-stricter, kept fail closed): the compiler's masked-column guard matches the column NAME against every table of the
        // statement that has a mask, so a clear column of another table with the same name is rejected as well. The legacy rewriter
        // resolved the qualifier. Refining the guard is a follow-up (documented in the plan log); it must never become looser.
        var tables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
        {
            ["people"] = CreateTable("people"),
            ["contacts"] = CreateTable("contacts"),
        };
        var service = CreateService(tables, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "people" });

        string sql = "SELECT c.id FROM dbo.contacts c JOIN dbo.people p ON c.id = p.id WHERE c.email = 'anna@example.com' ORDER BY c.salary";
        var ex = await Should.ThrowAsync<System.Security.SecurityException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Code.ShouldBe("FILTER_ON_MASKED_COLUMN");
    }

    [Fact]
    public async Task QualifiedPredicate_OnRedactedColumnInJoinedQuery_IsRejected()
    {
        var tables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
        {
            ["people"] = CreateTable("people"),
            ["contacts"] = CreateTable("contacts"),
        };
        var service = CreateService(tables, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "people" });

        string sql = "SELECT c.id FROM dbo.contacts c JOIN dbo.people p ON c.id = p.id WHERE p.email = 'anna@example.com'";
        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        ex.Message.ShouldContain("people");
    }

    // #322 (SEC-RG-04): a window over a masked column is denied before execution with the window code; plain ORDER BY keeps the policy violation.
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("SELECT id, row_number() OVER (ORDER BY email) FROM dbo.people")]
    [InlineData("SELECT id, row_number() OVER (PARTITION BY email ORDER BY id) FROM dbo.people")]
    [InlineData("SELECT id, rank() OVER (PARTITION BY p.email) FROM dbo.people p")]
    [InlineData("SELECT id, rank() OVER w FROM dbo.people WINDOW w AS (ORDER BY email)")]
    public async Task WindowOverMasked_ThrowsMaskedAggregation(string sql)
    {
        var service = CreateSingleTableService();

        var ex = await Should.ThrowAsync<System.Security.SecurityException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe("AGGREGATION_ON_MASKED_COLUMN");
        ex.Message.ShouldNotContain("email");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("SELECT id, row_number() OVER (PARTITION BY salary) FROM dbo.people")]
    [InlineData("SELECT id, row_number() OVER (ORDER BY salary) FROM dbo.people")]
    public async Task WindowPartitionOnDeniedColumn_Denied(string sql)
    {
        var service = CreateSingleTableService();

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldNotBe("AGGREGATION_ON_MASKED_COLUMN");
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task PlainOrderByMasked_StaysPolicyViolation()
    {
        var service = CreateSingleTableService();

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.RewriteSqlAsync("SELECT id FROM dbo.people ORDER BY email", CreateUser()));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Code.ShouldBe("FILTER_ON_MASKED_COLUMN");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("SELECT id, row_number() OVER (ORDER BY email) FROM dbo.people", "AGG")]
    [InlineData("SELECT id, row_number() OVER (PARTITION BY email) FROM dbo.people", "AGG")]
    [InlineData("SELECT id, row_number() OVER (ORDER BY salary) FROM dbo.people", "DENY")]
    [InlineData("SELECT id FROM dbo.people ORDER BY email", "FILTER")]
    public void ExecutorGuard_WindowOverMaskedOrDenied_DeniedBeforeExecution(string sql, string expected)
    {
        var table = CreateTable("people");
        var metadata = TrinoSqlEngine.FastSqlEngine.Default.Analyze(sql.AsMemory());
        var target = metadata.ReferencedTables[0];
        var decision = TableAccessDecision.Allowed(
            table.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["tenant_id"] = ColumnAccessLevel.Clear,
                ["email"] = ColumnAccessLevel.Mask,
                ["salary"] = ColumnAccessLevel.Deny
            });

        var ex = Should.Throw<System.Security.SecurityException>(() =>
            GovernedSqlExecutionService.EnforceMaskedColumnGuardrails(target, table, decision, metadata));

        switch (expected)
        {
            case "AGG": ex.ShouldBeOfType<TrinoSqlEngine.MaskedAggregationException>(); break;
            case "DENY": ex.ShouldBeOfType<WebSqlTableDeniedException>(); break;
            default: ex.ShouldBeOfType<WebSqlPolicyException>(); break;
        }
    }

    // #320 (SEC-RG-01): a catalog the caller may not use answers exactly like an unknown table (single-catalog path).
    [Trait("Category", "Security")]
    [Theory]
    [InlineData("SELECT id FROM nosuchsource.dbo.people")]
    [InlineData("SELECT id FROM dbo.nosuchtable")]
    public async Task UnknownSourceAndUnknownTable_SameStatusCodeMessage(string sql)
    {
        var service = CreateSingleTableService();

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.RewriteSqlAsync(sql, CreateUser()));

        ex.ShouldBeOfType<WebSqlTableDeniedException>();
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe("SQL_POLICY_DENIED");
        mapped.Title.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage("SQL_POLICY_DENIED"));
    }
}
