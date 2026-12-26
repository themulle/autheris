using System.Security.Claims;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>
/// Issue #1726: a declarative row filter whose value does not fit its operator was stored and then turned every query on the table into an
/// error. Every literal row filter now passes the shared operator and value rules before anything is read or written, in plan and apply mode.
/// </summary>
[Trait("Category", "Security")]
public sealed class DeclarativeRowFilterValidationTests
{
    private const string Marker = "MARKER1726";

    private static readonly TableIdentifier Orders = new("default", "sales", "orders");

    private static ClaimsPrincipal Admin() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"), new Claim(ClaimTypes.Role, "GovernanceAdmin")], "test"));

    private static InMemoryTableMetadataRepository Tables() => new(new TableMetadata
    {
        Table = new Table { Id = Guid.NewGuid() },
        Identifier = Orders,
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "region" }, new TableColumn { ColumnName = "code", DataType = "varchar" }, new TableColumn { ColumnName = "day", DataType = "date" }],
    });

    private static DeclarativeConsentManifest Manifest(params DeclarativeRowFilter[] filters) => new("1",
    [
        new DeclarativeConsentPolicy("default", "sales", "orders", "Group", "S-1-5-21-GROUP-1726", "Allow",
            RowFilters: filters, Description: "test grant justification", ValidUntil: DateTimeOffset.UtcNow.AddDays(30)),
    ]);

    public static TheoryData<string, string, string> InvalidFilters => new()
    {
        { "EQ with an array", "EQ", "[\"EU\"]" },
        { "IN with a scalar", "IN", "\"EU\"" },
        { "IN with an empty array", "IN", "[]" },
        { "IN with a nested array", "IN", "[[\"EU\"]]" },
        { "invalid JSON", "EQ", "{\"EU\"" },
        { "operator the decision path does not render", "=", "\"EU\"" },
        { "unknown operator", "BETWEEN", "\"EU\"" },
        { "missing value", "EQ", "" },
    };

    [Theory]
    [MemberData(nameof(InvalidFilters))]
    public async Task Apply_RejectsAnInvalidRowFilter_AndWritesNothing(string because, string op, string valueJson)
    {
        var repo = new FakeConsentRepository();
        var audit = new InMemoryAuditLogRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, audit);

        var ex = await Should.ThrowAsync<DeclarativeManifestValidationException>(
            () => svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region", op, "string", valueJson))));

        ex.PolicyIndex.ShouldBe(0, because);
        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter, because);
        ex.Message.ShouldNotContain(Marker);
        ex.Message.ShouldNotContain("EU");
        repo.ReplaceCalls.ShouldBe(0);
        repo.Active(DateTimeOffset.UtcNow).ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    /// <summary>The value is judged with the type of the column and the effect of the policy, in a dry run too.</summary>
    [Theory]
    [InlineData("day", "EQ", "\"soon\"", "Allow", false)]
    [InlineData("day", "EQ", "\"2024-10-01\"", "Allow", true)]
    [InlineData("day", "LIKE", "\"2024%\"", "Allow", false)]
    [InlineData("code", "GTE", "1000", "Allow", false)]
    [InlineData("code", "EQ", "5", "Allow", true)]
    [InlineData("code", "EQ", "5", "Deny", false)]
    public async Task ValueThatDoesNotFitTheColumn_IsRejected(string column, string op, string valueJson, string effect, bool accepted)
    {
        var svc = new DeclarativeConsentApplyService(Tables(), new FakeConsentRepository(), new InMemoryAuditLogRepository());
        var manifest = Manifest(new DeclarativeRowFilter(column, op, "string", valueJson));
        manifest = manifest with { Policies = [manifest.Policies[0] with { Effect = effect }] };

        var error = await Record.ExceptionAsync(() => svc.ApplyManifestAsync(Admin(), manifest, dryRun: true));

        if (accepted)
        {
            error.ShouldBeNull();
        }
        else
        {
            error.ShouldBeOfType<DeclarativeManifestValidationException>().Violation.ShouldBe(DeclarativeManifestViolation.RowFilterValue);
        }
    }

    [Fact]
    public async Task EqWithArray_IsRejected()
    {
        var svc = new DeclarativeConsentApplyService(Tables(), new FakeConsentRepository(), new InMemoryAuditLogRepository());

        var ex = await Should.ThrowAsync<DeclarativeManifestValidationException>(
            () => svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region", "EQ", "string", "[\"EU\"]"))));

        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter);
    }

    [Fact]
    public async Task InWithScalar_IsRejected()
    {
        var svc = new DeclarativeConsentApplyService(Tables(), new FakeConsentRepository(), new InMemoryAuditLogRepository());

        var ex = await Should.ThrowAsync<DeclarativeManifestValidationException>(
            () => svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region", "IN", "string", "\"EU\""))));

        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter);
    }

    [Fact]
    public async Task InvalidJson_IsRejected()
    {
        var svc = new DeclarativeConsentApplyService(Tables(), new FakeConsentRepository(), new InMemoryAuditLogRepository());

        var ex = await Should.ThrowAsync<DeclarativeManifestValidationException>(
            () => svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region", "EQ", "string", "\"EU"))));

        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter);
    }

    [Fact]
    public async Task InjectionInColumnIdentifier_IsRejected_WithoutEchoingIt()
    {
        var repo = new FakeConsentRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, new InMemoryAuditLogRepository());

        var ex = await Should.ThrowAsync<DeclarativeManifestValidationException>(
            () => svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region) OR (1=1 --" + Marker, "EQ", "string", "\"EU\""))));

        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter);
        ex.Message.ShouldNotContain(Marker);
        repo.Active(DateTimeOffset.UtcNow).ShouldBeEmpty();
    }

    // Ordinary text with a quote, SQL words, a statement separator and a comment marker: values are bound or escaped, never spliced.
    private const string HostileLookingText = "O'Brien and Research OR 1=1; -- DROP TABLE x";

    [Fact]
    public async Task ValueWithQuotesAndSqlWords_IsAccepted_AndRenderedAsOneSafeLiteral()
    {
        var repo = new FakeConsentRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, new InMemoryAuditLogRepository());
        var valueJson = System.Text.Json.JsonSerializer.Serialize(HostileLookingText);

        var result = await svc.ApplyManifestAsync(Admin(), Manifest(new DeclarativeRowFilter("region", "EQ", "string", valueJson)));

        result.Applied.ShouldBe(1);
        var consent = repo.Active(DateTimeOffset.UtcNow).Single();
        consent.RowFilters.Single().ValueJson.ShouldBe(valueJson);

        // Text path: exactly one predicate whose right side is the whole value as one escaped literal.
        var decision = new Autheris.Application.Services.ConsentResolutionService().ResolveAccess(
            consent.GranteeSid!.Value, new HashSet<Sid> { consent.GranteeSid!.Value }, new HashSet<string>(), Orders, [consent], DatabaseDialect.SqlServer);
        decision.IsAllowed.ShouldBeTrue();
        decision.CombinedRowFilterSql.ShouldBe($"{DatabaseDialect.SqlServer.QuoteIdentifier("region")} = 'O''Brien and Research OR 1=1; -- DROP TABLE x'");

        // Parameterized path: one bound parameter carrying the raw value; the SQL text contains none of it.
        var bound = new Autheris.Application.Services.RowFilterSqlBuilder().BuildCombinedRowFilterParameterized([consent], [], DatabaseDialect.SqlServer);
        bound.Parameters.Count.ShouldBe(1);
        bound.Parameters.Values.Single().ShouldBe(HostileLookingText);
        bound.Sql.ShouldNotBeNull().ShouldNotContain("Brien");
        bound.Sql.ShouldNotContain("DROP");
    }

    [Fact]
    public async Task DenyWithQuotesAndSqlWords_IsAccepted_AndExcludesOnlyThatValue()
    {
        var repo = new FakeConsentRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, new InMemoryAuditLogRepository());
        var valueJson = System.Text.Json.JsonSerializer.Serialize(HostileLookingText);
        var manifest = new DeclarativeConsentManifest("1",
        [
            new DeclarativeConsentPolicy("default", "sales", "orders", "Group", "S-1-5-21-GROUP-1726", "Allow",
                Description: "test grant justification", ValidUntil: DateTimeOffset.UtcNow.AddDays(30)),
            new DeclarativeConsentPolicy("default", "sales", "orders", "Group", "S-1-5-21-GROUP-1726-DENY", "Deny",
                RowFilters: [new DeclarativeRowFilter("region", "IN", "string", $"[\"EU\",{valueJson}]")],
                Description: "test deny justification", ValidUntil: DateTimeOffset.UtcNow.AddDays(30)),
        ]);

        (await svc.ApplyManifestAsync(Admin(), manifest)).Applied.ShouldBe(2);

        var consents = repo.Active(DateTimeOffset.UtcNow);
        var groups = consents.Select(c => c.GranteeSid!.Value).ToHashSet();
        var decision = new Autheris.Application.Services.ConsentResolutionService().ResolveAccess(
            new Sid("S-1-5-21-USER-1726"), groups, new HashSet<string>(), Orders, consents.ToList(), DatabaseDialect.SqlServer);

        decision.IsAllowed.ShouldBeTrue();
        decision.CombinedRowFilterSql.ShouldBe($"NOT ({DatabaseDialect.SqlServer.QuoteIdentifier("region")} IN ('EU', 'O''Brien and Research OR 1=1; -- DROP TABLE x'))");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PlanMode_RejectsTheSameFilter_AndWritesNothing(bool dryRunApply)
    {
        var repo = new FakeConsentRepository();
        var audit = new InMemoryAuditLogRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, audit);
        var manifest = Manifest(new DeclarativeRowFilter("region", "EQ", "string", "[\"EU\"]"));

        var ex = dryRunApply
            ? await Should.ThrowAsync<DeclarativeManifestValidationException>(() => svc.ApplyManifestAsync(Admin(), manifest, dryRun: true))
            : await Should.ThrowAsync<DeclarativeManifestValidationException>(() => svc.ValidateAndDiffAsync(Admin(), manifest));

        ex.Violation.ShouldBe(DeclarativeManifestViolation.RowFilter);
        repo.ReplaceCalls.ShouldBe(0);
        repo.DirectCreateCalls.ShouldBe(0);
        repo.Active(DateTimeOffset.UtcNow).ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task ValidManifest_StillApplies()
    {
        var repo = new FakeConsentRepository();
        var svc = new DeclarativeConsentApplyService(Tables(), repo, new InMemoryAuditLogRepository());

        var result = await svc.ApplyManifestAsync(Admin(), Manifest(
            new DeclarativeRowFilter("region", "EQ", "string", "\"EU\""),
            new DeclarativeRowFilter("region", "IN", "string", "[\"EU\",\"UK\"]"),
            new DeclarativeRowFilter("id", "GT", "int", "0"),
            new DeclarativeRowFilter("region", "EQ", "string", "[]", "USER_ATTRIBUTE", "region")));

        result.Applied.ShouldBe(1);
        var stored = repo.Active(DateTimeOffset.UtcNow).Single().RowFilters;
        stored.Count.ShouldBe(4);
        stored.ShouldContain(f => f.Operator == "EQ" && f.ValueJson == "\"EU\"");
        stored.ShouldContain(f => f.Operator == "IN" && f.ValueJson == "[\"EU\",\"UK\"]");
    }
}
