namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The analysis reports the access level the execution applies: analysis and governed SQL service share one decision point here, as in the
/// host, and every verdict is compared with what the service answers for the same principal and statement.
/// </summary>
[Trait("Category", "Security")]
public sealed class QueryAnalysisExecutionLevelTests
{
    private const string Caller = "S-1-CALLER";
    private const string Group = "S-1-5-21-2080-1001";
    private const string AppScope = "Apps.Read";
    private static readonly TableIdentifier Orders = new("demo", "main", "orders");

    [Theory]
    [InlineData("SELECT order_id, note FROM demo.main.orders")]
    [InlineData("SELECT MAX(note) AS n FROM demo.main.orders")]
    [InlineData("SELECT order_id FROM demo.main.orders WHERE note = 'x'")]
    public async Task Unmask_grant_makes_the_statement_allowed(string sql)
    {
        using var env = new Env([DataGrant(Group, GranteeType.Group)], [UnmaskGrant(Group, GranteeType.Group)]);
        var caller = Principal(groups: [Group]);

        (await env.ExecutionAcceptsAsync(sql, caller)).ShouldBeTrue();
        var result = await env.AnalyzeAsync(sql, caller);

        QueryAnalysisVerdict.From(result).Label.ShouldBe("ALLOWED");
        result.AccessRequirements.MissingConsents.ShouldBeEmpty();
        result.ValidationReport.OutputColumns.ShouldAllBe(c => c.EffectiveAccessLevel == ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task Statement_that_returns_a_masked_column_is_allowed_and_names_it()
    {
        using var env = new Env([DataGrant(Caller)], []);
        const string output = "SELECT order_id, note FROM demo.main.orders";

        (await env.ExecutionAcceptsAsync(output, Principal())).ShouldBeTrue();
        var result = await env.AnalyzeAsync(output, Principal());

        var verdict = QueryAnalysisVerdict.From(result);
        (verdict.Label, verdict.ErrorCode, verdict.Message).ShouldBe(("ALLOWED", null, null));
        verdict.MaskedColumns.ShouldBe([new QueryMaskedColumn("demo.main.orders", "note")]);
        var exception = result.AccessRequirements.MaskedColumnExceptions.ShouldHaveSingleItem();
        (exception.Column, exception.RequestedLevel, exception.IsRequired).ShouldBe(("note", "READ_CLEARTEXT", false));
        QueryAnalysisVerdict.From(await env.AnalyzeAsync("SELECT order_id FROM demo.main.orders", Principal())).MaskedColumns.ShouldBeNull();
    }

    [Theory]
    [InlineData("WITH x AS (SELECT order_id, note FROM demo.main.orders) SELECT order_id, note FROM x")]
    [InlineData("WITH x AS (SELECT note AS n FROM demo.main.orders), y AS (SELECT n FROM x) SELECT * FROM y")]
    [InlineData("SELECT d.n FROM (SELECT o.note AS n FROM demo.main.orders o) d")]
    [InlineData("SELECT * FROM (SELECT * FROM demo.main.orders) d")]
    [InlineData("WITH x AS (SELECT CAST(order_id AS varchar) AS n FROM demo.main.orders UNION ALL SELECT note FROM demo.main.orders) SELECT n FROM x")]
    [InlineData("SELECT CAST(order_id AS varchar) AS note FROM demo.main.orders UNION ALL SELECT note FROM demo.main.orders")]
    [InlineData("SELECT CAST(order_id AS varchar) AS n FROM demo.main.orders UNION ALL SELECT n FROM (SELECT UPPER(note) AS n FROM demo.main.orders) d")]
    [InlineData("SELECT order_id, (SELECT note FROM demo.main.orders LIMIT 1) AS n FROM demo.main.orders")]
    public async Task Masked_column_that_reaches_the_output_through_a_nested_block_is_named(string sql)
    {
        using var env = new Env([DataGrant(Caller)], []);

        (await env.ExecutionAcceptsAsync(sql, Principal())).ShouldBeTrue();
        var verdict = QueryAnalysisVerdict.From(await env.AnalyzeAsync(sql, Principal()));
        verdict.Label.ShouldBe("ALLOWED");
        verdict.MaskedColumns.ShouldNotBeNull().ShouldContain(new QueryMaskedColumn("demo.main.orders", "note"));
    }

    [Theory]
    [InlineData("WITH x AS (SELECT order_id FROM demo.main.orders) SELECT * FROM x")]
    [InlineData("WITH orders AS (SELECT order_id AS note FROM demo.main.orders) SELECT note FROM orders")]
    [InlineData("SELECT d.order_id FROM (SELECT order_id FROM demo.main.orders) d")]
    public async Task Masked_column_that_no_block_selects_is_not_named(string sql)
    {
        using var env = new Env([DataGrant(Caller)], []);

        (await env.ExecutionAcceptsAsync(sql, Principal())).ShouldBeTrue();
        var verdict = QueryAnalysisVerdict.From(await env.AnalyzeAsync(sql, Principal()));

        (verdict.Label, verdict.MaskedColumns).ShouldBe(("ALLOWED", null));
    }

    [Theory]
    [InlineData("SELECT order_id, note FROM demo.main.orders WHERE note = 'x'", "FILTER_ON_MASKED_COLUMN")]
    [InlineData("SELECT note FROM demo.main.orders ORDER BY note", "FILTER_ON_MASKED_COLUMN")]
    [InlineData("SELECT a.note FROM demo.main.orders a JOIN demo.main.orders b ON a.note = b.note", null)]
    [InlineData("SELECT note, COUNT(*) AS n FROM demo.main.orders GROUP BY note", null)]
    [InlineData("SELECT MAX(note) AS n FROM demo.main.orders", "AGGREGATION_ON_MASKED_COLUMN")]
    public async Task Masked_column_that_the_statement_computes_with_is_denied_like_the_execution(string sql, string? code)
    {
        using var env = new Env([DataGrant(Caller)], []);

        (await env.ExecutionAcceptsAsync(sql, Principal())).ShouldBeFalse();
        var verdict = QueryAnalysisVerdict.From(await env.AnalyzeAsync(sql, Principal()));

        verdict.Allowed.ShouldBeFalse();
        verdict.MaskedColumns.ShouldBeNull();
        if (code is not null)
        {
            verdict.ErrorCode.ShouldBe(code);
        }
    }

    [Fact]
    public async Task Grant_that_one_statement_of_a_batch_needs_stays_required()
    {
        using var env = new Env([DataGrant(Caller)], []);

        var result = await env.Analysis.AnalyzeQueriesAsync(
            [
                QueryAnalysisItem.FromSql("SELECT note FROM demo.main.orders", dataSource: "demo", name: "output"),
                QueryAnalysisItem.FromSql("SELECT order_id FROM demo.main.orders WHERE note = 'x'", dataSource: "demo", name: "filter")
            ],
            Principal());

        result.AccessRequirements.MaskedColumnExceptions.ShouldHaveSingleItem().IsRequired.ShouldBeTrue();
        result.AccessRequirements.IsFullyAuthorized.ShouldBeFalse();
    }

    public static TheoryData<string> UnmaskGrantsThatDoNotCount => new() { "expired", "not_yet", "other_column", "other_grantee", "degraded_groups" };

    [Theory]
    [MemberData(nameof(UnmaskGrantsThatDoNotCount))]
    public async Task Unmask_grant_that_execution_ignores_is_ignored(string variant)
    {
        var now = DateTimeOffset.UtcNow;
        var grant = variant switch
        {
            "expired" => UnmaskGrant(Group, GranteeType.Group, from: now.AddDays(-2), to: now.AddMinutes(-1)),
            "not_yet" => UnmaskGrant(Group, GranteeType.Group, from: now.AddHours(1), to: now.AddDays(1)),
            "other_column" => UnmaskGrant(Group, GranteeType.Group, columns: ["order_id"]),
            "other_grantee" => UnmaskGrant("S-1-OTHER", GranteeType.Group),
            _ => UnmaskGrant(Group, GranteeType.Group)
        };
        using var env = new Env([DataGrant(Group, GranteeType.Group)], [grant]);
        var caller = Principal(groups: [Group], status: variant == "degraded_groups" ? GroupResolutionStatus.Degraded : GroupResolutionStatus.Complete);
        const string sql = "SELECT order_id FROM demo.main.orders WHERE note = 'x'";

        (await env.ExecutionAcceptsAsync(sql, caller)).ShouldBeFalse();
        var result = await env.AnalyzeAsync(sql, caller);

        QueryAnalysisVerdict.From(result).Allowed.ShouldBeFalse();
        (await env.AnalyzeAsync("SELECT note FROM demo.main.orders", caller)).ValidationReport.OutputColumns
            .ShouldNotContain(c => c.EffectiveAccessLevel == ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task Unmask_grant_alone_opens_nothing()
    {
        using var env = new Env([], [UnmaskGrant(Caller)]);

        var result = await env.AnalyzeAsync("SELECT order_id, note FROM demo.main.orders", Principal());

        var missing = result.AccessRequirements.MissingConsents.ShouldHaveSingleItem();
        missing.Column.ShouldBeNull();
        result.ValidationReport.OutputColumns.ShouldBeEmpty();
    }

    [Fact]
    public async Task Column_denied_by_the_grant_stays_unknown_under_an_unmask_grant()
    {
        using var env = new Env([DataGrant(Caller, rules: [Rule("order_id", ColumnAccessLevel.Clear), Rule("note", ColumnAccessLevel.Deny)])], [UnmaskGrant(Caller)]);

        var result = await env.AnalyzeAsync("SELECT order_id, note FROM demo.main.orders", Principal());

        result.ValidationReport.OutputColumns.ShouldNotContain(c => c.Column == "note");
        result.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownColumn && d.Column == "note");
    }

    [Fact]
    public async Task Target_scope_gets_the_level_of_an_execution_with_that_scope()
    {
        // The grant masks the column for the app scope; the same person sees it in clear without that scope.
        var rules = new[] { Rule("order_id", ColumnAccessLevel.Clear), Rule("note", ColumnAccessLevel.Clear), Rule("amount", ColumnAccessLevel.Clear), Rule("amount", ColumnAccessLevel.Mask, AppScope) };
        using var env = new Env([DataGrant(Caller, rules: rules)], [UnmaskGrant(Caller)]);
        const string amount = "SELECT order_id FROM demo.main.orders WHERE amount = 1";
        const string note = "SELECT order_id, note FROM demo.main.orders";

        QueryAnalysisVerdict.From(await env.AnalyzeAsync(amount, Principal())).Allowed.ShouldBeTrue();
        QueryAnalysisVerdict.From(await env.AnalyzeAsync(amount, Principal(), AppScope)).Allowed.ShouldBeFalse();
        (await env.ExecutionAcceptsAsync(amount, Principal(scope: AppScope))).ShouldBeFalse();

        QueryAnalysisVerdict.From(await env.AnalyzeAsync(note, Principal(), AppScope)).Allowed.ShouldBeTrue();
        (await env.ExecutionAcceptsAsync(note, Principal(scope: AppScope))).ShouldBeTrue();
    }

    [Fact]
    public async Task Table_readable_by_its_protection_class_needs_no_grant()
    {
        using var env = new Env([], [], tableClass: ProtectionClass.Public);
        const string sql = "SELECT order_id, amount FROM demo.main.orders";

        (await env.ExecutionAcceptsAsync(sql, Principal())).ShouldBeTrue();
        QueryAnalysisVerdict.From(await env.AnalyzeAsync(sql, Principal())).Allowed.ShouldBeTrue();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Approver_or_administrator_without_read_access_is_not_told_that_the_query_runs(bool administrator)
    {
        var ownership = new InMemoryContainerOwnership();
        if (!administrator)
        {
            ownership.AssignOwner(Orders, new ContainerOwnerEntry { AdSid = new Sid(Caller), IsActive = true });
        }

        using var env = new Env([], [], ownership: ownership);
        var caller = Principal(roles: administrator ? ["GovernanceAdmin"] : []);

        var graphQl = await env.Analysis.AnalyzeQueriesAsync([QueryAnalysisItem.FromGraphQl("{ orders { order_id note missing } }")], caller);

        QueryAnalysisVerdict.From(graphQl).Allowed.ShouldBeFalse();
        graphQl.AccessRequirements.MissingTableGrants.ShouldHaveSingleItem().RequestedLevel.ShouldBe("READ");
        // They may see the catalog entry, so the columns are still checked by name.
        graphQl.ValidationReport.Diagnostics.Where(d => d.Code == QueryDiagnosticCodes.UnknownColumn).ShouldHaveSingleItem().Column.ShouldBe("missing");
        graphQl.ValidationReport.OutputColumns.ShouldAllBe(c => c.EffectiveAccessLevel == ColumnAccessLevel.Deny);
        (await env.ExecutionAcceptsAsync("SELECT order_id FROM demo.main.orders", caller)).ShouldBeFalse();
    }

    [Fact]
    public async Task Owner_grant_reads_classified_columns_but_never_credentials()
    {
        var owner = DataGrant(Group, GranteeType.Group, rules: [], source: ConsentGrantSource.Owner);
        using var env = new Env([owner], []);
        var caller = Principal(groups: [Group]);

        var result = await env.AnalyzeAsync("SELECT order_id, note, secret FROM demo.main.orders", caller);

        result.ValidationReport.OutputColumns.Single(c => c.Column == "note").EffectiveAccessLevel.ShouldBe(ColumnAccessLevel.Clear);
        result.ValidationReport.OutputColumns.Single(c => c.Column == "secret").EffectiveAccessLevel.ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task Table_refused_in_spite_of_a_grant_is_denied_for_every_kind_of_query()
    {
        using var env = new Env([DataGrant(Caller)], []);
        var caller = Principal(status: GroupResolutionStatus.Degraded);

        var result = await env.Analysis.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromProcedure(new ProcedureDefinition("p", "p", "main.p", ProcedureMode.Read, "demo", [], [], ProcedureRlsMode.SessionContext, null, [], [], 30) { ReferencedTables = ["demo.main.orders"] })],
            caller);

        QueryAnalysisVerdict.From(result).ErrorCode.ShouldBe("SQL_POLICY_DENIED");
    }

    private static ConsentColumnRule Rule(string column, ColumnAccessLevel level, params string[] scopes) =>
        new() { ColumnName = column, AccessLevel = level, ApplicableScopes = scopes };

    private static Consent DataGrant(
        string grantee, GranteeType type = GranteeType.User, ConsentColumnRule[]? rules = null, ConsentGrantSource source = ConsentGrantSource.ConsentRequest) => new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = Orders,
            Effect = ConsentEffect.Allow,
            GranteeType = type,
            GranteeSid = new Sid(grantee),
            GrantSource = source,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = rules ?? [Rule("order_id", ColumnAccessLevel.Clear), Rule("note", ColumnAccessLevel.Clear)]
        };

    private static Consent UnmaskGrant(
        string grantee, GranteeType type = GranteeType.User, DateTimeOffset? from = null, DateTimeOffset? to = null, string[]? columns = null) => new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = Orders,
            Effect = ConsentEffect.Allow,
            GranteeType = type,
            GranteeSid = new Sid(grantee),
            GrantKind = PermissionGrantKind.Unmask,
            TargetColumns = columns ?? ["note"],
            ValidFrom = from ?? DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = to ?? DateTimeOffset.UtcNow.AddDays(1)
        };

    private static ClaimsPrincipal Principal(
        string[]? groups = null, string[]? roles = null, string? scope = null, GroupResolutionStatus status = GroupResolutionStatus.Complete)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, Caller),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(status)
        };
        claims.AddRange((groups ?? []).Select(IdentityClaimIssuers.CreateGroupSidClaim));
        claims.AddRange((roles ?? []).Select(r => new Claim(ClaimTypes.Role, r)));
        if (scope is not null)
        {
            claims.Add(new Claim("scp", scope));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    /// <summary>Catalog with a PII column <c>note</c> and a CREDENTIALS column <c>secret</c>, one decision point for analysis and execution.</summary>
    private sealed class Env : IDisposable
    {
        private readonly UnmaskGrantResolver _unmask;
        private readonly GovernedSqlExecutionService _governed;

        public QueryAnalysisService Analysis { get; }

        public Env(Consent[] dataGrants, Consent[] unmaskGrants, ProtectionClass tableClass = ProtectionClass.Confidential, InMemoryContainerOwnership? ownership = null)
        {
            var tables = new InMemoryTableMetadataRepository([Table()]);
            var consents = new InMemoryConsentRepository(dataGrants);
            var unmaskStore = new FakeConsentRepository();
            unmaskStore.ReplaceConsentsAsync([], unmaskGrants, new Sid(Caller), "seed", default!).GetAwaiter().GetResult();
            _unmask = new UnmaskGrantResolver(unmaskStore, new GovernanceEpochProvider(new FixedEpochStore()));
            var options = Options.Create(new GatewayOptions
            {
                WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "demo", DefaultMaxRows = 100, MaxAllowedRows = 500 }
            });
            var typed = GovernedTestSupport.TypedPolicies() with
            {
                ClassificationResolver = new Autheris.Application.Policy.Classification.ClassificationAccessResolver(new Autheris.Application.Sql.Masking.SqlDataMaskingProvider(options))
            };
            var decisionPoint = new AccessDecisionPoint(
                options,
                new ConsentResolutionService(),
                consents,
                typedPolicies: typed,
                protectionProvider: new FixedProtection(tableClass),
                unmaskResolver: _unmask);
            _governed = GovernedSqlExecutionServiceFactory.Create(
                options,
                new InMemoryAuditLogRepository(),
                executionGuard: GovernedTestSupport.Guard,
                tableRepository: tables,
                policyFactory: GovernedTestSupport.PolicyFactory(tables),
                typedPolicies: typed,
                environment: new TestHostEnvironment("Development"),
                logger: NullLogger<GovernedSqlExecutionService>.Instance,
                consentRepository: consents,
                accessDecisionPoint: decisionPoint);
            Analysis = new QueryAnalysisService(
                tables,
                consents,
                decisionPoint,
                new InMemoryAuditLogRepository(),
                dataOwnershipRepository: ownership,
                queryAnalysisSettings: Options.Create(new QueryAnalysisSettings { AllowedTargetScopes = [AppScope] }),
                compileCheck: new GovernedSqlCompileParityCheck(_governed));
        }

        public Task<QueryAnalysisResult> AnalyzeAsync(string sql, ClaimsPrincipal caller, string? targetScope = null) =>
            Analysis.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, "demo", "q")], caller, targetPrincipal: null, targetScope);

        public async Task<bool> ExecutionAcceptsAsync(string sql, ClaimsPrincipal caller)
        {
            try
            {
                await _governed.ValidateAsync(sql, caller, "demo", CancellationToken.None);
                return true;
            }
            catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out _) || ex is UnauthorizedAccessException)
            {
                return false;
            }
        }

        public void Dispose() => _unmask.Dispose();

        private static TableMetadata Table()
        {
            static ColumnClassification Of(string column, string code) => new() { TableColumnId = column, Code = code, Source = "TEST" };
            return new TableMetadata
            {
                Identifier = Orders,
                Table = new Table
                {
                    Id = Guid.NewGuid(), SourceName = "demo", SchemaName = "main", TableName = "orders", SourceType = "PostgreSQL",
                    DataSourceType = DataSourceType.Sql, IsActive = true
                },
                Columns =
                [
                    new TableColumn { ColumnName = "order_id", DataType = "integer" },
                    new TableColumn { ColumnName = "amount", DataType = "integer" },
                    new TableColumn { ColumnName = "note", DataType = "text" },
                    new TableColumn { ColumnName = "secret", DataType = "text" }
                ],
                PrimaryKeyColumns = ["order_id"],
                ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["note"] = [Of("note", ClassificationScopes.PiiCode)],
                    ["secret"] = [Of("secret", ClassificationScopes.CredentialsCode)]
                },
                ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
                {
                    ["note"] = new MaskingRule { RuleType = "REDACT" },
                    ["secret"] = new MaskingRule { RuleType = "REDACT" }
                }
            };
        }
    }

    private sealed class FixedProtection(ProtectionClass tableClass) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
                OwnerGroupSid: null,
                tableClass,
                tableClass,
                TableMaskCategory: null,
                new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase)
                {
                    ["note"] = new ColumnProtection(tableClass, ClassificationScopes.PiiCode),
                    ["secret"] = new ColumnProtection(tableClass, ClassificationScopes.CredentialsCode)
                },
                CatalogVisibilityMode.OnRequest));
    }

    private sealed class FixedEpochStore : IGovernanceEpochStore
    {
        public Task<long> GetEpochAsync(CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(CancellationToken ct = default) => Task.FromResult(2L);
    }
}
