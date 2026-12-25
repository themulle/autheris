namespace Autheris.Tests.Unit.Policy.RowScopes;

using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

/// <summary>
/// Grants, access profiles, write rules and hard row policies are compiled on their own and combined per table. Every value stays bound to its
/// own parameter, and a grant that does not cover a table neither gives nor takes anything there.
/// </summary>
[Trait("Category", "Security")]
public sealed class SeparateRowPolicyMergeTests
{
    private static readonly Sid User = new("S-1-5-21-USER-1");
    private static readonly TableIdentifier Orders = new("prod", "sales", "orders");
    private static readonly TableIdentifier Invoices = new("prod", "sales", "invoices");

    [Theory]
    [InlineData("client_scope", "org_scope")]
    [InlineData("client_scope", "client_scope")] // the same policy with two values
    public async Task Read_with_a_scoped_grant_and_a_scoped_profile_binds_both_values(string grantPolicy, string profilePolicy)
    {
        var pdp = Pdp([Grant(Orders, scope: Scope(grantPolicy, "EU"))], [Profile(Scope(profilePolicy, "ACME"))]);

        var decision = await pdp.DecideAsync(Request(Table(Orders)));

        decision.IsAllowed.ShouldBeTrue(string.Join(';', decision.DeniedReasons));
        BoundValues(decision).ShouldBe(["ACME", "EU"]);
    }

    [Fact]
    public async Task Catalog_batch_with_a_scoped_grant_and_a_scoped_profile_decides_every_table()
    {
        var pdp = Pdp([Grant(Orders, scope: Scope("client_scope", "EU")), Grant(Invoices)], [Profile(Scope("org_scope", "ACME"))]);

        (await pdp.DecideAllowedManyAsync(Subject(), [Table(Orders), Table(Invoices)])).ShouldBe([true, true]);
    }

    [Fact]
    public async Task Grants_with_different_columns_and_a_scoped_profile_use_one_name_per_value_in_rows_and_cells()
    {
        var pdp = Pdp(
            [Grant(Orders, ["id"], Scope("client_scope", "EU")), Grant(Orders, ["id", "amount"], Scope("client_scope", "US"))],
            [Profile(Scope("org_scope", "ACME"))]);

        var decision = await pdp.DecideAsync(Request(Table(Orders)));

        decision.IsAllowed.ShouldBeTrue(string.Join(';', decision.DeniedReasons));
        var cells = decision.PerCellColumns.ShouldBeOfType<PerCellColumnPolicy>().TypedPolicy;
        var all = new Dictionary<string, object?>();
        foreach (var predicate in cells.Signatures.Select(static s => s.Scope)
                     .Append(cells.NarrowingPredicate!)
                     .Append(((PolicyPredicateRowPolicy)decision.RowPolicy!).Predicate))
        {
            foreach (var (name, value) in predicate.Parameters)
            {
                // The statement binds all of them together: one name has one value.
                all.TryAdd(name, value.Value);
                all[name].ShouldBe(value.Value, name);
            }
        }

        all.Values.Distinct().Order().ShouldBe(["ACME", "EU", "US"]);
    }

    [Fact]
    public async Task Write_with_scopes_from_grant_profile_and_two_write_rules_binds_every_value()
    {
        var grant = Grant(Orders, scope: Scope("client_scope", "GRANT"));
        grant.WriteRules =
        [
            new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["amount"], WriteRowScope.OwnRows, RowFilter: [Scope("client_scope", "RULE-1")]),
            new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["region"], WriteRowScope.OwnRows, RowFilter: [Scope("client_scope", "RULE-2")])
        ];
        var pdp = Pdp([grant], [Profile(Scope("client_scope", "PROFILE"))]);

        var decision = await pdp.DecideAsync(Request(Table(Orders), "amount", "region"));

        decision.IsAllowed.ShouldBeTrue(string.Join(';', decision.DeniedReasons));
        BoundValues(decision).ShouldBe(["GRANT", "PROFILE", "RULE-1", "RULE-2"]);
    }

    [Fact]
    public async Task Policies_that_cannot_be_combined_deny_only_their_own_table()
    {
        var pdp = Pdp([Grant(Orders, scope: Scope("client_scope", "EU")), Grant(Invoices, scope: Scope("client_scope", "EU"))], [], conflictOn: Orders);

        var decision = await pdp.DecideAsync(Request(Table(Orders)));
        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(static r => r.Code == "ROW_POLICY_CONFLICT");
        decision.EvaluatedByPdp.ShouldBeTrue();
        (await pdp.DecideAllowedManyAsync(Subject(), [Table(Orders), Table(Invoices)])).ShouldBe([false, true]);
        (await pdp.DecideManyAsync(Subject(), [Table(Orders), Table(Invoices)], AccessOperation.Read, AccessTransport.WebSql))
            .Select(static d => d.IsAllowed).ShouldBe([false, true]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Grant_that_does_not_cover_the_table_changes_nothing(bool otherGrantIsScoped)
    {
        var covering = Grant(Orders, ["id", "region"], otherGrantIsScoped ? Scope("client_scope", "EU") : null);
        var alone = await Pdp([covering], []).DecideAsync(Request(Table(Orders)));

        // The added grant has no column rules, and its scope needs a column the table does not have.
        var both = await Pdp([covering, Grant(Orders, scope: Scope("department_scope", "HR"))], []).DecideAsync(Request(Table(Orders)));

        both.IsAllowed.ShouldBeTrue(string.Join(';', both.DeniedReasons));
        foreach (var column in Table(Orders).Columns.Select(static c => c.ColumnName).Append("not_in_catalog"))
        {
            both.GetEffectiveColumnAccess(column, Table(Orders)).ShouldBe(alone.GetEffectiveColumnAccess(column, Table(Orders)), column);
        }

        both.HasUnconstrainedColumnAllow.ShouldBe(alone.HasUnconstrainedColumnAllow);
        both.Grants.ShouldBe(alone.Grants);
        both.Reasons.ShouldBe(alone.Reasons);
        both.CombinedRowFilterSql.ShouldBe(alone.CombinedRowFilterSql);
        both.PerCellColumns.ShouldBeNull();
    }

    [Fact]
    public async Task Grant_that_does_not_cover_the_table_leaves_no_trace_next_to_two_unfiltered_grants()
    {
        Consent[] covering = [Grant(Orders, ["id", "region"]), Grant(Orders, ["id", "amount"])];
        var alone = await Pdp(covering, []).DecideAsync(Request(Table(Orders)));
        var uncovered = Grant(Orders, ["client_id"], Scope("department_scope", "HR"));
        uncovered.RowFilters = [new ConsentRowFilter { Id = Guid.NewGuid(), ColumnName = "org_id", Operator = "EQ", ValueType = "string", ValueJson = "\"ACME\"" }];

        var both = await Pdp([.. covering, uncovered], []).DecideAsync(Request(Table(Orders)));

        both.IsAllowed.ShouldBeTrue(string.Join(';', both.DeniedReasons));
        foreach (var column in Table(Orders).Columns.Select(static c => c.ColumnName))
        {
            both.GetEffectiveColumnAccess(column, Table(Orders)).ShouldBe(alone.GetEffectiveColumnAccess(column, Table(Orders)), column);
        }

        both.GetEffectiveColumnAccess("amount", Table(Orders)).ShouldBe(ColumnAccessLevel.Clear);
        both.PerCellColumns.ShouldBeNull();
        both.RowPolicy.ShouldBeNull();
        both.CombinedRowFilterSql.ShouldBeNullOrEmpty();
        both.Reasons.ShouldNotContain(r => r.SourceId == uncovered.Id.ToString("D") || r.SourceId == uncovered.RowFilters[0].Id.ToString("D"));
    }

    [Fact]
    public async Task Column_that_an_unfiltered_grant_clears_does_not_depend_on_the_row()
    {
        var decision = await Pdp([Grant(Orders, ["id", "region"]), Grant(Orders, ["id", "amount"], Scope("client_scope", "EU"))], []).DecideAsync(Request(Table(Orders)));

        decision.GetEffectiveColumnAccess("region", Table(Orders)).ShouldBe(ColumnAccessLevel.Clear);
        decision.RowDependentColumns!.ShouldBe(["amount"]);
        decision.PerCellColumns.ShouldNotBeNull();
        decision.RowPolicy.ShouldBeNull("the unfiltered grant gives every row");
    }

    [Fact]
    public async Task Stored_result_is_not_compatible_after_a_filter_was_added_as_text_to_a_typed_policy()
    {
        var before = await Pdp([Grant(Orders, scope: Scope("client_scope", "EU"))], []).DecideAsync(Request(Table(Orders)));
        before.RowPolicy.ShouldNotBeNull();
        var after = before.WithAdditionalRowFilter("region = 'NORTH'");
        var snapshot = Autheris.Application.Sql.Services.TablePolicySnapshots.Capture(Table(Orders), before);

        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(snapshot, before, Table(Orders)).ShouldBeTrue();
        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(snapshot, after, Table(Orders)).ShouldBeFalse();
        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(
            Autheris.Application.Sql.Services.TablePolicySnapshots.Capture(Table(Orders), after), before, Table(Orders)).ShouldBeFalse();
    }

    [Fact]
    public async Task Write_with_a_second_grant_that_does_not_cover_the_table_changes_nothing()
    {
        var covering = Updating(Grant(Orders, ["id", "region", "amount"], Scope("client_scope", "EU")), "amount");
        var alone = await Pdp([covering], []).DecideAsync(Request(Table(Orders), "amount"));

        // The added grant lists fewer columns and also brings a write rule for another column.
        var uncovered = Updating(Grant(Orders, ["id"], Scope("department_scope", "HR")), "region");
        var both = await Pdp([covering, uncovered], []).DecideAsync(Request(Table(Orders), "amount"));

        both.IsAllowed.ShouldBeTrue(string.Join(';', both.DeniedReasons));
        alone.WriteGrant!.WritableColumns.ShouldBe(["amount"]);
        both.WriteGrant!.WritableColumns.ShouldBe(["amount"]);
        both.WriteGrant.GrantIds.ShouldBe(alone.WriteGrant.GrantIds);
        both.ColumnAccess.OrderBy(static c => c.Key).ShouldBe(alone.ColumnAccess.OrderBy(static c => c.Key));
        both.CombinedRowFilterSql.ShouldBe(alone.CombinedRowFilterSql);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Grant_that_does_not_cover_the_table_does_not_lower_a_classified_column(bool write)
    {
        var table = Table(Orders).WithPii("region");
        var request = write ? Request(table, "amount") : Request(table);
        var covering = Updating(Grant(Orders, ["id", "region", "amount"], Scope("client_scope", "EU")), "amount");
        var alone = await Pdp([covering], [], classified: true).DecideAsync(request);
        alone.GetColumnAccess("region").ShouldBeOneOf(ColumnAccessLevel.Mask, ColumnAccessLevel.Clear);

        // The row filter puts the added grant into a group of its own; the lowest level over the groups wins.
        var uncovered = Grant(Orders, ["id"], Scope("department_scope", "HR"));
        uncovered.RowFilters = [new ConsentRowFilter { ColumnName = "org_id", Operator = "EQ", ValueType = "string", ValueJson = "\"ACME\"" }];
        var both = await Pdp([covering, uncovered], [], classified: true).DecideAsync(request);

        both.IsAllowed.ShouldBeTrue(string.Join(';', both.DeniedReasons));
        both.ColumnAccess.OrderBy(static c => c.Key).ShouldBe(alone.ColumnAccess.OrderBy(static c => c.Key));
    }

    [Theory]
    [InlineData(WriteRowScope.OwnRows)]
    [InlineData(WriteRowScope.AllRows)]
    public async Task Write_rule_of_a_grant_that_does_not_cover_the_table_permits_no_write(WriteRowScope rows)
    {
        var uncovered = Updating(Grant(Orders, scope: Scope("department_scope", "HR")), "amount", rows);

        var decision = await Pdp([Grant(Orders, scope: Scope("client_scope", "EU")), uncovered], []).DecideAsync(Request(Table(Orders), "amount"));

        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(static r => r.Code == "no_write_grant");
    }

    [Fact]
    public async Task Write_with_an_unfiltered_write_grant_next_to_an_uncovered_read_grant_never_reaches_all_rows_as_own_rows()
    {
        var writeOnly = Updating(Grant(Orders), "amount");

        var decision = await Pdp([writeOnly, Grant(Orders, ["id"], Scope("department_scope", "HR"))], []).DecideAsync(Request(Table(Orders), "amount"));

        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(static r => r.Code == RowScopeCompiler.NoContributingGrantCode);
    }

    [Fact]
    public async Task Statement_that_writes_a_table_and_reads_it_per_cell_binds_the_values_of_both_sides()
    {
        // Both sides rename a parameter to the first free name: the write its second rule, the read the profile.
        var grant = Grant(Orders);
        grant.WriteRules =
        [
            new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["amount"], WriteRowScope.AllRows, RowFilter: [Scope("client_scope", "RULE-1")]),
            new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["region"], WriteRowScope.AllRows, RowFilter: [Scope("client_scope", "RULE-2")])
        ];
        var write = await Pdp([grant], []).DecideAsync(Request(Table(Orders), "amount", "region"));
        var read = await Pdp(
            [Grant(Orders, ["id"], Scope("client_scope", "EU")), Grant(Orders, ["id", "amount"], Scope("client_scope", "US"))],
            [Profile(Scope("org_scope", "ACME"))]).DecideAsync(Request(Table(Orders)));
        read.PerCellColumns.ShouldNotBeNull();

        var merged = new Autheris.Application.Sql.Services.GovernedSqlRewriter(Options.Create(new GatewayOptions()))
            .MergeDuplicateTableDecision(write, read, Table(Orders), "orders");

        BoundValues(merged).Distinct().ShouldBe(["ACME", "EU", "RULE-1", "RULE-2", "US"]);
        var cells = merged.PerCellColumns.ShouldBeOfType<PerCellColumnPolicy>().TypedPolicy;
        cells.NarrowingPredicate!.Parameters.Values.Select(static v => v.Value).Distinct().Order().ShouldBe(["ACME", "EU", "RULE-1", "RULE-2", "US"]);
    }

    public static TheoryData<string, bool> PolicyChanges => new()
    {
        { "none", true },
        { "grant order", true },
        { "grant value", false },
        { "profile value", false },
        { "cell value", false }
    };

    [Theory]
    [MemberData(nameof(PolicyChanges))]
    public async Task Stored_result_is_compatible_only_while_the_bound_values_are_the_same(string change, bool compatible)
    {
        async Task<TableAccessDecision> Decide(string now)
        {
            Consent[] grants =
            [
                Grant(Orders, ["id"], Scope("client_scope", now == "grant value" ? "EU-2" : "EU")),
                Grant(Orders, ["id", "amount"], Scope("client_scope", now == "cell value" ? "US-2" : "US"))
            ];
            return await Pdp(now == "grant order" ? [grants[1], grants[0]] : grants, [Profile(Scope("org_scope", now == "profile value" ? "ACME-2" : "ACME"))])
                .DecideAsync(Request(Table(Orders)));
        }

        var before = await Decide("none");
        var after = await Decide(change);
        before.PerCellColumns.ShouldNotBeNull();
        var snapshot = Autheris.Application.Sql.Services.TablePolicySnapshots.Capture(Table(Orders), before);

        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(snapshot, after, Table(Orders)).ShouldBe(compatible);
        var stored = JsonSerializer.Serialize(snapshot);
        foreach (var value in new[] { "EU", "US", "ACME" })
        {
            stored.ShouldNotContain($"\"{value}");
            stored.ShouldNotContain($"'{value}");
        }
    }

    [Theory]
    [InlineData("EU", true)]
    [InlineData("US", false)]
    public async Task Stored_result_with_a_row_scope_is_compatible_only_with_the_same_value(string current, bool compatible)
    {
        var before = await Pdp([Grant(Orders, scope: Scope("client_scope", "EU"))], []).DecideAsync(Request(Table(Orders)));
        var after = await Pdp([Grant(Orders, scope: Scope("client_scope", current))], []).DecideAsync(Request(Table(Orders)));

        var snapshot = Autheris.Application.Sql.Services.TablePolicySnapshots.Capture(Table(Orders), before);

        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(snapshot, after, Table(Orders)).ShouldBe(compatible);
    }

    [Theory]
    [InlineData("***", true)]
    [InlineData("hidden", false)]
    public void Stored_result_with_a_mask_is_compatible_only_with_the_same_mask_values(string current, bool compatible)
    {
        static TableAccessDecision Masked(string replacement) =>
            TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel> { ["region"] = ColumnAccessLevel.Mask }) with
            {
                ColumnMasks = new ColumnMaskPolicy(new Dictionary<string, MaskSpec>
                {
                    ["region"] = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(new MaskingRule { RuleType = "REDACT", Replacement = replacement }, "region", DatabaseDialect.PostgreSql)
                })
            };

        var snapshot = Autheris.Application.Sql.Services.TablePolicySnapshots.Capture(Table(Orders), Masked("***"));

        Autheris.Application.Sql.Services.TablePolicySnapshots.IsCompatible(snapshot, Masked(current), Table(Orders)).ShouldBe(compatible);
    }

    [Fact]
    public async Task Only_grants_that_do_not_cover_the_table_deny_it()
    {
        var pdp = Pdp([Grant(Orders, ["id"], Scope("department_scope", "HR")), Grant(Orders, ["amount"], Scope("department_scope", "IT"))], []);

        var decision = await pdp.DecideAsync(Request(Table(Orders)));

        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(static r => r.Code == RowScopeCompiler.NoContributingGrantCode);
    }

    [Fact]
    public async Task Unknown_row_policy_of_one_grant_still_denies_the_table()
    {
        var pdp = Pdp([Grant(Orders, ["id"]), Grant(Orders, ["amount"], Scope("no_such_policy", "X"))], []);

        var decision = await pdp.DecideAsync(Request(Table(Orders)));

        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(static r => r.Code == GrantRowScopeValidator.PolicyNotFoundCode);
    }

    private static IEnumerable<object?> BoundValues(TableAccessDecision decision) =>
        decision.RowFilterParameters!.Values.Order();

    private static AccessDecisionPoint Pdp(Consent[] grants, AccessProfile[] profiles, TableIdentifier? conflictOn = null, bool classified = false)
    {
        var consents = new FakeConsentRepository();
        foreach (var grant in grants)
        {
            consents.CreateConsentAsync(grant).GetAwaiter().GetResult();
        }

        var rows = new RowPolicyFactory(new PolicyPredicateRenderer());
        var masks = new SqlDataMaskingProvider(Options.Create(new GatewayOptions()));
        var snapshot = new VirtualFilterSnapshot(1, [Policy("client_scope", "client_id"), Policy("org_scope", "org_id"), Policy("department_scope", "department")], []);
        return new AccessDecisionPoint(
            Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, AllowDml = true } }),
            new ConsentResolutionService(),
            consents,
            accessProfileRepository: NullFake.Create<IAccessProfileRepository>((m, _) =>
                m.Name == nameof(IAccessProfileRepository.GetProfilesForSubjectsAsync) ? Task.FromResult<IReadOnlyList<AccessProfile>>(profiles) : NullFake.UseDefault),
            writeGrantEvaluator: new WriteGrantEvaluator(consents, Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance),
            typedPolicies: new TypedPolicySources(
                rows, new ColumnMaskPolicyFactory(masks), ClassificationResolver: classified ? new Autheris.Application.Policy.Classification.ClassificationAccessResolver(masks) : null),
            rowScopeCompiler: new RowScopeCompiler(new FixedSnapshot(snapshot), new StructuredFilterSqlBuilder(), rowPolicyFactory: rows)
            {
                PerCellCompileOverrideForTesting = (_, query, _, _) =>
                    query.Metadata.Identifier == conflictOn ? throw new PolicyConflictException("conflict") : null
            });
    }

    private static VirtualFilter Policy(string name, string key) => new()
    {
        Name = name,
        Source = "prod",
        EvaluationMode = RowPolicyEvaluationMode.Live,
        KeyColumns = ["acl." + key],
        Parameters = [new RowPolicyParameter("tag", RowPolicyParameterType.String)],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier("prod", "conf", "acl"),
            FromAlias = "acl",
            Where = [new FilterCondition("acl.tag", FilterConditionOperator.Eq, ":tag")]
        }
    };

    private static GrantRowScopeEntry Scope(string policy, string value) =>
        new(policy, new Dictionary<string, JsonElement> { ["tag"] = JsonSerializer.SerializeToElement(value) });

    private static Consent Grant(TableIdentifier table, string[]? columns = null, GrantRowScopeEntry? scope = null) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table,
        GranteeType = GranteeType.User,
        GranteeSid = User,
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddHours(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1),
        ColumnRules = [.. (columns ?? []).Select(static c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear })],
        RowScope = scope is null ? [] : [scope]
    };

    private static Consent Updating(Consent grant, string column, WriteRowScope rows = WriteRowScope.OwnRows)
    {
        grant.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Update, [column], rows)];
        return grant;
    }

    private static AccessProfile Profile(GrantRowScopeEntry scope) => new() { ProfileId = "p1", Name = "p1", TargetTables = ["*.*"], RowScope = [scope] };

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table
        {
            SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, IsActive = true
        },
        Columns = [.. new[] { "id", "client_id", "org_id", "region", "amount" }.Select(static c => new TableColumn { ColumnName = c, DataType = "varchar" })]
    };

    private static ClaimsPrincipal Principal() => new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, User.Value)], "Test"));

    private static SecurityPrincipalContext Subject()
    {
        var principal = Principal();
        return new SecurityPrincipalContext
        {
            IsAuthenticated = true,
            AuthenticationScheme = "Test",
            UserSid = User,
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            Claims = principal.Claims,
            ClientIp = IPAddress.Loopback,
            Principal = principal
        };
    }

    private static AccessRequest Request(TableMetadata table, params string[] written) => written.Length == 0
        ? new AccessRequest(Subject(), table, AccessOperation.Read, AccessTransport.WebSql)
        : new AccessRequest(Subject(), table, AccessOperation.Update, AccessTransport.WebSql,
            Write: new Autheris.Application.Policy.Pdp.WriteGrantQuery(Principal(), table, new HashSet<string>(written, StringComparer.OrdinalIgnoreCase)));

    private sealed class FixedSnapshot(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }
}
