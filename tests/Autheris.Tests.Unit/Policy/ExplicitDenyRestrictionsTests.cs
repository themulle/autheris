namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// The restrictions of explicit DENY consents (column denies, column masks, deny row filters) are collected by one rule and apply
/// the same way on every path: flat read, per-cell read, baseline tables, and writes.
/// </summary>
[Trait("Category", "Security")]
public sealed class ExplicitDenyRestrictionsTests
{
    private static readonly TableIdentifier TableId = new("prod", "dbo", "orders");
    private static readonly Sid UserSid = new("S-1-5-21-100-200");
    private static readonly string[] Columns = ["id", "region", "tier", "email", "ssn"];

    private static TableMetadata Metadata() => new()
    {
        Identifier = TableId,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "dbo", TableName = "orders", SourceType = "PostgreSQL", IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns = [.. Columns.Select(static c => new TableColumn { ColumnName = c, DataType = "VARCHAR(64)" })]
    };

    private static Consent Rule(ConsentEffect effect, ConsentRowFilter? filter = null, ConsentColumnRule[]? rules = null, string? pattern = null) =>
        new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = pattern is null ? TableId : default,
            DataSource = pattern is null ? null : "prod",
            ObjectPattern = pattern,
            GranteeType = GranteeType.User,
            GranteeSid = UserSid,
            Effect = effect,
            ColumnSetMode = ColumnSetMode.Explicit,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            RowFilters = filter is null ? [] : [filter],
            ColumnRules = [.. rules ?? []]
        };

    private static ConsentColumnRule Col(string column, ColumnAccessLevel level) => new() { ColumnName = column, AccessLevel = level };

    private static ConsentRowFilter Eq(string column, string value) =>
        new() { ColumnName = column, Operator = "EQ", ValueType = "string", ValueJson = JsonSerializer.Serialize(value) };

    private static Consent AllowAll(ConsentRowFilter? filter = null, params ConsentColumnRule[] rules) =>
        Rule(ConsentEffect.Allow, filter, rules.Length == 0 ? Columns.Select(static c => Col(c, ColumnAccessLevel.Clear)).ToArray() : rules);

    private static EffectiveProtection Protection(ProtectionClass tableClass) =>
        new(
            Container: new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            OwnerGroupSid: null,
            TableClass: tableClass,
            DeclaredTableClass: tableClass,
            TableMaskCategory: null,
            Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            Visibility: CatalogVisibilityMode.Open);

    private static RowScopeCompiler Compiler() =>
        new(
            new FixedSnapshotProvider(VirtualFilterSnapshot.Empty),
            new StructuredFilterSqlBuilder(),
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default)));

    private static TableAccessPolicy CreatePolicy(ProtectionClass? tableClass, params Consent[] consents)
    {
        var repository = new FakeConsentRepository();
        foreach (var consent in consents)
        {
            repository.CreateConsentAsync(consent).GetAwaiter().GetResult();
        }

        var options = new GatewayOptions { DataMasking = new DataMaskingOptions() };
        return new TableAccessPolicy(
            repository,
            new ConsentResolutionService(),
            NullConsentCacheService.Instance,
            options,
            NullMandatoryRowFilterResolver.Instance,
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer()),
            maskPolicyFactory: new ColumnMaskPolicyFactory(new SqlDataMaskingProvider(Options.Create(options))),
            rowScopeCompiler: Compiler(),
            protectionProvider: tableClass is { } c ? new StubProtectionSnapshotProvider(_ => Protection(c)) : null,
            accessPolicySettings: tableClass is null ? null : new StubAccessPolicySettingsProvider(AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions())));
    }

    private static Task<TableAccessDecision> DecideAsync(TableAccessPolicy policy) =>
        policy.DecideAsync(new TableAccessQuery(UserSid, new HashSet<Sid>(), new HashSet<string>(), Metadata(), Claims: []), CancellationToken.None);

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Column_deny_of_a_deny_with_row_filter_applies_to_every_row(bool severalGrants, bool differentColumnRules)
    {
        var deny = Rule(ConsentEffect.Deny, Eq("tier", "VIP"), [Col("ssn", ColumnAccessLevel.Deny)]);
        var consents = new List<Consent> { deny, AllowAll(severalGrants ? Eq("region", "EU") : null) };
        if (severalGrants)
        {
            consents.Add(differentColumnRules
                ? AllowAll(Eq("region", "US"), Columns.Select(static c => Col(c, c == "email" ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear)).ToArray())
                : AllowAll(Eq("region", "US")));
        }

        var decision = await DecideAsync(CreatePolicy(null, [.. consents]));

        decision.IsAllowed.ShouldBeTrue(string.Join("; ", decision.DeniedReasons));
        decision.GetColumnAccess("ssn").ShouldBe(ColumnAccessLevel.Deny);
        decision.GetColumnAccess("id").ShouldBe(ColumnAccessLevel.Clear);
        decision.CombinedRowFilterSql.ShouldNotBeNull();
        decision.CombinedRowFilterSql.ShouldContain("tier", Case.Insensitive);
        decision.CombinedRowFilterSql.ShouldContain("NOT", Case.Insensitive);
    }

    [Fact]
    public async Task Compile_denial_carries_the_explicit_restrictions()
    {
        var deny = Rule(ConsentEffect.Deny, null, [Col("ssn", ColumnAccessLevel.Deny), Col("email", ColumnAccessLevel.Mask)]);
        var scoped = AllowAll();
        scoped.RowScope = [new GrantRowScopeEntry("policy_that_is_gone", new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase))];
        var query = new TableAccessQuery(UserSid, new HashSet<Sid>(), new HashSet<string>(), Metadata(), Claims: []);
        var baseDecision = TableAccessDecision.Allowed(TableId, new Dictionary<string, ColumnAccessLevel>(), null, true);

        var result = await Compiler().CompilePerCellConsentsAsync(baseDecision, query, [deny, scoped], [scoped], null, CancellationToken.None);

        result.Decision.IsAllowed.ShouldBeFalse();
        result.Decision.ExplicitRestrictions.DeniedColumns.ShouldBe(["ssn"]);
        result.Decision.ExplicitRestrictions.MaskedColumns.ShouldBe(["email"]);
    }

    [Theory]
    [InlineData(ProtectionClass.Public)]
    [InlineData(ProtectionClass.Internal)]
    public async Task Row_scope_denial_keeps_the_column_deny_on_a_baseline_table(ProtectionClass tableClass)
    {
        var deny = Rule(ConsentEffect.Deny, null, [Col("ssn", ColumnAccessLevel.Deny)]);
        var scoped = AllowAll();
        scoped.RowScope = [new GrantRowScopeEntry("policy_that_is_gone", new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase))];

        var decision = await DecideAsync(CreatePolicy(tableClass, deny, scoped));

        (!decision.IsAllowed || decision.GetColumnAccess("ssn") == ColumnAccessLevel.Deny).ShouldBeTrue("ssn must not be readable");
    }

    [Theory]
    [InlineData(ProtectionClass.Public, false)]
    [InlineData(ProtectionClass.Public, true)]
    public async Task Column_mask_stays_in_force_on_a_baseline_table_with_a_narrower_allow(ProtectionClass tableClass, bool narrowAllow)
    {
        var consents = new List<Consent> { Rule(ConsentEffect.Deny, null, [Col("email", ColumnAccessLevel.Mask)]) };
        if (narrowAllow)
        {
            consents.Add(Rule(ConsentEffect.Allow, null, [Col("id", ColumnAccessLevel.Clear)]));
        }

        var decision = await DecideAsync(CreatePolicy(tableClass, [.. consents]));

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
    }

    [Theory]
    [InlineData(ProtectionClass.Public)]
    [InlineData(ProtectionClass.Internal)]
    public async Task Deny_row_filter_that_cannot_be_rendered_denies_on_a_baseline_table(ProtectionClass tableClass)
    {
        var broken = new ConsentRowFilter { ColumnName = "id", Operator = "NOT_AN_OPERATOR", ValueType = "int", ValueJson = "1" };

        var decision = await DecideAsync(CreatePolicy(tableClass, Rule(ConsentEffect.Deny, broken, [Col("ssn", ColumnAccessLevel.Deny)])));

        decision.IsAllowed.ShouldBeFalse($"filter='{decision.CombinedRowFilterSql}'");
    }

    private static readonly ClaimsPrincipal Caller = Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(
        new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, UserSid.Value),
            new Claim("sub", UserSid.Value)
        ], "TestAuth")));

    private static async Task<TableAccessDecision> DecideUpdateAsync(params Consent[] consents)
    {
        var repository = new FakeConsentRepository();
        foreach (var consent in consents)
        {
            await repository.CreateConsentAsync(consent);
        }

        var pdp = new AccessDecisionPoint(
            Options.Create(new GatewayOptions()),
            new ConsentResolutionService(),
            repository,
            NullConsentCacheService.Instance,
            mandatoryFilters: NullMandatoryRowFilterResolver.Instance, policyDependencyIndex: Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance);
        var metadata = Metadata();
        return await pdp.DecideAsync(new AccessRequest(SecurityPrincipalContext.FromPrincipal(Caller), metadata, AccessOperation.Update, AccessTransport.WebSql, Columns: ["email"]));
    }

    private static Consent WriteGrant()
    {
        var grant = Rule(ConsentEffect.Allow);
        grant.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["email"], WriteRowScope.AllRows)];
        return grant;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Write_applies_the_row_filter_of_a_deny_that_also_has_column_rules(bool patternDeny)
    {
        var deny = Rule(ConsentEffect.Deny, Eq("tier", "VIP"), [Col("ssn", ColumnAccessLevel.Deny)], patternDeny ? "prod.dbo.*" : null);

        var decision = await DecideUpdateAsync(WriteGrant(), deny);

        decision.IsAllowed.ShouldBeTrue(string.Join("; ", decision.DeniedReasons));
        decision.CombinedRowFilterSql.ShouldNotBeNull();
        decision.CombinedRowFilterSql.ShouldContain("tier", Case.Insensitive);
    }

    private sealed class FixedSnapshotProvider(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }

    private sealed class StubProtectionSnapshotProvider(Func<TableIdentifier, EffectiveProtection> factory) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) => ValueTask.FromResult(factory(table));
    }

    private sealed class StubAccessPolicySettingsProvider(AccessPolicy policy) : IAccessPolicySettingsProvider
    {
        public Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default) => Task.FromResult(policy);
        public Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default) => throw new NotImplementedException();
    }
}
