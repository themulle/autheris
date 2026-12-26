namespace Autheris.Tests.Unit.Policy.Protection;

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
using Autheris.Application.Policy.Protection;
using Autheris.Application.Policy.Services;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The decision point names a read that only the protection class allows, the audit entry and the usage accounting carry that name, and
/// the decision itself stays the one the class gives.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProtectionClassReadsTests
{
    private const string Employees = "S-1-5-21-1000-2000-3000-1101";
    private const string Partners = "S-1-5-21-1000-2000-3000-1102";
    private const string AuthenticatedUsers = "S-1-5-11";
    private static readonly Guid Tenant = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly TableIdentifier TableId = new("crm", "public", "price_list");
    private static readonly Sid Caller = new("S-1-5-21-CALLER-1");

    private static readonly Claim[] AgentClaims = [new("idtyp", "app"), new("xms_act_fct", "3 9 11")];

    private static readonly TableMetadata Table = new()
    {
        Identifier = TableId,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "crm", SchemaName = "public", TableName = "price_list", IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "region", DataType = "varchar" }]
    };

    private static IdentityFacts Facts(IdentitySubjectKind kind = IdentitySubjectKind.User, bool guest = false, string? client = null) => new()
    {
        PipelineRealmKind = IdentityRealmKind.EntraWorkforce,
        Issuer = $"https://login.microsoftonline.com/{Tenant}/v2.0",
        TenantBoundEntraTenantId = Tenant,
        Audiences = ["api://autheris"],
        AccountType = guest ? "1" : "0",
        IsGuest = guest,
        SubjectKind = kind,
        ClientId = client
    };

    private static SecurityPrincipalContext Subject(IdentityFacts? facts = null, string[]? groups = null, params Claim[] claims) => new()
    {
        UserSid = Caller,
        GroupSids = (groups ?? []).Select(static g => new Sid(g)).ToHashSet(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        Roles = new HashSet<string>(),
        AuthenticationScheme = "Bearer",
        IsAuthenticated = true,
        Claims = facts is null ? claims : [.. claims, IdentityFactsReader.CreateStamp(facts)]
    };

    private static async Task<AccessDecisionPoint> DecisionPointAsync(
        ProtectionClass tableClass, IConsentCacheService? cache = null, bool employeeGroup = true, params Consent[] consents)
    {
        var repository = new FakeConsentRepository();
        foreach (var consent in consents)
        {
            await repository.CreateConsentAsync(consent);
        }

        var policy = AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions
        {
            Internal = new InternalAccessPolicySettings
            {
                EmployeeGroupSids = employeeGroup ? [Employees] : [],
                TrustedIssuerTenantIds = [Tenant.ToString()],
                TrustedServicePrincipalClientIds = ["billing-app", "agent-app"]
            }
        });
        return new AccessDecisionPoint(
            Options.Create(new GatewayOptions()),
            new ConsentResolutionService(),
            repository,
            cacheService: cache,
            protectionProvider: new FixedProtection(tableClass),
            accessPolicySettings: new FixedPolicy(policy));
    }

    private static ValueTask<TableAccessDecision> ReadAsync(AccessDecisionPoint decisionPoint, SecurityPrincipalContext subject, TableMetadata? table = null) =>
        decisionPoint.DecideAsync(new AccessRequest(subject, table ?? Table, AccessOperation.Read, AccessTransport.Rest), CancellationToken.None);

    internal static Consent Grant(
        ConsentEffect effect = ConsentEffect.Allow, ConsentRowFilter? rows = null, ConsentColumnRule? column = null, TableIdentifier? on = null, Sid? to = null, string? pattern = null) => new()
    {
        Id = Guid.NewGuid(),
        GranteeType = GranteeType.User,
        GranteeSid = to ?? Caller,
        TableIdentifier = pattern is null ? on ?? TableId : default,
        DataSource = pattern is null ? null : "crm",
        ObjectPattern = pattern,
        WorkflowMode = pattern is null ? ConsentWorkflowMode.Internal : ConsentWorkflowMode.External,
        Effect = effect,
        ColumnSetMode = ColumnSetMode.Explicit,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        RowFilters = rows is null ? [] : [rows],
        ColumnRules = column is null ? [] : [column]
    };

    private static ConsentRowFilter RegionIs(string value) =>
        new() { Id = Guid.NewGuid(), ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = JsonSerializer.Serialize(value) };

    public static TheoryData<string, SecurityPrincipalContext, ProtectionClass> Callers() => new()
    {
        { "CLASS:INTERNAL:EMPLOYEE_GROUP", Subject(groups: [Employees]), ProtectionClass.Internal },
        { "CLASS:PUBLIC:EMPLOYEE_GROUP", Subject(Facts(), [Employees]), ProtectionClass.Public },
        { "CLASS:INTERNAL:EMPLOYEE_TENANT", Subject(Facts(), [Partners]), ProtectionClass.Internal },
        { "CLASS:PUBLIC:GUEST", Subject(Facts(guest: true), [Employees]), ProtectionClass.Public },
        { "CLASS:INTERNAL:APPLICATION", Subject(Facts(IdentitySubjectKind.ServicePrincipal, client: "billing-app")), ProtectionClass.Internal },
        { "CLASS:PUBLIC:APPLICATION", Subject(Facts(IdentitySubjectKind.ServicePrincipal, client: "unknown-app")), ProtectionClass.Public },
        { "CLASS:INTERNAL:AGENT", Subject(Facts(IdentitySubjectKind.ServicePrincipal, client: "agent-app"), null, AgentClaims), ProtectionClass.Internal },
        { "CLASS:PUBLIC:NO_GROUP", Subject(groups: [AuthenticatedUsers]), ProtectionClass.Public },
        { "CLASS:PUBLIC:OTHER", Subject(groups: [Partners]), ProtectionClass.Public }
    };

    [Theory]
    [MemberData(nameof(Callers))]
    public async Task Read_that_only_the_class_allows_names_the_class_and_the_kind_of_caller(string expected, SecurityPrincipalContext subject, ProtectionClass tableClass)
    {
        var decision = await ReadAsync(await DecisionPointAsync(tableClass), subject);

        decision.IsAllowed.ShouldBeTrue();
        decision.HasUnconstrainedColumnAllow.ShouldBeTrue();
        var mark = decision.Grants.ShouldHaveSingleItem();
        mark.GrantId.ShouldBe(expected);
        mark.Source.ShouldBe(GrantSourceKind.ProtectionClass);
    }

    [Fact]
    public async Task Grant_on_the_whole_table_is_no_class_read_also_next_to_a_deny_on_rows()
    {
        var grant = Grant();
        foreach (var consents in new[] { new[] { grant }, [grant, Grant(ConsentEffect.Deny, RegionIs("EU"))] })
        {
            var decision = await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal, consents: consents), Subject(groups: [Employees]));

            decision.IsAllowed.ShouldBeTrue();
            decision.Grants.ShouldHaveSingleItem().GrantId.ShouldBe(grant.Id.ToString("D"));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Grant_on_a_part_of_the_table_stays_named_next_to_the_class(bool rows)
    {
        var grant = rows
            ? Grant(rows: RegionIs("EU"))
            : Grant(column: new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear });

        var decision = await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal, consents: [grant]), Subject(groups: [Employees]));

        decision.HasRowFilter.ShouldBeFalse();
        decision.Grants.Select(static g => g.GrantId).ShouldBe([grant.Id.ToString("D"), "CLASS:INTERNAL:EMPLOYEE_GROUP"]);
    }

    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 1)]
    public async Task Pattern_grant_that_closes_a_hidden_column_is_less_than_the_class_unless_a_deny_closes_it(bool denied, int grants)
    {
        var hidden = Table with
        {
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "region", DataType = "varchar", DiscoveryHidden = true }]
        };
        var pattern = Grant(pattern: "crm.public.*");
        var deny = Grant(ConsentEffect.Deny, column: new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Deny });

        var decision = await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal, consents: denied ? [pattern, deny] : [pattern]), Subject(groups: [Employees]), hidden);

        decision.GetColumnAccess("region").ShouldBe(denied ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear);
        decision.Grants.Count.ShouldBe(grants);
        decision.Grants.Any(static g => g.Source == GrantSourceKind.ProtectionClass).ShouldBe(!denied);
    }

    [Fact]
    public async Task Explain_answer_lists_grants_only()
    {
        var grant = Grant(rows: RegionIs("EU"));
        var explanation = await (await DecisionPointAsync(ProtectionClass.Internal, consents: [grant])).ExplainAsync(
            new AccessRequest(Subject(groups: [Employees]), Table, AccessOperation.Read, AccessTransport.Rest), CancellationToken.None);

        explanation.Allowed.ShouldBeTrue();
        explanation.Grants.ShouldHaveSingleItem().GrantId.ShouldBe(grant.Id.ToString("D"));
        JsonSerializer.Serialize(explanation.Grants).ShouldNotContain("GrantedFrom");
    }

    [Fact]
    public async Task Class_that_does_not_open_the_table_is_never_named()
    {
        (await ReadAsync(await DecisionPointAsync(ProtectionClass.Confidential), Subject(groups: [Employees]))).Grants.ShouldBeEmpty();
        (await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal, employeeGroup: false), Subject(groups: [Employees]))).IsAllowed.ShouldBeFalse();
        (await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal, consents: [Grant(ConsentEffect.Deny)]), Subject(groups: [Employees]))).Grants.ShouldBeEmpty();
        var listing = new AccessRequest(Subject(groups: [Employees]), Table, AccessOperation.Read, AccessTransport.Rest) { AllowOnly = true };
        (await (await DecisionPointAsync(ProtectionClass.Internal)).DecideAsync(listing, CancellationToken.None)).Grants.ShouldBeEmpty();
        var granted = await ReadAsync(await DecisionPointAsync(ProtectionClass.Confidential, consents: [Grant()]), Subject(groups: [Employees]));
        granted.IsAllowed.ShouldBeTrue();
        granted.Grants.ShouldAllBe(static g => g.Source != GrantSourceKind.ProtectionClass);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Decision_from_the_cache_keeps_the_name(bool withPartialGrant)
    {
        var cache = new InMemoryConsentCacheService();
        var decisionPoint = await DecisionPointAsync(ProtectionClass.Internal, cache, consents: withPartialGrant ? [Grant(rows: RegionIs("EU"))] : []);

        var first = await ReadAsync(decisionPoint, Subject(groups: [Employees]));
        var second = await ReadAsync(decisionPoint, Subject(groups: [Employees]));

        cache.Count.ShouldBe(1);
        second.Grants.ShouldBe(first.Grants);
        second.Grants[^1].GrantId.ShouldBe("CLASS:INTERNAL:EMPLOYEE_GROUP");
    }

    [Fact]
    public async Task Audit_entry_names_the_class_and_the_usage_counts_it_per_channel_without_the_person()
    {
        var decision = await ReadAsync(await DecisionPointAsync(ProtectionClass.Internal), Subject(groups: [Employees]));
        var audit = new InMemoryAuditLogRepository();
        var aggregator = new UsageAggregator();

        using (var scope = UsageRequestScope.Begin(new UsageIdentity(Caller, new HashSet<Sid>()), DataSourceTransportFlags.OData, aggregator: aggregator))
        {
            await GovernedQueryStages.RecordTableReadAsync(
                audit, Caller, TableId, allowed: true, GovernedQueryStages.DecisionDetails(decision), CancellationToken.None,
                usageRecorder: new UsageRecorder(aggregator), dataSource: "crm", grants: decision.Grants);
            scope.Complete(1, 1, 200);
        }

        var entry = (await audit.GetAuditLogEntriesAsync(10)).ShouldHaveSingleItem();
        entry.ActorSid.ShouldBe(Caller);
        var named = JsonDocument.Parse(entry.DetailsJson!).RootElement.GetProperty("grants")[0];
        named.GetProperty("grantId").GetString().ShouldBe("CLASS:INTERNAL:EMPLOYEE_GROUP");
        named.GetProperty("grantValidFrom").ValueKind.ShouldBe(JsonValueKind.Null);

        var usage = aggregator.Swap();
        var series = usage.GrantSeries.ShouldHaveSingleItem();
        series.Key.GrantId.ShouldBe("CLASS:INTERNAL:EMPLOYEE_GROUP:ODATA");
        series.Key.TableId.ShouldBe(TableId.ToString());
        series.Value.Accesses.ShouldBe(1);
        usage.GrantRefs.Values.ShouldHaveSingleItem().ShouldBe(new GrantRef("CLASS:INTERNAL:EMPLOYEE_GROUP:ODATA", null, null));
    }

    private sealed class FixedProtection(ProtectionClass tableClass) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, tableClass, tableClass, null,
                new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase), CatalogVisibilityMode.Open));
    }

    internal sealed class FixedPolicy(AccessPolicy policy) : IAccessPolicySettingsProvider
    {
        public Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default) => Task.FromResult(policy);

        public Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
