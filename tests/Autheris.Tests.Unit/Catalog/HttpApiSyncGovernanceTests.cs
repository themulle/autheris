namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

/// <summary>#1940: owner, classification, column governance and consent declared in the same Git commit as the HTTP table.</summary>
public sealed partial class HttpApiSyncGovernanceTests
{
    private const string Commit = "0123456789abcdef";
    private const string OwnerGroup = "S-1-5-21-1000-CRM-OWNERS";
    private const string Analysts = "S-1-5-21-1000-ANALYSTS";
    private static readonly Sid SyncSid = new("S-1-5-21-1000-SYNC");
    private static readonly TableIdentifier CustomerId = new("default", "crm", "customer");
    private static readonly Guid CrmContainer = Guid.Parse("11111111-1111-1111-1111-111111111111");

    private const string OpenApi = """
        {
          "openapi": "3.0.3",
          "info": { "title": "CRM", "version": "1" },
          "paths": { "/v1/customers": { "get": { "summary": "List customers" } } },
          "components": { "schemas": { "Customer": { "description": "CRM customer", "properties": {
            "id": { "type": "string" }, "email": { "type": "string" }, "name": { "type": "string" } } } } }
        }
        """;

    private const string BaseYaml = """
        sourceName: crm
        baseUrl: https://crm.example.com
        """;

    private const string GovernedTable = """
        tables:
          customer:
            description: Customers of the CRM
            owner: S-1-5-21-1000-CRM-OWNERS
            classification: internal
            columns:
              email: { classification: confidential, pii: true, maskingRule: mask_email }
              name: { pii: true }
            consent:
              - granteeType: group
                granteeRef: S-1-5-21-1000-ANALYSTS
                effect: Allow
                validUntil: 2027-06-30T00:00:00Z
                description: Monthly churn analysis by the CRM analytics team
        """;


    private static Harness Create(bool withStage = true, ProtectionClass containerClass = ProtectionClass.Internal)
    {
        var tables = new Tables();
        var domains = new Domains();
        domains.Containers.Add(new GovernanceDomain(CrmContainer, "CRM", null, null, new Sid(OwnerGroup), containerClass, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        var writer = new ProtectionWriter();
        var consent = new ConsentPlanner(tables);
        var owners = new OwnerAssigner();
        var audit = new Audit();
        var stage = withStage ? new HttpApiSyncGovernanceStage(tables, domains, new Protection(tables, domains), Capabilities(), writer, consent, owners, audit) : null;
        var service = new HttpApiSyncService(tables, audit, Autheris.Application.Plugins.NoPluginManager.Instance, governance: stage);
        return new Harness(service, tables, domains, writer, consent, owners, audit);
    }

    private static HttpApiSyncCaller Caller(bool governanceRole = true, bool withSecurity = true)
    {
        var roles = new HashSet<string>(StringComparer.Ordinal) { "DataProductSync" };
        if (governanceRole)
        {
            roles.Add("GovernanceAdmin");
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, SyncSid.Value), .. roles.Select(r => new Claim(ClaimTypes.Role, r))],
            "Test"));
        return new HttpApiSyncCaller(SyncSid, ViaSyncPath: true)
        {
            Security = withSecurity
                ? new SecurityPrincipalContext
                {
                    UserSid = SyncSid,
                    GroupSids = new HashSet<Sid>(),
                    Roles = roles,
                    AuthenticationScheme = "Test",
                    GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Complete,
                    Principal = principal
                }
                : null
        };
    }

    private static HttpApiSyncRequest Request(string tablesYaml, HttpApiSyncCaller? caller = null, string? planHash = null) => new(
        caller ?? Caller(),
        Commit,
        [
            new HttpApiSyncFile("apis/crm.api.yaml", BaseYaml + "\n" + tablesYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", OpenApi)
        ],
        PlanHash: planHash);

    private static async Task<HttpApiSyncRejectedException> Rejected(Func<Task> action) =>
        await Should.ThrowAsync<HttpApiSyncRejectedException>(action);

    [Fact]
    public async Task PlanAsync_ReportsTableGovernanceAndConsent_WithoutWriting()
    {
        var h = Create();

        var plan = await h.Service.PlanAsync(Request(GovernedTable));

        plan.Count(HttpApiSyncAction.Create).ShouldBe(1);
        var governance = plan.Governance.ShouldNotBeNull();
        governance.ShouldContain(g => g.Kind == "owner" && g.Action == "set" && g.Value == OwnerGroup);
        governance.ShouldContain(g => g.Kind == "classification" && g.Action == "set" && g.Value == ProtectionClass.Internal.ToCanonicalName());
        governance.ShouldContain(g => g.Kind == "columnClassification" && g.Target == "email");
        governance.ShouldContain(g => g.Kind == "pii" && g.Target == "name");
        governance.ShouldContain(g => g.Kind == "maskingRule" && g.Target == "email" && g.Value == "MASK_EMAIL");
        governance.ShouldContain(g => g.Kind == "consent" && g.Action == "addAfterCreate" && g.Target == Analysts);
        h.Tables.Items.ShouldBeEmpty();
        h.Writer.TableWrites.ShouldBeEmpty();
        h.Owners.Assigned.ShouldBeEmpty();
        h.Consent.Applied.ShouldBeEmpty();
    }

    [Fact]
    public async Task ApplyAsync_OneCommit_CreatesTable_WithOwnerClassificationMaskingPiiAndConsent()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));

        var result = await h.Service.ApplyAsync(Request(GovernedTable, planHash: plan.PlanHash));

        result.Applied.ShouldBeTrue();
        result.PlanHash.ShouldBe(plan.PlanHash);
        var table = h.Tables.Items[CustomerId];
        table.Table.Description.ShouldBe("Customers of the CRM");
        table.ColumnMaskingRules["email"].RuleType.ShouldBe("MASK_EMAIL");
        table.ColumnClassifications.Keys.ShouldBe(["email", "name"], ignoreOrder: true);
        h.Writer.TableWrites.ShouldBe([(CustomerId.ToString(), (ProtectionClass?)ProtectionClass.Internal)]);
        h.Writer.ColumnWrites.Single().Edit!.Class.ShouldBe(ProtectionClass.Confidential);
        h.Owners.Assigned.ShouldBe([(CrmContainer, CustomerId.ToString())]);
        h.Consent.Applied.Single().Policies.Single().GranteeRef.ShouldBe(Analysts);
        h.Audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.HttpApiSyncGovernanceApplied && e.ActorSid == SyncSid);
    }

    [Fact]
    public async Task PlanAsync_WithoutGovernanceKeys_KeepsThePlanHashOfTheTableSync()
    {
        var withStage = await Create().Service.PlanAsync(Request(string.Empty));
        var withoutStage = await Create(withStage: false).Service.PlanAsync(Request(string.Empty));

        withStage.PlanHash.ShouldBe(withoutStage.PlanHash);
        withStage.Governance.ShouldBeNull();
    }

    [Fact]
    public async Task PlanAsync_DescriptionOnly_NeedsNoGovernanceRole()
    {
        var h = Create();

        var plan = await h.Service.PlanAsync(Request("""
            tables:
              customer:
                description: Customers
            """, Caller(governanceRole: false)));

        plan.Governance.ShouldNotBeNull().ShouldContain(g => g.Kind == "description");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlanAndApply_WithoutGovernanceRole_RejectTheWholeCommit()
    {
        var h = Create();

        (await Rejected(() => h.Service.PlanAsync(Request(GovernedTable, Caller(governanceRole: false))))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceRoleRequired);
        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable, Caller(governanceRole: false))))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceRoleRequired);
        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable, Caller(withSecurity: false))))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceRoleRequired);

        h.Tables.Items.ShouldBeEmpty();
        h.Writer.TableWrites.ShouldBeEmpty();
        h.Consent.Applied.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_WithSecurityContextOfAnotherIdentity_IsRejected()
    {
        var h = Create();
        var caller = Caller();
        caller = caller with { Sid = new Sid("S-1-5-21-1000-OTHER") };

        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable, caller)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceRoleRequired);
        h.Tables.Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_WithoutGovernanceStage_RejectsDeclaredGovernance()
    {
        var h = Create(withStage: false);

        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceUnavailable);
        h.Tables.Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_LoweringTheStoredClassification_RejectsTheCommit_AndKeepsTheStoredValue()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request(string.Empty));
        var tableId = h.Tables.Items[CustomerId].Table.Id;
        h.Domains.TableProtection[tableId] = new ObjectProtection(ProtectionClass.Confidential);

        var rejected = await Rejected(() => h.Service.ApplyAsync(Request("""
            tables:
              customer:
                classification: internal
            """)));

        rejected.Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
        h.Writer.TableWrites.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_DeclaringBelowTheContainerDefault_IsALowering()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request(string.Empty));
        var tableId = h.Tables.Items[CustomerId].Table.Id;
        h.Domains.Assignment[tableId] = new ContainerDefaults(new ContainerRef(ContainerKind.Domain, CrmContainer), new Sid(OwnerGroup), ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest);

        (await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customer:
                classification: public
            """)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("classification: public")]
    [InlineData("classification: internal")]
    [InlineData("columns:\n      email: { classification: public }")]
    public async Task NewTableWithoutOwner_DeclaringBelowTheConfidentialFallback_IsALowering(string declaration)
    {
        // a table created without an owner has no container default: its baseline is the Confidential fallback every unclassified table has
        var h = Create();

        (await Rejected(() => h.Service.PlanAsync(Request("tables:\n  customer:\n    " + declaration + "\n")))).Reason
            .ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
        h.Writer.TableWrites.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("confidential")]
    [InlineData("secret")]
    public async Task NewTableWithoutOwner_DeclaringTheFallbackOrStricter_IsAccepted(string declared)
    {
        var h = Create();

        var plan = await h.Service.PlanAsync(Request("tables:\n  customer:\n    classification: " + declared + "\n"));

        plan.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_WeakerMaskingRule_OrRemovedPiiFlag_RejectsTheCommit()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { pii: true, maskingRule: nullify }
            """));

        (await Rejected(() => h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: hmac }
            """)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
        (await Rejected(() => h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { pii: false }
            """)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
        h.Tables.Items[CustomerId].ColumnMaskingRules["email"].RuleType.ShouldBe("NULLIFY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_MaskingRuleWeakerThanTheDefaultRedaction_OfASensitiveColumnWithoutStoredRule_RejectsTheCommit()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { pii: true }
            """));
        h.Tables.Items[CustomerId].ColumnMaskingRules.ContainsKey("email").ShouldBeFalse();

        (await Rejected(() => h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: mask_email }
            """)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
        h.Tables.Items[CustomerId].ColumnMaskingRules.ContainsKey("email").ShouldBeFalse();

        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: nullify }
            """));
        h.Tables.Items[CustomerId].ColumnMaskingRules["email"].RuleType.ShouldBe("NULLIFY");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Apply_MaskingRuleWeakerThanTheDefaultRedaction_OfAColumnWithMaskCategory_RejectsTheCommit(bool columnCategory)
    {
        var h = Create();
        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  name: { maskingRule: hmac }
            """));
        var tableId = h.Tables.Items[CustomerId].Table.Id;
        var protection = new ObjectProtection(ProtectionClass.Confidential, "PII");
        if (columnCategory)
        {
            h.Domains.ColumnProtection[tableId] = new Dictionary<string, ObjectProtection>(StringComparer.OrdinalIgnoreCase) { ["email"] = protection };
        }
        else
        {
            h.Domains.TableProtection[tableId] = protection;
        }

        (await Rejected(() => h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: mask_email }
            """)))).Reason.ShouldBe(HttpApiSyncReasons.GovernanceLoweringRejected);
    }

    [Fact]
    public async Task Apply_MaskingRule_OfAColumnThatWasNotSensitiveBefore_IsAccepted()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  name: { maskingRule: hmac }
            """));

        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: mask_email }
            """));

        h.Tables.Items[CustomerId].ColumnMaskingRules["email"].RuleType.ShouldBe("MASK_EMAIL");
    }

    [Fact]
    public async Task Apply_StricterMaskingRule_UpdatesTheTable()
    {
        var h = Create();
        await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: hmac }
            """));

        var result = await h.Service.ApplyAsync(Request("""
            tables:
              customer:
                columns:
                  email: { maskingRule: redact }
            """));

        result.Count(HttpApiSyncAction.Update).ShouldBe(1);
        h.Tables.Items[CustomerId].ColumnMaskingRules["email"].RuleType.ShouldBe("REDACT");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_ConsentToTheSyncIdentityItself_IsRefusedByTheFourEyesRule()
    {
        var h = Create();

        var rejected = await Rejected(() => h.Service.ApplyAsync(Request($"""
            tables:
              customer:
                consent:
                  - granteeType: user
                    granteeRef: {SyncSid.Value}
                    effect: Allow
                    validUntil: 2027-06-30T00:00:00Z
                    description: Pipeline reads its own table for monitoring
            """)));

        rejected.Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);
        h.Tables.Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Plan_GroupConsentWithDegradedGroupResolution_IsRefusedBeforeAnyWrite()
    {
        var h = Create();
        var caller = Caller();
        caller = caller with { Security = caller.Security! with { GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Degraded } };

        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable, caller)))).Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);
        h.Tables.Items.ShouldBeEmpty();
        h.Writer.TableWrites.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_AllowConsentOnSecretTable_IsRefused()
    {
        var h = Create();

        (await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customer:
                classification: secret
                consent:
                  - { granteeType: group, granteeRef: S-1-5-21-1000-ANALYSTS, effect: Allow, validUntil: "2027-06-30T00:00:00Z", description: Monthly churn analysis by the CRM analytics team }
            """)))).Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_ConsentRefusedAfterTheTableWrites_CompensatesTheTable()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));
        h.Consent.FailOnApply = new GrantPolicyViolationException(GrantDecision.Deny(GrantErrorCodes.FourEyesRequired, "refused"));

        (await Rejected(() => h.Service.ApplyAsync(Request(GovernedTable, planHash: plan.PlanHash)))).Reason.ShouldBe(HttpApiSyncReasons.ConsentRejected);

        h.Tables.Items.ShouldNotContainKey(CustomerId);
        h.Consent.Applied.ShouldBeEmpty();
        h.Audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.HttpApiSyncGovernanceApplied);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlanHash_CoversTheConsentPart()
    {
        var h = Create();
        var plan = await h.Service.PlanAsync(Request(GovernedTable));
        var changed = GovernedTable.Replace("2027-06-30T00:00:00Z", "2027-12-31T00:00:00Z", StringComparison.Ordinal);

        var changedPlan = await h.Service.PlanAsync(Request(changed));

        changedPlan.PlanHash.ShouldNotBe(plan.PlanHash);
        (await Rejected(() => h.Service.ApplyAsync(Request(changed, planHash: plan.PlanHash)))).Reason.ShouldBe(HttpApiSyncReasons.PlanHashMismatch);
        h.Tables.Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_UnknownGroup_OrTableInAnotherContainer_IsRejected()
    {
        var h = Create();
        (await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customer:
                owner: S-1-5-21-1000-NOBODY
            """)))).Reason.ShouldBe(HttpApiSyncReasons.OwnerGroupInvalid);

        await h.Service.ApplyAsync(Request(string.Empty));
        var tableId = h.Tables.Items[CustomerId].Table.Id;
        h.Domains.Assignment[tableId] = new ContainerDefaults(new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), new Sid("S-1-5-21-1000-HR"), ProtectionClass.Internal, CatalogVisibilityMode.OnRequest);
        (await Rejected(() => h.Service.PlanAsync(Request("""
            tables:
              customer:
                owner: S-1-5-21-1000-CRM-OWNERS
            """)))).Reason.ShouldBe(HttpApiSyncReasons.OwnerGroupInvalid);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("classification: topsecret", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("columns:\n      unknown_col: { pii: true }", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("columns:\n      email: { maskingRule: none }", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("columns:\n      email: { sensitivity: high }", HttpApiSyncReasons.UnknownKey)]
    [InlineData("consent:\n      - { granteeType: group, granteeRef: g, effect: Allow, validUntil: \"2027-06-30T00:00:00\" }", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("consent:\n      - { granteeType: group, granteeRef: g, effect: Grant, validUntil: \"2027-06-30T00:00:00Z\" }", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("consent:\n      - { granteeType: group, granteeRef: g, effect: Allow, validUntil: \"2027-06-30T00:00:00Z\", rowFilters: x }", HttpApiSyncReasons.UnknownKey)]
    [InlineData("owner: \"S-1-5-21\\u202e-OWNERS\"", HttpApiSyncReasons.FieldInvalid)]
    public async Task Parse_InvalidGovernanceDeclaration_RejectsTheCommit(string declaration, string reason)
    {
        var h = Create();

        var rejected = await Rejected(() => h.Service.PlanAsync(Request($"""
            tables:
              customer:
                {declaration}
            """)));

        rejected.Reason.ShouldBe(reason);
    }

    [Fact]
    public async Task Apply_PluginTable_TakesTheSameGovernanceKeys()
    {
        var tables = new Tables();
        var domains = new Domains();
        domains.Containers.Add(new GovernanceDomain(CrmContainer, "Weather", null, null, new Sid(OwnerGroup), ProtectionClass.Internal, CatalogVisibilityMode.OnRequest, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        var writer = new ProtectionWriter();
        var owners = new OwnerAssigner();
        var audit = new Audit();
        var plugins = NSubstitute.Substitute.For<Autheris.Application.Plugins.IPluginManager>();
        var plugin = NSubstitute.Substitute.For<Autheris.Application.Plugins.IHttpDataSourcePlugin>();
        NSubstitute.SubstituteExtensions.Returns(plugin.Name, "SampleWeatherPlugin");
        NSubstitute.SubstituteExtensions.Returns(plugins.GetPlugin("SampleWeatherPlugin"), plugin);
        var stage = new HttpApiSyncGovernanceStage(tables, domains, new Protection(tables, domains), Capabilities(), writer, new ConsentPlanner(tables), owners, audit);
        var service = new HttpApiSyncService(tables, audit, plugins, governance: stage);
        const string yaml = """
            kind: plugin
            sourceName: weather
            schema: ext
            plugin: SampleWeatherPlugin
            tables:
              forecast:
                description: Hourly forecast
                owner: S-1-5-21-1000-CRM-OWNERS
                classification: internal
                columns:
                  - { name: city, type: string }
                  - { name: reporter, type: string, pii: true, maskingRule: redact, classification: confidential }
            """;
        var request = new HttpApiSyncRequest(Caller(), Commit, [new HttpApiSyncFile("apis/weather.api.yaml", yaml)]);

        var plan = await service.PlanAsync(request);
        await service.ApplyAsync(request with { PlanHash = plan.PlanHash });

        var table = tables.Items[new TableIdentifier("default", "ext", "forecast")];
        table.Table.Description.ShouldBe("Hourly forecast");
        table.ColumnMaskingRules["reporter"].RuleType.ShouldBe("REDACT");
        table.ColumnClassifications.Keys.ShouldBe(["reporter"]);
        writer.TableWrites.Single().Class.ShouldBe(ProtectionClass.Internal);
        writer.ColumnWrites.Single().Edit!.Class.ShouldBe(ProtectionClass.Confidential);
        owners.Assigned.Single().Domain.ShouldBe(CrmContainer);
    }

    private sealed record Harness(
        HttpApiSyncService Service,
        Tables Tables,
        Domains Domains,
        ProtectionWriter Writer,
        ConsentPlanner Consent,
        OwnerAssigner Owners,
        Audit Audit);
}
