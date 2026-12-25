namespace Autheris.Tests.Unit.Governance.Metadata;

using System.Reflection;
using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Metadata;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Common.Governance;
using Shouldly;
using Xunit;

/// <summary>An approved control goes to the service of the direct edit with the decider as caller, bound to the value the proposal was based on.</summary>
[Trait("Category", "Security")]
public sealed class MetadataProposalApplierTests
{
    private const string Key = "erp.s.t";
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Id = new("erp", "s", "t");
    private static readonly Guid ColumnId = Guid.NewGuid();

    private static readonly TableMetadata Table = new()
    {
        Identifier = Id,
        Table = new Table { SourceName = "erp", SchemaName = "s", TableName = "t", DisplayName = "Orders", IsActive = true, MinGroupSize = 20, RequiredFilterColumns = ["tenant", "region"] },
        Columns = [new TableColumn { Id = ColumnId, ColumnName = "Email", DataType = "text" }],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["Email"] = new MaskingRule { RuleType = "NULLIFY" } },
        ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
        {
            ["Email"] = [new ColumnClassification { Scope = ClassificationScopes.Global, TableColumnId = ColumnId.ToString(), Code = "PII", Source = ClassificationSource.Ingestion, AssignedBy = "system:dbt" }]
        }
    };

    private readonly InMemoryDataContractStore _contracts = new();
    private readonly List<(string Method, object?[] Arguments)> _calls = [];
    private DatasetCatalogOutcome _settingsOutcome = DatasetCatalogOutcome.Applied;
    private DomainServiceStatus _columnOutcome = DomainServiceStatus.Ok;

    private Task<MetadataDecisionStatus> ApplyAsync(string kind, string? current, string proposed, string? column = null, params string[] roles) =>
        RunAsync((applier, decider) => applier.ApplyAsync(Proposed(kind, current, proposed, column), decider), roles);

    private static MetadataProposal Proposed(string kind, string? current, string proposed, string? column = null) =>
        new("p1", null, Key, column, kind, current, proposed, "h", MetadataProposalStatus.Pending, "S-1", T0, T0.AddDays(1));

    private Task<bool> InForceAsync(string kind, string? current, string proposed, string? column = null) =>
        RunAsync(async (applier, _) => (await applier.FindInForceAsync([Proposed(kind, current, proposed, column)])).Count == 1);

    private Task<T> RunAsync<T>(Func<MetadataProposalApplier, MetadataDecider, Task<T>> action, params string[] roles)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "S-2"), new Claim("user_sid", "S-2"), .. (roles.Length == 0 ? ["GovernanceAdmin"] : roles).Select(r => new Claim(ClaimTypes.Role, r))], "TestAuth");
        var principal = new ClaimsPrincipal(identity);
        var snapshot = new DatasetSettingsSnapshot("active", new TableKeyDefinition([], []), new DatasetRequiredFilters(["tenant", "region"], [["day"]]), new DatasetCatalogSettings([])) { Protection = new ObjectProtection(ProtectionClass.Confidential, "PII") };
        var settings = Port<IDatasetCatalogAdminService>((method, _) => method switch
        {
            "GetAsync" => Task.FromResult(new DatasetCatalogResult(DatasetCatalogOutcome.Unchanged, Id, snapshot.Catalog, Snapshot: snapshot, ETag: "tag-1")),
            "ApplyAsync" => Task.FromResult(new DatasetCatalogResult(_settingsOutcome)),
            _ => null
        });
        var columns = Port<IColumnClassificationService>((_, _) => Task.FromResult(new DomainServiceResult<ColumnClassificationOutcome>(
            _columnOutcome, new ColumnClassificationOutcome(ColumnId.ToString(), Key, "Email", ColumnWriteOutcome.Applied, false, ColumnClassificationState.Empty))));
        var masks = Port<IClassificationAdminService>((_, _) => Task.FromResult(ClassificationAdminResults.Ok(new ColumnMaskOverride { TableColumnId = ColumnId.ToString() })));
        var classifications = Port<IClassificationRepository>((method, _) => method switch
        {
            "GetColumnMaskOverridesAsync" => Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([new ColumnMaskOverride { Scope = ClassificationScopes.Global, TableColumnId = ColumnId.ToString(), CatalogText = CatalogTextVisibility.Hidden }]),
            "GetColumnClassificationsBatchAsync" => Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>>(new Dictionary<string, IReadOnlyList<ColumnClassification>>()),
            _ => null
        });
#pragma warning disable CA2012 // The proxy hands the value task to its one caller.
        var protections = Port<IProtectionSnapshotProvider>((_, _) => ValueTask.FromResult(new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.Empty), null, ProtectionClass.Confidential, ProtectionClass.Confidential, null, new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest)));
#pragma warning restore CA2012
        var applier = new MetadataProposalApplier(
            new InMemoryTableMetadataRepository(Table), settings, columns, masks, classifications, protections, new InMemoryTableRelationRepository(), _contracts, InertDependency.Of<IDataContractSnapshotProvider>());
        return action(applier, new MetadataDecider(principal, SecurityPrincipalContext.FromPrincipal(principal), T0));
    }

    private T Call<T>(string method) => (T)_calls.Single(c => c.Method == method).Arguments.Single(a => a is T)!;

    [Fact]
    public async Task A_table_control_is_written_with_the_entity_tag_and_keeps_its_neighbours()
    {
        (await ApplyAsync(MetadataProposalKinds.TableProtectionClass, "CONFIDENTIAL", "INTERNAL")).ShouldBe(MetadataDecisionStatus.Decided);

        var edit = Call<DatasetCatalogEdit>("ApplyAsync");
        edit.IfMatch.ShouldBe(["tag-1"]);
        edit.Protection.ShouldBe(new DatasetProtectionEdit(ProtectionClass.Internal, "PII"));
        edit.CallerContext!.UserSid.Value.ShouldBe("S-2");
    }

    [Fact]
    public async Task Required_filters_keep_the_filter_groups()
    {
        (await ApplyAsync(MetadataProposalKinds.TableRequiredFilterColumns, "region,tenant", "tenant")).ShouldBe(MetadataDecisionStatus.Decided);

        var filters = Call<DatasetCatalogEdit>("ApplyAsync").RequiredFilters!;
        filters.Columns.ShouldBe(["tenant"]);
        filters.Groups.Single().ShouldBe(["day"]);
    }

    [Theory]
    [InlineData("20", "5", DatasetCatalogOutcome.Forbidden, MetadataDecisionStatus.Forbidden)]
    [InlineData("20", "5", DatasetCatalogOutcome.PreconditionFailed, MetadataDecisionStatus.StateChanged)]
    [InlineData("20", "5", DatasetCatalogOutcome.InvalidRequest, MetadataDecisionStatus.NotApplicable)]
    [InlineData("30", "5", DatasetCatalogOutcome.Applied, MetadataDecisionStatus.StateChanged)]
    [InlineData("30", "20", DatasetCatalogOutcome.Forbidden, MetadataDecisionStatus.Decided)]
    public async Task The_outcome_follows_the_stored_value_and_the_service(string current, string proposed, DatasetCatalogOutcome service, MetadataDecisionStatus expected)
    {
        _settingsOutcome = service;

        (await ApplyAsync(MetadataProposalKinds.TableMinGroupSize, current, proposed)).ShouldBe(expected);
    }

    [Fact]
    public async Task A_lowered_classification_is_a_global_edit_of_the_decider_and_never_lowers_the_class()
    {
        (await ApplyAsync(MetadataProposalKinds.ColumnClassification, "PII", "INTERNAL", "email")).ShouldBe(MetadataDecisionStatus.Decided);

        var edit = Call<ColumnClassificationEdit>("ApplyAsync");
        (edit.RemoveCodes!.Single(), edit.AddCodes, edit.Protection).ShouldBe(("PII", null, null));
        var caller = Call<ColumnClassificationCaller>("ApplyAsync");
        (caller.Scope, caller.Actor.Value, caller.RequiresAuthorization).ShouldBe((ClassificationAdminScope.Global, "S-2", true));

        _columnOutcome = DomainServiceStatus.Forbidden;
        (await ApplyAsync(MetadataProposalKinds.ColumnClassification, "PII", "FINANCIAL", "email")).ShouldBe(MetadataDecisionStatus.Forbidden);
        (await ApplyAsync(MetadataProposalKinds.ColumnClassification, "PII", "FINANCIAL", "gone")).ShouldBe(MetadataDecisionStatus.TargetNotAvailable);
    }

    [Fact]
    public async Task A_replaced_mask_keeps_the_visibility_of_the_column_texts()
    {
        (await ApplyAsync(MetadataProposalKinds.ColumnMaskingRule, "NULLIFY", "HASH", "email")).ShouldBe(MetadataDecisionStatus.Decided);

        var input = Call<MaskRuleInput>("UpsertMaskOverrideAsync");
        (input.MaskFunction, input.CatalogText).ShouldBe((MaskFunction.Hash, CatalogTextVisibility.Hidden));
        Call<ClassificationAdminCaller>("UpsertMaskOverrideAsync").IsGatewayAdmin.ShouldBeFalse("only a gateway administrator is passed on as one");
    }

    [Fact]
    public async Task A_contract_change_needs_the_governance_role_and_the_expected_value()
    {
        await _contracts.UpsertAsync(new StoredContract("c1", Key, "erp", "s", "t", "1.0.0", DataContractStatus.Active, ContractEnforcement.Block, [], "S-1", T0, T0), 0);

        (await ApplyAsync(MetadataProposalKinds.ContractEnforcement, "BLOCK", "WARN", roles: "Consumer")).ShouldBe(MetadataDecisionStatus.Forbidden);
        (await ApplyAsync(MetadataProposalKinds.ContractEnforcement, "OFF", "WARN")).ShouldBe(MetadataDecisionStatus.StateChanged);
        (await _contracts.FindByTableKeyAsync(Key))!.Enforcement.ShouldBe(ContractEnforcement.Block);

        (await ApplyAsync(MetadataProposalKinds.ContractEnforcement, "BLOCK", "WARN")).ShouldBe(MetadataDecisionStatus.Decided);
        (await ApplyAsync(MetadataProposalKinds.ContractStatus, "ACTIVE", "RETIRED")).ShouldBe(MetadataDecisionStatus.Decided);
        var stored = (await _contracts.FindByTableKeyAsync(Key))!;
        (stored.Enforcement, stored.Status, stored.UpdatedBy).ShouldBe((ContractEnforcement.Warn, DataContractStatus.Deprecated, "S-2"));
    }

    [Fact]
    public async Task An_approved_rule_is_written_with_its_whole_definition_and_starts_without_a_result()
    {
        var strict = new StoredAssertion("a.check", AssertionType.Completeness, "a", "{\"threshold\":\"mustBe=0\"}", AssertionSeverity.Critical, AssertionState.Pass, null, T0, T0.AddDays(1));
        var other = strict with { AssertionId = "other" };
        var loose = strict with { RuleJson = "{\"threshold\":\"mustBe=100\"}", Severity = AssertionSeverity.Warning };
        await _contracts.UpsertAsync(new StoredContract("c1", Key, "erp", "s", "t", "1.0.0", DataContractStatus.Active, ContractEnforcement.Block, [strict, other], "S-1", T0, T0), 0);
        var (current, proposed) = (AssertionDefinition.Serialize(strict), AssertionDefinition.Serialize(loose));
        const string kind = MetadataProposalKinds.AssertionPrefix + "a.check";

        (await ApplyAsync(kind, proposed, AssertionDefinition.Serialize(loose with { Column = "b" }))).ShouldBe(MetadataDecisionStatus.StateChanged);
        (await ApplyAsync(kind, current, "INFO")).ShouldBe(MetadataDecisionStatus.NotApplicable);
        (await InForceAsync(kind, current, proposed)).ShouldBeFalse();
        (await ApplyAsync(kind, current, proposed)).ShouldBe(MetadataDecisionStatus.Decided);

        var stored = (await _contracts.FindByTableKeyAsync(Key))!.Assertions.ToDictionary(a => a.AssertionId);
        stored["a.check"].ShouldBe(new StoredAssertion("a.check", AssertionType.Completeness, "a", loose.RuleJson, AssertionSeverity.Warning));
        stored["other"].ShouldBe(other);
        (await InForceAsync(kind, current, proposed)).ShouldBeTrue();
    }

    [Theory]
    [InlineData(MetadataProposalKinds.TableProtectionClass, "SECRET", "CONFIDENTIAL", null, true)]
    [InlineData(MetadataProposalKinds.TableProtectionClass, "CONFIDENTIAL", "INTERNAL", null, false)]
    [InlineData(MetadataProposalKinds.TableMinGroupSize, "50", "20", null, true)]
    [InlineData(MetadataProposalKinds.TableRequiredFilterColumns, "region,tenant,unit", "region,tenant", null, true)]
    [InlineData(MetadataProposalKinds.ColumnClassification, "PII_SPECIAL", "PII", "email", true)]
    [InlineData(MetadataProposalKinds.ColumnClassification, "PII", "INTERNAL", "email", false)]
    [InlineData(MetadataProposalKinds.ColumnProtectionClass, "SECRET", "CONFIDENTIAL", "email", true)]
    [InlineData(MetadataProposalKinds.ColumnMaskingRule, "HASH", "NULLIFY", "email", true)]
    [InlineData(MetadataProposalKinds.ColumnMaskingRule, "HASH", "NULLIFY", "gone", false)]
    [InlineData(MetadataProposalKinds.TableDisplayName, "Old", "Orders", null, true)]
    [InlineData(MetadataProposalKinds.TableDisplayName, "Old", "orders", null, false)]
    [InlineData("unknown.kind", "a", "b", null, false)]
    public async Task A_proposed_value_the_catalog_holds_exactly_is_in_force(string kind, string current, string proposed, string? column, bool expected)
    {
        (await InForceAsync(kind, current, proposed, column)).ShouldBe(expected);
    }

    [Theory]
    [InlineData("unknown.kind", "x")]
    [InlineData(MetadataProposalKinds.TableRelation, "not json")]
    [InlineData(MetadataProposalKinds.TableRelation, """{"name":"p","parent":"erp.s.p","child":"erp.s.t","parentColumns":["a","b"],"childColumns":["a"]}""")]
    [InlineData(MetadataProposalKinds.TableProtectionClass, "SOMETHING")]
    public async Task A_value_that_cannot_be_written_is_refused(string kind, string value)
    {
        (await ApplyAsync(kind, null, value)).ShouldBe(MetadataDecisionStatus.NotApplicable);
    }

    private T Port<T>(Func<string, object?[], object?> answer)
        where T : class
    {
        var port = DispatchProxy.Create<T, RecordingPort>();
        ((RecordingPort)(object)port).Answer = (method, arguments) =>
        {
            _calls.Add((method, arguments));
            return answer(method, arguments);
        };
        return port;
    }

    /// <summary>Answers and records the calls of one service port.</summary>
    public class RecordingPort : DispatchProxy
    {
        internal Func<string, object?[], object?> Answer { get; set; } = (_, _) => null;

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => Answer(targetMethod!.Name, args ?? []);
    }
}
