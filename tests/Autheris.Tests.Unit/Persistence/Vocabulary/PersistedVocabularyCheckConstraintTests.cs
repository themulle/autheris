using System.Globalization;
using System.Text.RegularExpressions;
using Autheris.Application.Governance.Provisioning;
using Autheris.Domain.Grants;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Vocabulary;

/// <summary>
/// Every persisted enum column carries a CHECK constraint on both engines, and its list is exactly the vocabulary the code writes
/// and reads: a value the code cannot read is refused by the database, and a value the code writes is never refused.
/// </summary>
[Trait("Category", "Security")]
public sealed class PersistedVocabularyCheckConstraintTests
{
    private static readonly string[] Engines = ["postgresql", "sqlserver"];

    private static IEnumerable<string> Values<TEnum>(StoredVocabulary<TEnum> vocabulary) where TEnum : struct, Enum => vocabulary.StoredValues;

    private static IEnumerable<string> Mapped<TEnum>(Func<TEnum, string> map, params TEnum[] excluded) where TEnum : struct, Enum =>
        Enum.GetValues<TEnum>().Where(v => !excluded.Contains(v) && Convert.ToInt64(v, CultureInfo.InvariantCulture) >= 0).Select(map);

    private static IEnumerable<string> Numbers<TEnum>() where TEnum : struct, Enum =>
        Enum.GetValues<TEnum>().Select(v => Convert.ToInt64(v, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture));

    private static readonly string[] RequestStatuses =
        ["PENDING", "PENDING_SECOND_APPROVAL", "PENDING_EXTERNAL_APPROVAL", "APPROVED", "REJECTED", "WITHDRAWN", "EXPIRED"];

    /// <summary>(table, column, nullable, expected values).</summary>
    public static readonly IReadOnlyList<(string Table, string Column, bool Nullable, string[] Values)> Columns =
    [
        ("TABLES", "data_source_type", false, [.. Numbers<DataSourceType>()]),
        ("TABLE_RELATIONS", "cardinality", false, [.. Values(PersistedVocabularies.RelationCardinality)]),
        ("CATALOG_DISCOVERY_ARTIFACTS", "provenance", false, [.. Enum.GetValues<ArtifactProvenance>().Select(p => p.ToDbString())]),
        ("CATALOG_CHANGES", "kind", false, ["UPSERT", "REMOVED"]),
        ("doc_official_documents", "category", false, [.. Values(PersistedVocabularies.DocCategory)]),
        ("doc_tenant_documents", "category", false, [.. Values(PersistedVocabularies.DocCategory)]),
        ("doc_links", "source_kind", false, [.. Values(PersistedVocabularies.DocLinkSourceKind)]),
        ("doc_links", "category", false, [.. Values(PersistedVocabularies.DocCategory), string.Empty]),
        ("doc_links", "target_kind", false, [.. Values(PersistedVocabularies.DocLinkTargetKind)]),
        ("CONSENTS", "effect", false, [.. Values(PersistedVocabularies.ConsentEffect)]),
        ("CONSENTS", "grantee_type", false, [.. Values(PersistedVocabularies.GranteeType)]),
        ("CONSENTS", "grant_source", false, [.. Mapped<ConsentGrantSource>(s => s.ToSqlString())]),
        ("CONSENTS", "grant_kind", false, [.. Mapped<PermissionGrantKind>(k => k.ToSqlString(), PermissionGrantKind.Unknown)]),
        ("CONSENTS", "approver_capacity", true, [.. Mapped<ApproverCapacity>(c => c.ToSqlString())]),
        ("CONSENT_COLUMN_RULES", "access_level", false, [.. Numbers<ColumnAccessLevel>()]),
        ("CONSENT_COLUMN_RULES", "clear_origin", true, [.. Values(PersistedVocabularies.ClearOrigin)]),
        ("CONSENT_ROW_FILTERS", "filter_type", false, [.. Numbers<RowFilterType>()]),
        ("CONSENT_REQUESTS", "requested_grantee_type", false, [.. Values(PersistedVocabularies.GranteeType)]),
        ("CONSENT_REQUESTS", "status", false, RequestStatuses),
        ("CONSENT_REQUESTS", "workflow_mode", false, [.. Mapped<ConsentWorkflowMode>(m => m.ToSqlString())]),
        ("CONSENT_REQUESTS", "request_kind", false, [.. Mapped<ConsentRequestKind>(k => k.ToSqlString())]),
        ("CONSENT_REQUESTS", "grant_kind", false, [.. Mapped<PermissionGrantKind>(k => k.ToSqlString(), PermissionGrantKind.Unknown)]),
        ("CONSENT_REQUESTS", "container_kind", true, [.. Mapped<ContainerKind>(k => k.ToSqlString())]),
        ("CONSENT_REQUESTS", "approver_capacity", true, [.. Mapped<ApproverCapacity>(c => c.ToSqlString())]),
        ("APPROVAL_STEPS", "decision", false, ["APPROVED", "REJECTED"]),
        ("CONSENT_WRITE_RULES", "operation", false, [.. Numbers<WriteOperation>()]),
        ("PROFILE_ASSIGNMENT_ITEMS", "owner_decision", false, ["PENDING", "APPROVED", "REJECTED"]),
        ("CONSENT_WORKFLOW_ROUTES", "scope_kind", false, [.. Mapped<WorkflowRouteScopeKind>(k => k.ToSqlString())]),
        ("CONSENT_WORKFLOW_ROUTES", "mode", false, [.. Mapped<ConsentWorkflowMode>(m => m.ToSqlString())]),
        ("EXTERNAL_WORKFLOW_SYSTEMS", "system_role", false, [.. Mapped<ExternalWorkflowSystemRole>(r => r.ToSqlString())]),
        ("catalog_visibility_grants", "container_kind", false, [.. Mapped<ContainerKind>(k => k.ToSqlString())]),
        ("catalog_visibility_grants", "grantee_type", false, [.. Values(PersistedVocabularies.GranteeType)]),
        ("catalog_visibility_grants", "approver_capacity", false, [.. Mapped<ApproverCapacity>(c => c.ToSqlString())]),
        ("GRANT_RECORDS", "record_type", false, [.. Enum.GetValues<GrantRecordType>().Select(GrantRecordCanonicalizer.ToSqlString)]),
        ("GRANT_RECORDS", "grant_source", false, [.. Mapped<ConsentGrantSource>(s => s.ToSqlString())]),
        ("VIRTUAL_FILTERS", "evaluation_mode", false, [.. Values(PersistedVocabularies.VirtualFilterEvaluationMode)]),
        ("VIRTUAL_FILTERS", "status", false, [.. Values(PersistedVocabularies.VirtualFilterStatus)]),
        ("access_profile_assignments", "subject_type", false, [.. Values(PersistedVocabularies.AccessProfileSubjectType)]),
        ("access_profile_assignments", "kind", false, [.. Values(PersistedVocabularies.AccessProfileAssignmentKind)]),
        ("access_profile_assignments", "status", false, [.. Mapped<AccessProfileAssignmentStatus>(AccessProfileStore.StatusToWire)]),
        ("access_profile_assignment_decisions", "subject_type", false, [.. Values(PersistedVocabularies.AccessProfileSubjectType)]),
        ("table_write_policies", "mode", false, [.. Values(PersistedVocabularies.TableWriteMode)]),
        ("data_products", "kind", false, [.. Values(PersistedVocabularies.DataProductKind)]),
        ("data_products", "authority", false, [.. Values(PersistedVocabularies.ProductAuthority)]),
        ("data_products", "status", false, [.. Values(PersistedVocabularies.DataProductStatus)]),
        ("data_products", "default_class", true, ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]),
        ("data_products", "visibility", false, ["OPEN", "ON_REQUEST"]),
        ("data_product_versions", "authority", false, [.. Values(PersistedVocabularies.ProductAuthority)]),
        ("governance_manifest_proposals", "status", false, [.. Values(PersistedVocabularies.ManifestProposalStatus)]),
        ("data_products", "lifecycle", false, [.. Values(PersistedVocabularies.DataProductLifecycle)]),
        ("data_product_intake_decisions", "decision", false, [.. Values(PersistedVocabularies.ProductIntakeDecision)]),
        ("data_contracts", "status", false, [.. Values(PersistedVocabularies.DataContractStatus)]),
        ("data_contracts", "enforcement", false, [.. Values(PersistedVocabularies.ContractEnforcement)]),
        ("data_contract_assertions", "assertion_type", false, [.. Values(PersistedVocabularies.DataContractAssertionType)]),
        ("data_contract_assertions", "severity", false, [.. Values(PersistedVocabularies.AssertionSeverity)]),
        ("data_contract_assertions", "state", false, [.. Values(PersistedVocabularies.AssertionState)]),
        ("metadata_proposals", "status", false, [.. Values(PersistedVocabularies.MetadataProposalStatus)]),
        ("procedure_definitions", "origin", false, [SyncedProcedureOrigins.Git]),
        ("procedure_definitions", "state", false, [SyncedProcedureStates.Active, SyncedProcedureStates.Retired]),
        ("WEBHOOK_OUTBOX", "source", false, [.. Numbers<WebhookSubscriptionSource>()]),
        ("WEBHOOK_OUTBOX", "state", false, [.. Numbers<WebhookOutboxState>()]),
        ("autheris_cdc_streams", "status", false, [.. Numbers<CdcStreamStatus>()]),
        ("autheris_cdc_stream_events", "kind", false, [.. Numbers<CdcStreamEventKind>()]),
        ("autheris_cdc_stream_events", "operation", true, [.. Numbers<CdcOperation>()]),
        ("uc_provisioned_privileges", "securable_type", false, [.. Enum.GetValues<UcSecurableType>().Select(t => t.ToStored())]),
        ("uc_provisioned_privileges", "state", false, [.. Enum.GetValues<UcLedgerState>().Select(s => s.ToStored())]),
        ("uc_grant_provisioning", "state", false, [.. Enum.GetValues<UcGrantState>().Select(s => s.ToStored())])
    ];

    public static TheoryData<string, string> Cases()
    {
        var data = new TheoryData<string, string>();
        foreach (var engine in Engines)
        {
            foreach (var (table, column, _, _) in Columns)
            {
                data.Add(engine, table + "." + column);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void CheckConstraints_MatchVocabularies(string engine, string tableColumn)
    {
        var (table, column, nullable, expected) = Columns.Single(c => c.Table + "." + c.Column == tableColumn);
        // The constraints are added by the forward step 0002_persisted_vocabulary (0003 widens the grant source); a few older ones live in the
        // base and are upper case on SQL Server.
        var sql = string.Join("\n", [GovernanceBaseStep.ReadSql(engine), .. SqlMigrationStep.LoadEmbedded(engine).Select(s => s.Sql)]);
        var name = $"ck_{table.ToLowerInvariant()}_{column}";
        var pattern = new Regex(
            $@"CONSTRAINT\s+{Regex.Escape(name)}\s+CHECK\s*\((?<null>{column}\s+IS\s+NULL\s+OR\s+)?{column}\s+IN\s*\((?<list>[^)]*)\)\)",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
        // A later step may replace a constraint (drop and re-add); the last definition is the current one.
        var match = pattern.Matches(sql) is { Count: > 0 } matches ? matches[^1] : pattern.Match(sql);
        match.Success.ShouldBeTrue($"{engine}: {name} is missing or not an IN list");
        match.Groups["null"].Success.ShouldBe(nullable, $"{engine}: {name} nullability");

        var actual = match.Groups["list"].Value.Split(',')
            .Select(v => v.Trim())
            .Select(v => v.StartsWith("N'", StringComparison.Ordinal) ? v[1..] : v)
            .Select(v => v.Trim('\''))
            .ToList();
        actual.Order(StringComparer.Ordinal).ShouldBe(expected.Distinct().Order(StringComparer.Ordinal), $"{engine}: {name}");
    }

    [Fact]
    public void EveryRegisteredVocabularyColumn_IsConstrained()
    {
        // The vocabularies bound to a column (JSON content and ledger representations aside) appear in the CHECK table above.
        string[] notColumns = ["table_write_policies.allowed_operations", "GRANT_RECORDS.grantee_type", "GRANT_RECORDS.decision_json"];
        var bound = StoredVocabularyTests.VocabularyFields()
            .Select(f => (string)f.FieldType.GetProperty("Column")!.GetValue(f.GetValue(null))!)
            .Where(c => c.Contains('.', StringComparison.Ordinal) && !notColumns.Contains(c))
            .ToList();
        var constrained = Columns.Select(c => c.Table + "." + c.Column).ToHashSet(StringComparer.Ordinal);
        bound.ShouldAllBe(c => constrained.Contains(c));
    }
}
