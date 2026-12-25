using Autheris.Application.Docs.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The persisted vocabularies of the governance enum columns that used to be written through enum names. Each stored text is
/// UPPER_SNAKE and equals the column's CHECK constraint list in <c>governance_base_v3</c> (pinned by a unit test). A column shared by
/// several tables (grantee type) uses one vocabulary; <see cref="StoredVocabulary{TEnum}.Column"/> names its first binding.
/// </summary>
public static class PersistedVocabularies
{
    public static readonly StoredVocabulary<ConsentEffect> ConsentEffect = new(
        "CONSENTS.effect",
        (Domain.Model.ConsentEffect.Allow, "ALLOW"),
        (Domain.Model.ConsentEffect.Deny, "DENY"));

    /// <summary>Why a stored column rule says clear; NULL (a row without an origin) counts as a snapshot.</summary>
    public static readonly StoredVocabulary<ColumnRuleOrigin> ClearOrigin = new(
        "CONSENT_COLUMN_RULES.clear_origin",
        (ColumnRuleOrigin.Snapshot, "SNAPSHOT"),
        (ColumnRuleOrigin.Release, "RELEASE"));

    /// <summary><c>CONSENTS.grantee_type</c>, <c>CONSENT_REQUESTS.requested_grantee_type</c>, <c>catalog_visibility_grants.grantee_type</c>.</summary>
    public static readonly StoredVocabulary<GranteeType> GranteeType = new(
        "grantee_type",
        (Domain.Model.GranteeType.User, "USER"),
        (Domain.Model.GranteeType.Group, "GROUP"),
        (Domain.Model.GranteeType.ServicePrincipal, "SERVICE_PRINCIPAL"));

    /// <summary><c>access_profile_assignments.subject_type</c> and <c>access_profile_assignment_decisions.subject_type</c>.</summary>
    public static readonly StoredVocabulary<AccessProfileSubjectType> AccessProfileSubjectType = new(
        "access_profile_assignments.subject_type",
        (Domain.Model.AccessProfileSubjectType.User, "USER"),
        (Domain.Model.AccessProfileSubjectType.Group, "GROUP"),
        (Domain.Model.AccessProfileSubjectType.Role, "ROLE"));

    public static readonly StoredVocabulary<AccessProfileAssignmentKind> AccessProfileAssignmentKind = new(
        "access_profile_assignments.kind",
        (Domain.Model.AccessProfileAssignmentKind.Standard, "STANDARD"));

    public static readonly StoredVocabulary<RowPolicyEvaluationMode> VirtualFilterEvaluationMode = new(
        "VIRTUAL_FILTERS.evaluation_mode",
        (RowPolicyEvaluationMode.Live, "LIVE"),
        (RowPolicyEvaluationMode.KeySet, "KEY_SET"));

    public static readonly StoredVocabulary<FilterApprovalStatus> VirtualFilterStatus = new(
        "VIRTUAL_FILTERS.status",
        (FilterApprovalStatus.Active, "ACTIVE"),
        (FilterApprovalStatus.Rejected, "REJECTED"));

    public static readonly StoredVocabulary<DataProductKind> DataProductKind = new(
        "data_products.kind",
        (Domain.Model.DataProductKind.View, "VIEW"),
        (Domain.Model.DataProductKind.Procedure, "PROCEDURE"),
        (Domain.Model.DataProductKind.SemanticModel, "SEMANTIC_MODEL"));

    /// <summary><c>data_products.authority</c> and <c>data_product_versions.authority</c>.</summary>
    public static readonly StoredVocabulary<ProductCreatorAuthority> ProductAuthority = new(
        "data_products.authority",
        (ProductCreatorAuthority.BaseOwner, "BASE_OWNER"),
        (ProductCreatorAuthority.DataProductAdmin, "DATA_PRODUCT_ADMIN"),
        (ProductCreatorAuthority.GitSync, "GIT_SYNC"));

    public static readonly StoredVocabulary<DataProductStatus> DataProductStatus = new(
        "data_products.status",
        (Domain.Model.DataProductStatus.Active, "ACTIVE"),
        (Domain.Model.DataProductStatus.Stale, "STALE"),
        (Domain.Model.DataProductStatus.Invalid, "INVALID"),
        (Domain.Model.DataProductStatus.Retired, "RETIRED"));

    public static readonly StoredVocabulary<ManifestProposalStatus> ManifestProposalStatus = new(
        "governance_manifest_proposals.status",
        (Domain.Model.ManifestProposalStatus.Pending, "PENDING"),
        (Domain.Model.ManifestProposalStatus.Confirmed, "CONFIRMED"),
        (Domain.Model.ManifestProposalStatus.Rejected, "REJECTED"),
        (Domain.Model.ManifestProposalStatus.Expired, "EXPIRED"),
        (Domain.Model.ManifestProposalStatus.Superseded, "SUPERSEDED"));

    public static readonly StoredVocabulary<TableWriteMode> TableWriteMode = new(
        "table_write_policies.mode",
        (Domain.Model.TableWriteMode.ReadOnly, "READ_ONLY"),
        (Domain.Model.TableWriteMode.BoundedSingleTable, "BOUNDED_SINGLE_TABLE"),
        (Domain.Model.TableWriteMode.Full, "FULL"));

    /// <summary>Entries of the JSON list <c>table_write_policies.allowed_operations</c> (no CHECK: JSON content).</summary>
    public static readonly StoredVocabulary<WriteOperation> WriteOperation = new(
        "table_write_policies.allowed_operations",
        (Domain.Model.WriteOperation.Insert, "INSERT"),
        (Domain.Model.WriteOperation.Update, "UPDATE"),
        (Domain.Model.WriteOperation.Delete, "DELETE"),
        (Domain.Model.WriteOperation.ExecuteWrite, "EXECUTE_WRITE"));

    public static readonly StoredVocabulary<RelationCardinality> RelationCardinality = new(
        "TABLE_RELATIONS.cardinality",
        (Domain.Model.RelationCardinality.OneToMany, "ONE_TO_MANY"),
        (Domain.Model.RelationCardinality.ManyToOne, "MANY_TO_ONE"),
        (Domain.Model.RelationCardinality.OneToOne, "ONE_TO_ONE"));

    /// <summary><c>doc_official_documents.category</c>, <c>doc_tenant_documents.category</c> and <c>doc_links.category</c> (empty there when the source has none).</summary>
    public static readonly StoredVocabulary<DocCategory> DocCategory = new(
        "doc category",
        (Domain.Model.DocCategory.Runbook, "RUNBOOK"),
        (Domain.Model.DocCategory.Architecture, "ARCHITECTURE"),
        (Domain.Model.DocCategory.Adr, "ADR"),
        (Domain.Model.DocCategory.ApiEndpoint, "API_ENDPOINT"),
        (Domain.Model.DocCategory.ErrorCode, "ERROR_CODE"),
        (Domain.Model.DocCategory.Configuration, "CONFIGURATION"),
        (Domain.Model.DocCategory.Guide, "GUIDE"));

    public static readonly StoredVocabulary<DocLinkSourceKind> DocLinkSourceKind = new(
        "doc_links.source_kind",
        (Application.Docs.Interfaces.DocLinkSourceKind.Document, "DOCUMENT"),
        (Application.Docs.Interfaces.DocLinkSourceKind.Application, "APPLICATION"));

    public static readonly StoredVocabulary<DocLinkTargetKind> DocLinkTargetKind = new(
        "doc_links.target_kind",
        (Application.Docs.Interfaces.DocLinkTargetKind.Table, "TABLE"),
        (Application.Docs.Interfaces.DocLinkTargetKind.View, "VIEW"),
        (Application.Docs.Interfaces.DocLinkTargetKind.Procedure, "PROCEDURE"),
        (Application.Docs.Interfaces.DocLinkTargetKind.Column, "COLUMN"));

    /// <summary>
    /// The grantee type as it is hashed and signed in <c>GRANT_RECORDS.grantee_type</c>. The ledger keeps the representation it
    /// has always hashed (the enum names written by the grant writer), so a revocation or expiry record of a consent hashes the
    /// same text as its grant record. Not the column vocabulary of <c>CONSENTS.grantee_type</c>.
    /// </summary>
    public static readonly StoredVocabulary<GranteeType> GrantLedgerGranteeType = new(
        "GRANT_RECORDS.grantee_type",
        (Domain.Model.GranteeType.User, "User"),
        (Domain.Model.GranteeType.Group, "Group"),
        (Domain.Model.GranteeType.ServicePrincipal, "ServicePrincipal"));

    /// <summary>The effect as it is hashed in the decision JSON of a grant record (unchanged ledger representation).</summary>
    public static readonly StoredVocabulary<ConsentEffect> GrantLedgerEffect = new(
        "GRANT_RECORDS.decision_json",
        (Domain.Model.ConsentEffect.Allow, "Allow"),
        (Domain.Model.ConsentEffect.Deny, "Deny"));

    public static readonly StoredVocabulary<DataContractStatus> DataContractStatus = new(
        "data_contracts.status",
        (Domain.Model.DataContractStatus.Draft, "DRAFT"),
        (Domain.Model.DataContractStatus.Active, "ACTIVE"),
        (Domain.Model.DataContractStatus.Broken, "BROKEN"),
        (Domain.Model.DataContractStatus.Deprecated, "DEPRECATED"));

    public static readonly StoredVocabulary<Application.Governance.Contracts.ContractEnforcement> ContractEnforcement = new(
        "data_contracts.enforcement",
        (Application.Governance.Contracts.ContractEnforcement.Off, "OFF"),
        (Application.Governance.Contracts.ContractEnforcement.Warn, "WARN"),
        (Application.Governance.Contracts.ContractEnforcement.Block, "BLOCK"));

    public static readonly StoredVocabulary<AssertionType> DataContractAssertionType = new(
        "data_contract_assertions.assertion_type",
        (Domain.Model.AssertionType.Freshness, "FRESHNESS"),
        (Domain.Model.AssertionType.RowCount, "ROW_COUNT"),
        (Domain.Model.AssertionType.SqlExpression, "SQL_EXPRESSION"),
        (Domain.Model.AssertionType.Completeness, "COMPLETENESS"),
        (Domain.Model.AssertionType.SchemaCompliance, "SCHEMA_COMPLIANCE"));

    public static readonly StoredVocabulary<Application.Governance.Contracts.AssertionSeverity> AssertionSeverity = new(
        "data_contract_assertions.severity",
        (Application.Governance.Contracts.AssertionSeverity.Info, "INFO"),
        (Application.Governance.Contracts.AssertionSeverity.Warning, "WARNING"),
        (Application.Governance.Contracts.AssertionSeverity.Critical, "CRITICAL"));

    public static readonly StoredVocabulary<Application.Governance.Contracts.AssertionState> AssertionState = new(
        "data_contract_assertions.state",
        (Application.Governance.Contracts.AssertionState.Unknown, "UNKNOWN"),
        (Application.Governance.Contracts.AssertionState.Pass, "PASS"),
        (Application.Governance.Contracts.AssertionState.Fail, "FAIL"));

    public static readonly StoredVocabulary<Application.Governance.Metadata.MetadataProposalStatus> MetadataProposalStatus = new(
        "metadata_proposals.status",
        (Application.Governance.Metadata.MetadataProposalStatus.Pending, "PENDING"),
        (Application.Governance.Metadata.MetadataProposalStatus.Approved, "APPROVED"),
        (Application.Governance.Metadata.MetadataProposalStatus.Rejected, "REJECTED"),
        (Application.Governance.Metadata.MetadataProposalStatus.Expired, "EXPIRED"));

    public static readonly StoredVocabulary<DataProductLifecycle> DataProductLifecycle = new(
        "data_products.lifecycle",
        (Domain.Model.DataProductLifecycle.Proposed, "PROPOSED"),
        (Domain.Model.DataProductLifecycle.InReview, "IN_REVIEW"),
        (Domain.Model.DataProductLifecycle.Deferred, "DEFERRED"),
        (Domain.Model.DataProductLifecycle.Rejected, "REJECTED"),
        (Domain.Model.DataProductLifecycle.Published, "PUBLISHED"),
        (Domain.Model.DataProductLifecycle.Deprecated, "DEPRECATED"));

    public static readonly StoredVocabulary<ProductIntakeDecisionKind> ProductIntakeDecision = new(
        "data_product_intake_decisions.decision",
        (ProductIntakeDecisionKind.Build, "BUILD"),
        (ProductIntakeDecisionKind.Extend, "EXTEND"),
        (ProductIntakeDecisionKind.Defer, "DEFER"),
        (ProductIntakeDecisionKind.Reject, "REJECT"));
}
