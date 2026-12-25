namespace Autheris.Domain.Audit;

/// <summary>
/// Canonical catalog of all audit event types in Autheris (AUDIT §3.3).
/// </summary>
public static class AuditEventTypes
{
    // Authentication & Authorization (Tier A / C)
    public const string AuthFailed = "AUTH_FAILED";
    public const string AuthTokenRejected = "AUTH_TOKEN_REJECTED";
    public const string AuthSucceeded = "AUTH_SUCCEEDED";
    public const string AuthBruteForceDetected = "AUTH_BRUTE_FORCE_DETECTED";
    public const string AuthzEndpointDenied = "AUTHZ_ENDPOINT_DENIED";
    public const string AuthzExplain = "AUTHZ_EXPLAIN";
    public const string AuthzGrantsList = "AUTHZ_GRANTS_LIST";
    public const string AuthzEffectiveAccessReport = "AUTHZ_EFFECTIVE_ACCESS_REPORT";
    public const string AuthzEffectPreview = "AUTHZ_EFFECT_PREVIEW";
    public const string RateLimitExceeded = "RATE_LIMIT_EXCEEDED";
    public const string TokenRevoked = "TOKEN_REVOKED";
    public const string TokenRevokedHit = "TOKEN_REVOKED_HIT";

    // Catalog & Metadata Reads (Tier B)
    public const string CatalogRead = "CATALOG_READ";
    public const string MetadataExport = "METADATA_EXPORT";

    // Data Access (Tier A / B)
    public const string TableQuery = "TABLE_QUERY";
    public const string WebSqlQuery = "WEBSQL_QUERY";
    public const string WebSqlQueryDenied = "WEBSQL_QUERY_DENIED";
    public const string WebSqlCrossSourceQuery = "WEBSQL_CROSS_SOURCE_QUERY";
    public const string WebSqlCrossSourceSourceRead = "WEBSQL_CROSS_SOURCE_SOURCE_READ";
    public const string WebSqlCrossSourceSubtreeRead = "WEBSQL_CROSS_SOURCE_SUBTREE_READ";
    public const string CrossSourceRelationResolved = "CROSS_SOURCE_RELATION_RESOLVED";

    /// <summary>A GraphQL tree statement about to execute: tables, dialect, bind count and the keyed compiled-statement digest (no values).</summary>
    public const string GraphQlTreeStatement = "GRAPHQL_TREE_STATEMENT";
    public const string CrossSourceOptInChanged = "CROSS_SOURCE_OPT_IN_CHANGED";
    public const string WebSqlDmlExecuted = "WEBSQL_DML_EXECUTED";
    public const string WebSqlDmlRejected = "WEBSQL_DML_REJECTED";
    public const string WebSqlDmlFailed = "WEBSQL_DML_FAILED";
    public const string QueryExecutionError = "QUERY_EXECUTION_ERROR";
    public const string StreamSubscribe = "STREAM_SUBSCRIBE";
    public const string CdcWebhookDeliveryBatch = "CDC_WEBHOOK_DELIVERY_BATCH";
    public const string EgressShadowCopy = "EGRESS_SHADOW_COPY";

    // Governed CDC fan-out (issue #99, 99 D-B8): the batch event is Tier B; lifecycle/admin events are individually audited.
    public const string CdcDeliveryBatch = "CDC_DELIVERY_BATCH";
    public const string CdcConsumerRegistered = "CDC_CONSUMER_REGISTERED";
    public const string CdcConsumerRejected = "CDC_CONSUMER_REJECTED";
    public const string CdcConsumerDeleted = "CDC_CONSUMER_DELETED";
    public const string CdcConsumerPaused = "CDC_CONSUMER_PAUSED";
    public const string CdcConsumerResumed = "CDC_CONSUMER_RESUMED";
    public const string CdcConsumerOffsetReset = "CDC_CONSUMER_OFFSET_RESET";
    public const string CdcDeadLetterReplayed = "CDC_DEAD_LETTER_REPLAYED";
    public const string CdcStreamResync = "CDC_STREAM_RESYNC";
    public const string CdcStreamWatermarkReset = "CDC_STREAM_WATERMARK_RESET";
    public const string CdcStreamKeyRotated = "CDC_STREAM_KEY_ROTATED";
    public const string CdcPluginReceiverBound = "CDC_PLUGIN_RECEIVER_BOUND";
    public const string CdcPluginReceiverRejected = "CDC_PLUGIN_RECEIVER_REJECTED";

    // Administration & Audit Self-Governance (Tier A)
    public const string AuditRead = "AUDIT_READ";
    public const string AuditExport = "AUDIT_EXPORT";
    public const string AuditConfigChanged = "AUDIT_CONFIG_CHANGED";
    public const string AuditPipelineFault = "AUDIT_PIPELINE_FAULT";
    public const string AuditRetentionPurge = "AUDIT_RETENTION_PURGE";
    /// <summary>Genesis entry written once after the single-domain conversion; it anchors the audit and grant-record chain heads verified by the migration.</summary>
    public const string AuditChainRebased = "AUDIT_CHAIN_REBASED";

    // Catalog definition changes (Tier A, issue #94 06): declared primary key / index replacement with before and after.
    public const string CatalogKeyDefinitionChanged = "CATALOG_KEY_DEFINITION_CHANGED";

    /// <summary>
    /// #1935: a server-managed secret was created or replaced through <c>PUT /api/v1/catalog/secrets</c>: reference, reference kind
    /// (<c>refKind</c>) and action only, never the value. Generic on purpose, so #1936 reuses it for datasource secrets.
    /// </summary>
    public const string SecretWritten = "SECRET_WRITTEN";

    // Catalog visibility and tag changes (Tier A, issue #111): before/after, actor and source.
    public const string CatalogVisibilityChanged = "CATALOG_VISIBILITY_CHANGED";
    public const string CatalogTagsChanged = "CATALOG_TAGS_CHANGED";
    public const string CatalogMinGroupSizeChanged = "CATALOG_MIN_GROUP_SIZE_CHANGED";
    public const string CatalogSettingsChanged = "CATALOG_SETTINGS_CHANGED";
    public const string CatalogRequiredFiltersChanged = "CATALOG_REQUIRED_FILTERS_CHANGED";

    // Issue #111 (A-9): aggregated count of probe attempts on datasets the caller cannot manage (one entry per principal and window).
    public const string CatalogProbeSuppressed = "CATALOG_PROBE_SUPPRESSED";

    /// <summary>A statement bound for a data source referenced source metadata and was blocked before execution (rule id only, never the SQL).</summary>
    public const string SourceMetadataReadBlocked = "SOURCE_METADATA_READ_BLOCKED";

    // System Lifecycle
    public const string ServiceStarted = "SERVICE_STARTED";
    public const string ServiceStopped = "SERVICE_STOPPED";

    // Regulatory & Consent
    public const string ConsentRequested = "CONSENT_REQUESTED";
    public const string ConsentApproved = "CONSENT_APPROVED";
    public const string ConsentGranted = "CONSENT_GRANTED";
    public const string ConsentDenied = "CONSENT_DENIED";
    public const string ConsentRevoked = "CONSENT_REVOKED";
    public const string ConsentWithdrawn = "CONSENT_WITHDRAWN";
    public const string ConsentApplied = "CONSENT_APPLIED";
    public const string ConsentDescriptionChanged = "CONSENT_DESCRIPTION_CHANGED";
    public const string PatternCoverageChanged = "PATTERN_COVERAGE_CHANGED";
    public const string ConsentWorkflowConfigChanged = "CONSENT_WORKFLOW_CONFIG_CHANGED";
    public const string ConsentRouteConflict = "CONSENT_ROUTE_CONFLICT";
    public const string ConsentRequestRerouted = "CONSENT_REQUEST_REROUTED";
    public const string ConsentRequestExpired = "CONSENT_REQUEST_EXPIRED";
    public const string GrantExpiringNoticeSent = "GRANT_EXPIRING_NOTICE_SENT";
    public const string GrantExpired = "GRANT_EXPIRED";
    public const string WriteGrantChanged = "WRITE_GRANT_CHANGED";
    public const string ProfileInvalidationFailed = "PROFILE_INVALIDATION_FAILED";

    // Data products
    public const string ProductCreated = "PRODUCT_CREATED";
    public const string ProductDefinitionChanged = "PRODUCT_DEFINITION_CHANGED";
    public const string ProductRetired = "PRODUCT_RETIRED";
    public const string ProductOwnerGrantReconciliationFailed = "PRODUCT_OWNER_GRANT_RECONCILIATION_FAILED";
    public const string ProductSettingsChanged = "PRODUCT_SETTINGS_CHANGED";
    public const string ProductColumnClassificationChanged = "PRODUCT_COLUMN_CLASSIFICATION_CHANGED";
    public const string ProductAccessDenied = "PRODUCT_ACCESS_DENIED";
    public const string ProductLoaded = "PRODUCT_LOADED";
    public const string ProductLoadFailed = "PRODUCT_LOAD_FAILED";
    public const string ProductRead = "PRODUCT_READ";
    public const string ProductReprojected = "PRODUCT_REPROJECTED";
    public const string ProductIdleDropped = "PRODUCT_IDLE_DROPPED";
    public const string ProductSyncApplied = "PRODUCT_SYNC_APPLIED";
    public const string ProductSyncRejected = "PRODUCT_SYNC_REJECTED";
    public const string ProductSyncWebhookReceived = "PRODUCT_SYNC_WEBHOOK_RECEIVED";
    public const string ProductSyncWebhookRejected = "PRODUCT_SYNC_WEBHOOK_REJECTED";

    // Declarative HTTP/REST API Git sync
    public const string HttpApiSyncApplied = "HTTP_API_SYNC_APPLIED";
    public const string HttpApiSyncGovernanceApplied = "HTTP_API_SYNC_GOVERNANCE_APPLIED";
    public const string HttpApiSyncRejected = "HTTP_API_SYNC_REJECTED";

    // Plan 9: Datasources & Async Jobs
    public const string DatasourceTested = "DATASOURCE_TESTED";
    public const string DatasourceTestRequested = "DATASOURCE_TEST_REQUESTED";
    public const string DatasourceRegistered = "DATASOURCE_REGISTERED";
    public const string AdminApplyAccess = "ADMIN_APPLY_ACCESS";
    public const string AdminRegisterDatasource = "ADMIN_REGISTER_DATASOURCE";
    public const string AdminSetDatasetState = "ADMIN_SET_DATASET_STATE";
    public const string WebSqlDmlIntent = "WEBSQL_DML_INTENT";
    public const string AsyncJobSubmitted = "ASYNC_JOB_SUBMITTED";
    public const string AsyncJobCompleted = "ASYNC_JOB_COMPLETED";
    public const string AsyncJobDownloaded = "ASYNC_JOB_DOWNLOADED";
    public const string AsyncJobCancelled = "ASYNC_JOB_CANCELLED";
    public const string AsyncJobStatusRead = "ASYNC_JOB_STATUS_READ";
    public const string AsyncJobAccessDenied = "ASYNC_JOB_ACCESS_DENIED";

    // Governance classification, access plans and step-up consoles
    public const string ClassificationProposed = "CLASSIFICATION_PROPOSED";
    public const string ClassificationTransitioned = "CLASSIFICATION_TRANSITIONED";
    public const string ClassificationChanged = "CLASSIFICATION_CHANGED";
    public const string ColumnClassificationChanged = "COLUMN_CLASSIFICATION_CHANGED";
    public const string MaskRuleChanged = "MASK_RULE_CHANGED";
    public const string MaskOverrideChanged = "MASK_OVERRIDE_CHANGED";
    public const string GovernanceConfigHashRead = "GOVERNANCE_CONFIG_HASH_READ";
    public const string AccessPlanRead = "ACCESS_PLAN_READ";
    public const string TwoFactorEnrollmentStarted = "TWO_FACTOR_ENROLLMENT_STARTED";
    public const string TwoFactorEnrollmentVerified = "TWO_FACTOR_ENROLLMENT_VERIFIED";
    public const string StepUpApprovalsListed = "STEP_UP_APPROVALS_LISTED";
    public const string StepUpApprovalAttempted = "STEP_UP_APPROVAL_ATTEMPTED";

    // Universal Documentation Store & MCP Ingestion
    public const string DocIngestionBundleApplied = "DOC_INGESTION_BUNDLE_APPLIED";
    public const string DocIngestionDocumentApplied = "DOC_INGESTION_DOCUMENT_APPLIED";
    public const string DocDiscoveryRead = "DOC_DISCOVERY_READ";
    public const string DocDocumentDeleted = "DOC_DOCUMENT_DELETED";
    public const string DocLinksChanged = "DOC_LINKS_CHANGED";
    public const string DocVisibilityChanged = "DOC_VISIBILITY_CHANGED";
    public const string DocIndexSyncRequested = "DOC_INDEX_SYNC_REQUESTED";
    public const string DocLegacyImportCompleted = "DOC_LEGACY_IMPORT_COMPLETED";

    // Governed Aggregation & Semantic Layer Metrics (#28, #37, #38)
    public const string AggregateQuery = "AGGREGATE_QUERY";
    public const string GovernedAggregation = AggregateQuery;
    public const string MetricQuery = "METRIC_QUERY";

    // Zero-Read Query Analysis & Metadata Sample Read (#79, #80)
    public const string MetadataSampleRead = "METADATA_SYNTHETIC_SAMPLE";
    public const string QueryAnalysisEvaluated = "QUERY_ANALYSIS_EVALUATED";
    public const string CatalogDiscoveryArtifactsChanged = "CATALOG_DISCOVERY_ARTIFACTS_CHANGED";

    // MCP output inspection: a tool or resource result carried a suspected prompt injection and was withheld (MCP-09)
    public const string McpOutputInjectionSuspected = "MCP_OUTPUT_INJECTION_SUSPECTED";

    // Caller attribute registry administration (#129; four-eyes steps carry hashes only, never values)
    public const string CallerAttributeDefinitionPending = "CALLER_ATTRIBUTE_DEFINITION_PENDING";
    public const string CallerAttributeDefinitionApplied = "CALLER_ATTRIBUTE_DEFINITION_APPLIED";
    public const string CallerAttributeDefinitionRejected = "CALLER_ATTRIBUTE_DEFINITION_REJECTED";
    public const string CallerAttributeDefinitionDeleted = "CALLER_ATTRIBUTE_DEFINITION_DELETED";
    public const string CallerAttributeServiceSetChanged = "CALLER_ATTRIBUTE_SERVICE_SET_CHANGED";
    public const string CallerAttributeSimulationRead = "CALLER_ATTRIBUTE_SIMULATION_READ";

    // Issue #281: app-scoped trusted GraphQL documents
    public const string TrustedDocumentsReplaced = "TRUSTED_DOCUMENTS_REPLACED";
    public const string TrustedDocumentsRetired = "TRUSTED_DOCUMENTS_RETIRED";

    // Issue #447: a data source refused the ingress transport of the request (fail-closed gate)
    public const string TransportNotAllowed = "TRANSPORT_NOT_ALLOWED";

    // SCIM 2.0 Provisioning & Identity Correlation (Tier A — Required Audit)
    public const string ScimUserProvisioned = "SCIM_USER_PROVISIONED";
    public const string ScimUserUpdated = "SCIM_USER_UPDATED";
    public const string ScimUserDeprovisioned = "SCIM_USER_DEPROVISIONED";
    public const string ScimGroupProvisioned = "SCIM_GROUP_PROVISIONED";
    public const string ScimGroupDeleted = "SCIM_GROUP_DELETED";
    public const string ScimGroupMembershipChanged = "SCIM_GROUP_MEMBERSHIP_CHANGED";
    public const string PrivilegedGroupMembershipChanged = "PRIVILEGED_GROUP_MEMBERSHIP_CHANGED";
    public const string IdentityCorrelationAmbiguous = "IDENTITY_CORRELATION_AMBIGUOUS";

    // Workload identity: gateway roles applied to an authentication from the configured subject mapping (Tier A: fail-closed)
    public const string WorkloadRoleMappingApplied = "WORKLOAD_ROLE_MAPPING_APPLIED";

    // Usage Accounting & Tariffs (Tier A — Required Audit)
    public const string UsageTariffVersionAdded = "USAGE_TARIFF_VERSION_ADDED";
    public const string UsageReportRead = "USAGE_REPORT_READ";
    public const string UsageDataErased = "USAGE_DATA_ERASED";

    // Governance Domains, Object Protection, Policies & Views
    public const string PolicyChanged = "POLICY_CHANGED";
    public const string GovernanceDomainChanged = "GOVERNANCE_DOMAIN_CHANGED";
    public const string OwnerGroupAssigned = "OWNER_GROUP_ASSIGNED";
    public const string OwnerGrantsReconciled = "OWNER_GRANTS_RECONCILED";
    public const string OwnerGrantReconciliationFailed = "OWNER_GRANT_RECONCILIATION_FAILED";
    public const string ProtectionClassChanged = "PROTECTION_CLASS_CHANGED";
    public const string MaskCategoryChanged = "MASK_CATEGORY_CHANGED";
    public const string PiiFlagChanged = "PII_FLAG_CHANGED";
    public const string ViewDowngraded = "VIEW_DOWNGRADED";
    public const string ImportSamplesChanged = "IMPORT_SAMPLES_CHANGED";
    public const string ImportSamplesPiiSuspected = "IMPORT_SAMPLES_PII_SUSPECTED";
    public const string ImportSamplesPurged = "IMPORT_SAMPLES_PURGED";

    // Unified permission requests, grants, notifications & migration purge audit events
    public const string PermissionRequested = "PERMISSION_REQUESTED";
    public const string PermissionApproved = "PERMISSION_APPROVED";
    public const string PermissionRejected = "PERMISSION_REJECTED";
    public const string PermissionDecisionConflict = "PERMISSION_DECISION_CONFLICT";

    /// <summary>Issue #1121: the first of two approvals of a grant on secret data was recorded; the request awaits a second, different approver.</summary>
    public const string PermissionApprovalRecorded = "PERMISSION_APPROVAL_RECORDED";
    public const string CatalogGrantCreated = "CATALOG_GRANT_CREATED";
    public const string CatalogGrantRevoked = "CATALOG_GRANT_REVOKED";
    public const string UnmaskGrantCreated = "UNMASK_GRANT_CREATED";
    public const string GrantRenewed = "GRANT_RENEWED";
    public const string GrantRenewalRollbackFailed = "GRANT_RENEWAL_ROLLBACK_FAILED";
    public const string GrantRevoked = "GRANT_REVOKED";
    public const string GrantRevocationAttempted = "GRANT_REVOCATION_ATTEMPTED";
    public const string GrantRevokedDeprovisioned = "GRANT_REVOKED_DEPROVISIONED";

    // Externally sourced deputy relations (issue #1126): every create, change and end is audited fail-closed with source, externalId and
    // before/after.
    public const string DeputyRelationCreated = "DEPUTY_RELATION_CREATED";
    public const string DeputyRelationUpdated = "DEPUTY_RELATION_UPDATED";
    public const string DeputyRelationEnded = "DEPUTY_RELATION_ENDED";

    // Provisioning of approved grants as Unity Catalog privileges (issue #1122): every applied, revoked, failed or repaired privilege is
    // audited fail-closed with data source, securable, principal external id, privilege and the consents that wanted it.
    public const string GrantProvisioned = "GRANT_PROVISIONED";
    public const string GrantProvisioningFailed = "GRANT_PROVISIONING_FAILED";
    public const string GrantDeprovisioned = "GRANT_DEPROVISIONED";
    public const string GrantProvisioningDrift = "GRANT_PROVISIONING_DRIFT";

    public const string SelfGrant = "SELF_GRANT";
    public const string SelfGrantDenied = "SELF_GRANT_DENIED";
    public const string NotificationChannelChanged = "NOTIFICATION_CHANNEL_CHANGED";
    public const string WebhookDeliveryFailed = "WEBHOOK_DELIVERY_FAILED";
    public const string MigrationGrantsPurged = "MIGRATION_GRANTS_PURGED";

    // Declarative manifest proposals (Amendment 6): IT submits, one Data Governance member confirms or rejects.
    public const string ManifestProposalSubmitted = "MANIFEST_PROPOSAL_SUBMITTED";
    public const string ManifestProposalConfirmed = "MANIFEST_PROPOSAL_CONFIRMED";
    public const string ManifestProposalRejected = "MANIFEST_PROPOSAL_REJECTED";
    public const string ManifestProposalExpired = "MANIFEST_PROPOSAL_EXPIRED";
    public const string ManifestProposalStale = "MANIFEST_PROPOSAL_STALE";

    // dbt catalog identity rebinding (Issue #1405)
    public const string DbtUniqueIdRebound = "DBT_UNIQUE_ID_REBOUND";

    // dbt sync opt-in deactivation of an entry whose node left the manifest (Issue #1718)
    public const string DbtOrphanDeactivated = "DBT_ORPHAN_DEACTIVATED";

    // Data contract apply and enforcement changes (Issue #1971)
    public const string DataContractChanged = "DATA_CONTRACT_CHANGED";

    // Decision on a metadata proposal, a change that needs a second person (Issue #1971)
    public const string MetadataProposalDecided = "METADATA_PROPOSAL_DECIDED";

    // A bulk decision on metadata proposals or its preview: one event per run with the counts and the hash of the set (Issue #1971)
    public const string MetadataProposalsBulkDecided = "METADATA_PROPOSALS_BULK_DECIDED";

    // Assertion results reported for data contracts (Issue #1971)
    public const string ContractResultsRecorded = "CONTRACT_RESULTS_RECORDED";

    // A data contract exported as an ODCS document for a caller (Issue #1971)
    public const string ContractExported = "CONTRACT_EXPORTED";

    // An ODCS contract import that was applied or planned, and one that was refused (Issue #1971)
    public const string ContractImportApplied = "CONTRACT_IMPORT_APPLIED";
    public const string ContractImportRejected = "CONTRACT_IMPORT_REJECTED";
    public const string GlossaryImportApplied = "GLOSSARY_IMPORT_APPLIED";
    public const string GlossaryImportRejected = "GLOSSARY_IMPORT_REJECTED";
}
