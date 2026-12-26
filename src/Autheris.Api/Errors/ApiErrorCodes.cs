namespace Autheris.Api.Errors;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Stable, machine-readable error codes for RFC 7807 <c>application/problem+json</c>responses.
/// </summary>
public static class ApiErrorCodes
{
    public const string BadRequest = "BAD_REQUEST";
    public const string InvalidQuery = "INVALID_QUERY";

    /// <summary>The request carries an <c>X-Tenant-ID</c> header; Autheris has a single governance domain.</summary>
    public const string TenantHeaderNotSupported = "TENANT_HEADER_NOT_SUPPORTED";
    public const string InvalidDomainScope = "INVALID_DOMAIN_SCOPE";
    public const string InvalidJson = "INVALID_JSON";
    public const string MissingRequiredField = "MISSING_REQUIRED_FIELD";
    public const string RequestTimeout = "REQUEST_TIMEOUT";
    public const string UriTooLong = "URI_TOO_LONG";
    public const string RequestHeaderFieldsTooLarge = "REQUEST_HEADER_FIELDS_TOO_LARGE";
    public const string PayloadTooLarge = "PAYLOAD_TOO_LARGE";
    public const string UnsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE";
    public const string NotAcceptable = "NOT_ACCEPTABLE";
    public const string Unauthorized = "UNAUTHORIZED";
    public const string AccessDenied = "ACCESS_DENIED";

    /// <summary>Issue #447: the data source does not allow the ingress transport (also for an unknown source).</summary>
    public const string TransportNotAllowed = "TRANSPORT_NOT_ALLOWED";
    public const string ReadOnlyToken = "READ_ONLY_TOKEN";
    public const string ConsentOnlyToken = "CONSENT_ONLY_TOKEN";
    public const string CsrfValidationFailed = "CSRF_VALIDATION_FAILED";
    public const string UntrustedOrigin = "UNTRUSTED_ORIGIN";
    public const string ResourceNotFound = "RESOURCE_NOT_FOUND";
    public const string Conflict = "CONFLICT";
    public const string UnprocessableEntity = "UNPROCESSABLE_ENTITY";
    public const string TooManyRequests = "TOO_MANY_REQUESTS";
    public const string InternalError = "INTERNAL_ERROR";
    public const string NotImplemented = "NOT_IMPLEMENTED";
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";
    public const string InsufficientMemory = "INSUFFICIENT_MEMORY";
    public const string GatewayTimeout = "GATEWAY_TIMEOUT";

    // Domain / feature specific codes
    public const string WebhookPayloadInvalid = "WEBHOOK_PAYLOAD_INVALID";
    public const string WebhookSignatureOrFormatInvalid = "WEBHOOK_SIGNATURE_OR_FORMAT_INVALID";
    public const string CdcFilterInvalid = "CDC_FILTER_INVALID";
    public const string CdcTargetUrlNotAllowed = "CDC_TARGET_URL_NOT_ALLOWED";
    public const string CdcCustomHeaderNotAllowed = "CDC_CUSTOM_HEADER_NOT_ALLOWED";
    public const string CdcSecretRequired = "CDC_SECRET_REQUIRED";
    public const string CdcSecretStoreUnavailable = "CDC_SECRET_STORE_UNAVAILABLE";
    public const string CdcSnapshotTooLarge = "CDC_SNAPSHOT_TOO_LARGE";
    public const string CdcStoreBusy = "CDC_STORE_BUSY";
    public const string CdcSubscriptionQuotaExceeded = "CDC_SUBSCRIPTION_QUOTA_EXCEEDED";
    public const string AccessProfilePlainSubjectsRemoved = "ACCESS_PROFILE_PLAIN_SUBJECTS_REMOVED";
    public const string RowFilterSyntaxInvalid = "ROW_FILTER_SYNTAX_INVALID";
    public const string DbtProposalConflict = "DBT_PROPOSAL_CONFLICT";
    public const string DbtManifestInvalid = "DBT_MANIFEST_INVALID";
    public const string RequiredFilterColumnMissing = "REQUIRED_FILTER_COLUMN_MISSING";
    public const string HttpRequiredArgumentMissing = "HTTP_REQUIRED_ARGUMENT_MISSING";

    /// <summary>The upstream of a declarative HTTP table answered with a non-success status (502; the message names the numeric status only).</summary>
    public const string HttpUpstreamError = "HTTP_UPSTREAM_ERROR";

    /// <summary>A paged HTTP table has more pages than its <c>maxPages</c> (400; the text names the table and its paging settings).</summary>
    public const string HttpPageLimitExceeded = "HTTP_PAGE_LIMIT_EXCEEDED";

    /// <summary>A paged HTTP table is larger than its <c>maxStagedRows</c> or <c>maxStagedBytes</c> (400; the text names the table and the setting).</summary>
    public const string HttpStagingLimitExceeded = "HTTP_STAGING_LIMIT_EXCEEDED";
    public const string InvalidSecretRef = "INVALID_SECRET_REF";
    public const string DataContractInvalid = "DATA_CONTRACT_INVALID";
    public const string ContractImportRejected = "CONTRACT_IMPORT_REJECTED";
    public const string ContractImportConflict = "CONTRACT_IMPORT_CONFLICT";
    public const string ContractImportBusy = "CONTRACT_IMPORT_BUSY";
    public const string GlossaryImportRejected = "GLOSSARY_IMPORT_REJECTED";
    public const string GlossaryImportConflict = "GLOSSARY_IMPORT_CONFLICT";
    public const string GlossaryImportBusy = "GLOSSARY_IMPORT_BUSY";
    public const string MetadataProposalConflict = "METADATA_PROPOSAL_CONFLICT";
    public const string MetadataProposalSelectionChanged = "METADATA_PROPOSAL_SELECTION_CHANGED";
    public const string MetadataProposalsInterrupted = "METADATA_PROPOSALS_INTERRUPTED";
    public const string CatalogReservedSourceName = "CATALOG_RESERVED_SOURCE_NAME";
    public const string OlapQueryFailed = "OLAP_QUERY_FAILED";
    public const string OlapResultTooLarge = "OLAP_RESULT_TOO_LARGE";
    public const string GovernancePlanInvalid = "GOVERNANCE_PLAN_INVALID";
    public const string ProcedureArgumentInvalid = "PROCEDURE_ARGUMENT_INVALID";
    public const string VirtualFilterConflict = "VIRTUAL_FILTER_CONFLICT";
    public const string ResourceLocked = "RESOURCE_LOCKED";
    public const string GrantRecordUnavailable = "GRANT_RECORD_UNAVAILABLE";
    /// <summary>The governance database is unreachable; the request failed closed (503, Retry-After). Readiness is unchanged.</summary>
    public const string GovernanceStoreUnavailable = "GOVERNANCE_STORE_UNAVAILABLE";
    /// <summary>Several replicas run without shared cluster state; every request fails closed (503, Retry-After) until the extra replicas are gone.</summary>
    public const string ClusterTopologyConflict = "CLUSTER_TOPOLOGY_CONFLICT";
    public const string VirtualFilterInvalid = "VIRTUAL_FILTER_INVALID";
    public const string ManifestProposalStale = "MANIFEST_PROPOSAL_STALE";
    public const string ManifestProposalClosed = "MANIFEST_PROPOSAL_CLOSED";

    // O-5b step 2: codes of the migrated bare error bodies. Registered here once so no later work package touches this file.
    public const string ProcedureRejected = "PROCEDURE_REJECTED";
    public const string InvalidTag = "INVALID_TAG";
    public const string InvalidColumns = "INVALID_COLUMNS";
    public const string TagLimitExceeded = "TAG_LIMIT_EXCEEDED";
    public const string OffsetNotSupported = "OFFSET_NOT_SUPPORTED";
    public const string KeysetStreamingUnavailable = "KEYSET_STREAMING_UNAVAILABLE";
    public const string InvalidCursor = "INVALID_CURSOR";
    public const string DataOwnerApprovalRequired = "DATA_OWNER_APPROVAL_REQUIRED";
    public const string InvalidGranteeType = "INVALID_GRANTEE_TYPE";
    public const string InvalidTable = "INVALID_TABLE";
    public const string ApiVersionSunset = "API_VERSION_SUNSET";
    public const string ApiVersionUpgradeRequired = "API_VERSION_UPGRADE_REQUIRED";
    public const string IndividualGrantExceedsMaximum = "INDIVIDUAL_GRANT_EXCEEDS_MAXIMUM";
    public const string DbtManifestPartial = "DBT_MANIFEST_PARTIAL";
    public const string InvalidAggregateFunction = "INVALID_AGGREGATE_FUNCTION";
    public const string InvalidAggregationQuery = "INVALID_AGGREGATION_QUERY";
    public const string InvalidAnalysisRequest = "INVALID_ANALYSIS_REQUEST";
    public const string InvalidConsentBundle = "INVALID_CONSENT_BUNDLE";
    public const string InvalidDataset = "INVALID_DATASET";
    public const string InvalidMetricsRequest = "INVALID_METRICS_REQUEST";
    public const string InvalidMetricQuery = "INVALID_METRIC_QUERY";
    public const string MetricNotFound = "METRIC_NOT_FOUND";
    public const string CallerAttributeInvalidRequest = "CALLER_ATTRIBUTE_INVALID_REQUEST";
    public const string AggNegatedFilterRejected = "AGG_NEGATED_FILTER_REJECTED";
    public const string OlapTimeout = "OLAP_TIMEOUT";
    public const string OlapAccessDenied = "OLAP_ACCESS_DENIED";
    public const string OlapStagingTooLarge = "OLAP_STAGING_TOO_LARGE";
    public const string OlapFailed = "OLAP_FAILED";
    public const string OlapCapacity = "OLAP_CAPACITY";

    // O-5b step 2: codes of the middleware that used to write raw JSON; each is a fixed code, never derived from input.
    public const string AuthPluginFailed = "AUTH_PLUGIN_FAILED";
    public const string AuthPluginTimeout = "AUTH_PLUGIN_TIMEOUT";
    public const string TokenRevocationUnavailable = "TOKEN_REVOCATION_UNAVAILABLE";
    public const string IncrementalStreamLimitExceeded = "INCREMENTAL_STREAM_LIMIT_EXCEEDED";
    public const string InvalidSchemaContract = "INVALID_SCHEMA_CONTRACT";
    public const string PersistentConnectionLimitExceeded = "PERSISTENT_CONNECTION_LIMIT_EXCEEDED";
    public const string ResourceGroupQueueFull = "RESOURCE_GROUP_QUEUE_FULL";
    public const string ResourceGroupTimeout = "RESOURCE_GROUP_TIMEOUT";
    public const string RateLimitExceeded = "RATE_LIMIT_EXCEEDED";
    public const string ScopeConcurrencyExceeded = "SCOPE_CONCURRENCY_EXCEEDED";
    public const string UnauthorizedNoSid = "UNAUTHORIZED_NO_SID";

    // Final fixes (no legacy bodies): table cache administration and the TOTP enrollment verification; fixed codes, never derived from input.
    public const string InvalidTableIdentifier = "INVALID_TABLE_IDENTIFIER";
    public const string TableNotRegistered = "TABLE_NOT_REGISTERED";
    public const string TotpCodeRequired = "TOTP_CODE_REQUIRED";
    public const string TotpNoPendingEnrollment = "TOTP_NO_PENDING_ENROLLMENT";
    public const string TotpCurrentCodeRequired = "TOTP_CURRENT_CODE_REQUIRED";
    public const string TotpCodeInvalid = "TOTP_CODE_INVALID";
    public const string TokenRevoked = "TOKEN_REVOKED";
    public const string CdcRestrictedScopeForbidden = "CDC_RESTRICTED_SCOPE_FORBIDDEN";
    public const string DiscoveryNotPermitted = "DISCOVERY_NOT_PERMITTED";
    public const string UsageAuditUnavailable = "USAGE_AUDIT_UNAVAILABLE";
    public const string UsageReportInvalidRange = "USAGE_REPORT_INVALID_RANGE";
    public const string UsageQuotaExceeded = "USAGE_QUOTA_EXCEEDED";
    public const string UsageQuotaUnavailable = "USAGE_QUOTA_UNAVAILABLE";
    public const string IdempotencyKeyRequired = "IDEMPOTENCY_KEY_REQUIRED";
    public const string PreconditionRequired = "PRECONDITION_REQUIRED";

    /// <summary>The one 412 code: a stale or malformed <c>If-Match</c> (entity tag or version) on any write.</summary>
    public const string PreconditionFailed = "PRECONDITION_FAILED";
    public const string IdempotencyKeyReused = "IDEMPOTENCY_KEY_REUSED";
    public const string CursorExpired = "CURSOR_EXPIRED";
    public const string GrantAlreadyEnded = "GRANT_ALREADY_ENDED";
    public const string AlreadyCovered = "ALREADY_COVERED";
    public const string DuplicatePendingRequest = "DUPLICATE_PENDING_REQUEST";
    public const string RateLimited = "RATE_LIMITED";
    public const string DecisionExceedsRequest = "DECISION_EXCEEDS_REQUEST";
    public const string InvalidArtifact = "INVALID_ARTIFACT";
    public const string DocExists = "DOC_EXISTS";
    public const string DocIdReserved = "DOC_ID_RESERVED";
    public const string DocQuotaExceeded = "DOC_QUOTA_EXCEEDED";
    public const string DocTooLarge = "DOC_TOO_LARGE";
    public const string DocEmpty = "DOC_EMPTY";
    public const string ZipBombDetected = "ZIP_BOMB_DETECTED";
    public const string ZipSlipAttempt = "ZIP_SLIP_ATTEMPT";
    public const string TargetNotWritable = "TARGET_NOT_WRITABLE";
    public const string StepUpRequired = "STEP_UP_REQUIRED";
    public const string StepUpUnavailable = Autheris.Domain.Exceptions.HitLStepUpUnavailableException.Code;
    public const string InvalidFormat = Autheris.Application.Runtime.Jobs.Services.AsyncQueryJobFormat.InvalidFormatCode;
    public const string AsyncJobResultNodeLocal = Autheris.Application.Runtime.Jobs.Services.AsyncJobResultUnavailableException.Code;

    // Git sync commit rejections (#1636): fixed codes; the specific cause travels in the closed-set "reason" extension.
    public const string ProductSyncRejected = Autheris.Application.Products.Sync.ProductSyncRejectedException.StableCode;
    public const string HttpApiSyncRejected = Autheris.Application.Catalog.Sync.HttpApiSyncRejectedException.StableCode;

    /// <summary>#1615: a functional-right change refused because the right cannot be conferred by the caller.</summary>
    public const string FunctionalRightNotConferrable = "FUNCTIONAL_RIGHT_NOT_CONFERRABLE";

    /// <summary>A functional-right change refused because it would grant or widen access for the writer.</summary>
    public const string FunctionalRightSelfWidening = "FUNCTIONAL_RIGHT_SELFWIDENING";

    /// <summary>A functional-right change refused because its audit entry could not be written.</summary>
    public const string FunctionalRightAuditFailed = "FUNCTIONAL_RIGHT_AUDITFAILED";

    private static readonly Regex CodeFormat = new("^[A-Z][A-Z0-9_]{2,63}$", RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    // Registered codes: this class plus the stable code sets of the domain/application layers that surface through dynamic sources
    // (mapped.Code, ex.Code, decision.ErrorCode). Anything else is never echoed (NL-SC-27).
    private static readonly HashSet<string> Registered = BuildRegistry();

    /// <summary>The REST echo allowlist: every code a REST problem body may carry (part of <see cref="ErrorCodeRegistry"/>).</summary>
    internal static IReadOnlyCollection<string> RegisteredCodes => Registered;

    /// <summary>True when the code matches the governed format and is a registered code.</summary>
    public static bool IsGoverned(string? code) =>
        !string.IsNullOrEmpty(code) && code.Length <= 64 && CodeFormat.IsMatch(code) &&
        (Registered.Contains(code) || code.StartsWith(CallerAttributePrefix, StringComparison.Ordinal));

    // Governed code family: the caller-attribute administration derives its codes from fixed exception codes (never from input).
    private const string CallerAttributePrefix = "CALLER_ATTRIBUTE_";

    /// <summary>The code used when a caller supplies an ungoverned code: the status default.</summary>
    public static string StatusDefault(int statusCode) => statusCode switch
    {
        StatusCodes.Status400BadRequest => BadRequest,
        StatusCodes.Status401Unauthorized => Unauthorized,
        StatusCodes.Status403Forbidden => AccessDenied,
        StatusCodes.Status404NotFound => ResourceNotFound,
        StatusCodes.Status409Conflict => Conflict,
        StatusCodes.Status413PayloadTooLarge => PayloadTooLarge,
        StatusCodes.Status415UnsupportedMediaType => UnsupportedMediaType,
        StatusCodes.Status422UnprocessableEntity => UnprocessableEntity,
        StatusCodes.Status429TooManyRequests => TooManyRequests,
        StatusCodes.Status501NotImplemented => NotImplemented,
        StatusCodes.Status503ServiceUnavailable => ServiceUnavailable,
        StatusCodes.Status504GatewayTimeout => GatewayTimeout,
        >= 500 => InternalError,
        _ => BadRequest
    };

    /// <summary>The code to emit for <paramref name="code"/>: itself when governed, else the status default.</summary>
    public static string Resolve(int statusCode, string? code) => IsGoverned(code) ? code! : StatusDefault(statusCode);

    private static HashSet<string> BuildRegistry()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var type in new[]
        {
            typeof(ApiErrorCodes),
            typeof(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes),
            typeof(Autheris.Domain.Model.CdcActivationCodes),
            typeof(Autheris.Application.Governance.Grants.GrantErrorCodes),
            typeof(Autheris.Application.DataSources.Changes.ChangeDetectionErrorCodes),
            typeof(Autheris.Application.VirtualFilters.Federation.VirtualFilterErrorCodes),
            typeof(Autheris.Application.Analytics.AggregationErrorCodes),
            typeof(Autheris.Domain.Model.AccessProfileAssignmentRules),
            typeof(Autheris.Application.ConsentRequests.ConsentDecisionErrorCodes),
            typeof(Autheris.Application.Products.ProductErrorCodes),
            typeof(Autheris.Application.Sql.View.WebSqlViewException),
            typeof(Autheris.Application.Policy.Classification.ClassificationAdminErrorCodes),
            typeof(Autheris.Application.Governance.Ownership.DeputyRelationErrorCodes),
            typeof(Autheris.Application.Governance.Writes.BoundedRowWriteErrorCodes)
        })
        {
            foreach (var field in type.GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static))
            {
                if (field is { IsLiteral: true, IsInitOnly: false } && field.FieldType == typeof(string) && field.GetRawConstantValue() is string value)
                {
                    set.Add(value);
                }
            }
        }

        return set;
    }
}
