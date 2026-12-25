using System.Collections.Generic;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The routes that moved under <c>/api/v1</c> (and, for the consent, manifest and caller-scoped routes, within it). Each entry is "METHODS old-pattern" and its new pattern; the patterns are the raw
/// route templates of the mapped endpoints. The list is the single source for the metadata preservation test and the namespace tests.
/// </summary>
internal static class ApiNamespaceMoves
{
    /// <summary>Retired prefixes; no mapped route may start with one of them.</summary>
    internal static readonly string[] RetiredPrefixes =
    [
        "/api/governance", "/api/auth", "/api/admin", "/api/webhooks", "/api/dev",
        "/modules/dbt", "/modules/events",
        "/api/v1/consent", "/api/v1/governance/consents", "/api/v1/usage/me", "/api/v1/governance/2fa",
    ];

    /// <summary>
    /// Moves whose target route a later issue removed: the consent grant list moved to <c>/api/v1/consents/grants</c> (#1624) and was then
    /// replaced by the one grant listing <c>GET /api/v1/grants</c> (#1691); the tenant registry administration moved to
    /// <c>/api/v1/admin/tenant-registry</c> (#1624) and was removed with the tenant dimension (#1851); the OpenMetadata webhook moved to
    /// <c>/api/v1/webhooks/openmetadata</c> (#1624) and was removed with the OpenMetadata module (#1921); the Article 10 certificate moved to
    /// <c>/api/v1/governance/eu-ai-act</c> (#1624) and was removed (#2065). Neither the old nor the new pattern may be mapped.
    /// </summary>
    internal static readonly string[] RemovedAfterMove =
    [
        "GET /api/v1/consent/grants",
        "POST /api/admin/tenant-registry/{tenantId}/resolve-collision",
        "POST /api/webhooks/openmetadata",
        "GET /api/governance/eu-ai-act/article-10-certificate",
    ];

    internal static readonly IReadOnlyList<(string Old, string New)> Moves =
    [
        ("GET /api/governance/principals", "/api/v1/governance/principals"),
        ("POST /api/governance/classification/classify-table", "/api/v1/governance/classification/classify-table"),
        ("GET /api/governance/classification/proposals/{proposalId:guid}", "/api/v1/governance/classification/proposals/{proposalId:guid}"),
        ("POST /api/governance/classification/proposals/{proposalId:guid}/decision", "/api/v1/governance/classification/proposals/{proposalId:guid}/decision"),
        ("GET /api/governance/classification/config-hash", "/api/v1/governance/classification/config-hash"),
        ("POST /api/governance/catalog/ingest-openapi", "/api/v1/governance/catalog/ingest-openapi"),
        ("POST /api/governance/plans", "/api/v1/governance/plans"),
        ("GET /api/governance/plans/{planId}", "/api/v1/governance/plans/{planId}"),
        ("POST /api/governance/plans/{planId}/confirm", "/api/v1/governance/plans/{planId}/confirm"),
        ("POST /api/governance/plans/{planId}/apply", "/api/v1/governance/plans/{planId}/apply"),
        ("POST /api/governance/hitl/tickets/{ticketId}/decision", "/api/v1/governance/hitl/tickets/{ticketId}/decision"),
        ("GET /api/governance/system/metrics", "/api/v1/governance/system/metrics"),
        ("GET /api/governance/system/health", "/api/v1/governance/system/health"),
        ("GET /api/governance/system/resource-groups", "/api/v1/governance/system/resource-groups"),
        ("GET /api/governance/sunsetting/rules", "/api/v1/governance/sunsetting/rules"),
        ("POST /api/governance/sunsetting/rules", "/api/v1/governance/sunsetting/rules"),
        ("POST /api/governance/sunsetting/evaluate", "/api/v1/governance/sunsetting/evaluate"),
        ("GET /api/governance/eu-ai-act/article-10-certificate", "/api/v1/governance/eu-ai-act/article-10-certificate"),
        ("GET /api/governance/gdpr/export-pdf", "/api/v1/governance/gdpr/export-pdf"),
        ("GET /api/auth/login", "/api/v1/auth/login"),
        ("POST /api/auth/login", "/api/v1/auth/login"),
        ("POST /api/auth/logout", "/api/v1/auth/logout"),
        ("GET /api/auth/session", "/api/v1/me/session"),
        ("POST /api/admin/tokens/revoke", "/api/v1/admin/tokens/revoke"),
        ("POST /api/admin/tenant-registry/{tenantId}/resolve-collision", "/api/v1/admin/tenant-registry/{tenantId}/resolve-collision"),
        ("GET /api/admin/trusted-documents/", "/api/v1/admin/trusted-documents/"),
        ("PUT /api/admin/trusted-documents/{appId}/{version}", "/api/v1/admin/trusted-documents/{appId}/{version}"),
        ("DELETE /api/admin/trusted-documents/{appId}/{version}", "/api/v1/admin/trusted-documents/{appId}/{version}"),
        ("GET /api/admin/trusted-documents/{appId}", "/api/v1/admin/trusted-documents/{appId}"),
        ("POST /api/webhooks/openmetadata", "/api/v1/webhooks/openmetadata"),
        ("POST /api/webhooks/dbt-cloud", "/api/v1/webhooks/dbt-cloud"),
        ("GET /api/dev/info", "/api/v1/dev/info"),
        ("GET /api/dev/personas", "/api/v1/dev/personas"),
        ("GET /api/dev/login/{persona}", "/api/v1/dev/login/{persona}"),
        ("POST /modules/dbt/sync", "/api/v1/integrations/dbt/sync"),
        ("POST /modules/dbt/governance", "/api/v1/integrations/dbt/governance"),
        ("GET /modules/dbt/exposures", "/api/v1/integrations/dbt/exposures"),
        ("GET /modules/dbt/proposals", "/api/v1/integrations/dbt/proposals"),
        ("POST /modules/dbt/proposals/{id:guid}/decision", "/api/v1/integrations/dbt/proposals/{id:guid}/decision"),
        ("POST /modules/dbt/run-results", "/api/v1/integrations/dbt/run-results"),
        ("GET /modules/dbt/health", "/api/v1/integrations/dbt/health"),
        ("POST /modules/dbt/health/reset", "/api/v1/integrations/dbt/health/reset"),
        ("POST /modules/dbt/semantic-manifest", "/api/v1/integrations/dbt/semantic-manifest"),
        ("POST /modules/events/v1/cdc/events", "/api/v1/cdc/events"),
        ("GET /modules/events/v1/cdc/subscriptions", "/api/v1/cdc/subscriptions"),
        ("POST /modules/events/v1/cdc/subscriptions", "/api/v1/cdc/subscriptions"),
        ("DELETE /modules/events/v1/cdc/subscriptions/{id}", "/api/v1/cdc/subscriptions/{id}"),
        ("GET /modules/events/v1/cdc/streams", "/api/v1/cdc/streams"),
        ("POST /modules/events/v1/cdc/streams/{id}/resync", "/api/v1/cdc/streams/{id}/resync"),
        ("POST /modules/events/v1/cdc/streams/{id}/rotate-image-key", "/api/v1/cdc/streams/{id}/rotate-image-key"),
        ("POST /modules/events/v1/cdc/streams/{id}/reset-watermark", "/api/v1/cdc/streams/{id}/reset-watermark"),
        ("GET /api/v1/consent/events", "/api/v1/consents/events"),
        ("GET /api/v1/consent/grant-records/keys", "/api/v1/consents/grant-records/keys"),
        ("GET /api/v1/consent/grant-records/proof", "/api/v1/consents/grant-records/proof"),
        ("GET /api/v1/consent/grant-records/{seq:long}", "/api/v1/consents/grant-records/{seq:long}"),
        ("GET /api/v1/consent/grants", "/api/v1/consents/grants"),
        ("GET /api/v1/consent/grants/{id:guid}", "/api/v1/consents/grants/{id:guid}"),
        ("GET /api/v1/consent/requests", "/api/v1/consents/requests"),
        ("GET /api/v1/consent/requests/{id:guid}", "/api/v1/consents/requests/{id:guid}"),
        ("POST /api/v1/consent/catalog-grants/{id:guid}/revoke", "/api/v1/consents/catalog-grants/{id:guid}/revoke"),
        ("POST /api/v1/consent/grant-records/verify", "/api/v1/consents/grant-records/verify"),
        ("POST /api/v1/consent/grants/{id:guid}/renew", "/api/v1/consents/grants/{id:guid}/renew"),
        ("POST /api/v1/consent/grants/{id:guid}/revoke", "/api/v1/consents/grants/{id:guid}/revoke"),
        ("POST /api/v1/consent/profile-assignments/{id:guid}/revoke", "/api/v1/consents/profile-assignments/{id:guid}/revoke"),
        ("POST /api/v1/consent/requests", "/api/v1/consents/requests"),
        ("POST /api/v1/consent/requests/{id:guid}/decision", "/api/v1/consents/requests/{id:guid}/decision"),
        ("POST /api/v1/consent/requests/{id:guid}/withdraw", "/api/v1/consents/requests/{id:guid}/withdraw"),
        ("POST /api/v1/consent/self-grants", "/api/v1/consents/self-grants"),
        ("POST /api/v1/governance/consents/apply", "/api/v1/governance/consent-manifests/apply"),
        ("GET /api/v1/governance/consents/proposals/{id:guid}", "/api/v1/governance/consent-manifests/proposals/{id:guid}"),
        ("POST /api/v1/governance/consents/proposals/{id:guid}/decision", "/api/v1/governance/consent-manifests/proposals/{id:guid}/decision"),
        ("POST /api/v1/governance/consents/bundle", "/api/v1/consents/bundle"),
        ("GET /api/v1/usage/me", "/api/v1/me/usage"),
        ("POST /api/v1/governance/2fa/enroll", "/api/v1/me/2fa/enroll"),
        ("POST /api/v1/governance/2fa/verify-enrollment", "/api/v1/me/2fa/verify-enrollment"),
    ];
}
