using Microsoft.Extensions.Configuration;

namespace Autheris.Api.Configuration;

/// <summary>
/// ADR-012 / concept phase 4 and the no-legacy sweep: removed keys fail startup on <b>presence</b>, whatever their value (<c>false</c> included),
/// instead of being ignored or merely warned about. Messages name the key and its replacement, never a value (DEF-SC-11).
/// </summary>
public static class LegacySwitchGuard
{
    private const string G = "Gateway:";

    /// <summary>Removed key (relative to <c>Gateway:</c>) to its replacement.</summary>
    public static IReadOnlyDictionary<string, string> Replacements { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Authentication:danger_allow_anonymous_access"] = "Insecure:danger_allow_anonymous_access",
            ["GovernanceDb:danger_bypass_consent_checks"] = "Insecure:danger_bypass_consent_checks",
            ["GovernanceDb:warn_auto_approve_access_requests"] = "Insecure:warn_auto_approve_access_requests",
            ["RateLimiting:warn_disable_rate_limiting"] = "Insecure:warn_disable_rate_limiting",
            ["GraphQL:warn_allow_all_cors_origins"] = "Insecure:warn_allow_all_cors_origins",
            ["GraphQL:warn_relaxed_query_limits"] = "Insecure:warn_relaxed_query_limits",
            ["GraphQL:warn_enable_introspection"] = "Insecure:warn_enable_introspection",
            ["DataMasking:danger_disable_column_masking"] = "Insecure:danger_disable_column_masking",
            ["Mcp:warn_allow_unmasked_ai_access"] = "Insecure:warn_allow_unmasked_ai_access",
            ["Mcp:danger_bypass_mcp_auth"] = "Insecure:danger_bypass_mcp_auth",
            ["Lakehouse:warn_allow_unsigned_s3_requests"] = "Insecure:warn_allow_unsigned_s3_requests",
            ["Lakehouse:danger_bypass_lakehouse_auth"] = "Insecure:danger_bypass_lakehouse_auth",
            ["Dbt:danger_bypass_webhook_signature_validation"] = "Insecure:danger_bypass_dbt_cloud_webhook_signature",
            ["WebSql:warn_allow_dml"] = "WebSql:AllowDml",
            ["Insecure:warn_allow_websql_dml"] = "WebSql:AllowDml",
            ["Profile"] = "Dev:Preset",
            // The WebSQL-only allowlist became the channel-neutral one that every channel enforces identically.
            ["WebSql:AllowedDataSources"] = "DataSources:Allowlist"
        };

    /// <summary>Removed keys (relative to <c>Gateway:</c>) without a replacement: the behaviour they enabled no longer exists.</summary>
    public static IReadOnlyDictionary<string, string> Removed { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Tenancy:Mode"] = "was removed; Autheris has a single governance domain. Delete the key.",
            ["Authentication:ForwardAuth:DefaultTenantId"] = "was removed; Autheris has a single governance domain. Delete the key.",
            ["Insecure:warn_fallback_default_tenant_for_webhooks"] = "was removed together with the behaviour it enabled (unbound webhooks are always rejected); delete the key.",
            // #1861: the one global webhook bypass became one Development-only flag per webhook.
            ["Insecure:danger_bypass_webhook_signature_validation"] = "was replaced by per-webhook Development-only flags; use 'Gateway:Insecure:danger_bypass_dbt_cloud_webhook_signature' instead.",
            ["Insecure:danger_allow_anonymous_webhooks"] = "was removed; inbound webhooks always require a signature header. For local development use 'Gateway:Insecure:danger_bypass_dbt_cloud_webhook_signature'.",
            // #1921: the OpenMetadata module, its webhook and its outbound client were removed; their former switches have no successor.
            ["OpenMetadata:danger_bypass_webhook_signature_validation"] = "was removed together with the OpenMetadata webhook; delete the key.",
            ["OpenMetadata:warn_ignore_webhook_timestamp_tolerance"] = "was removed together with the OpenMetadata webhook; delete the key.",
            ["OpenMetadata:danger_allow_untrusted_certificates"] = "was removed together with the OpenMetadata module; delete the key.",
            ["Insecure:danger_bypass_openmetadata_webhook_signature"] = "was removed together with the OpenMetadata webhook; delete the key.",
            ["Caching:Redis:FailClosedOnRevocationLookupError"] = "was removed together with the behaviour it enabled (a failed token revocation lookup always rejects the token); delete the key.",
            ["OpenSchema"] = "OpenSchema was removed (OD-19). Authenticated users discover the catalog by default; anonymous catalog access is not supported. Remove the key.",
            ["Catalog:OpenSchema"] = "OpenSchema was removed (OD-19). Authenticated users discover the catalog by default; anonymous catalog access is not supported. Remove the key.",
            ["Catalog:DefaultVisibility"] = "was removed with the Hidden/Summary/Full tier model (OD-19). Every object is discoverable unless it is explicitly hidden (PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings {\"hidden\":true}); delete the key.",
            ["WebSql:DmlWriterRoles"] = "was removed; governed writes use explicit approved WriteRules on consents or access profiles. Delete the key.",
            // X1: the WebSQL governance bypass had no effect since the AST compiler cutover; every WebSQL statement is governed.
            ["Insecure:danger_bypass_websql_governance"] = "was removed; it had no effect (every WebSQL statement is governed). Delete the key.",
            ["WebSql:danger_bypass_sql_governance"] = "was removed; it had no effect (every WebSQL statement is governed). Delete the key."
        };

    /// <summary>Returns one message per removed key that is present (any value).</summary>
    public static IReadOnlyList<string> FindViolations(IConfiguration configuration) =>
        Replacements
            .Where(r => configuration.GetSection(G + r.Key).Exists())
            .Select(r => $"'{G}{r.Key}' was removed; use '{G}{r.Value}' instead.")
            .Concat(Removed
                .Where(r => configuration.GetSection(G + r.Key).Exists())
                .Select(r => $"'{G}{r.Key}': {r.Value}"))
            .ToList();

    public static void ThrowIfLegacyKeysSet(IConfiguration configuration)
    {
        var violations = FindViolations(configuration);
        if (violations.Count > 0)
        {
            throw new InvalidOperationException(
                "Removed configuration keys are still configured:" + Environment.NewLine + string.Join(Environment.NewLine, violations));
        }
    }
}
