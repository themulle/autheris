namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;

/// <summary>
/// Closed allowlist of the governance tables that were platform-wide before the single governance domain (they never carried a tenant
/// column) and the <c>scope</c>-keyed classification tables (<c>scope</c> is the platform default <c>*</c> or <c>local</c>). Tables whose
/// rows belong to a parent row are listed in <see cref="ParentScoped"/>. An architecture test derives the expected set from the governance
/// base and steps, so the list cannot drift.
/// </summary>
public static class GovernanceGlobalTables
{
    /// <summary>Platform-wide tables.</summary>
    private static readonly string[] Platform =
    [
        "TABLES", // Platform-wide catalog table registry
        "TABLE_COLUMNS", // Column definitions of registered catalog tables
        "POLICY_EPOCHS", // Global policy version epochs
        "CATALOG_STATE", // Global schema and catalog state tracking
        "TABLE_RELATIONS", // Cross-table relations and foreign keys
        "TABLE_RELATION_KEYS", // Relation key mappings
        "TABLE_PRIMARY_KEY_COLUMNS", // Table primary key metadata
        "TABLE_INDEXES", // Physical index metadata
        "TABLE_INDEX_COLUMNS", // Physical index columns
        "TABLE_TAGS", // Tags for catalog tables
        "TABLE_CATALOG_SETTINGS", // Global catalog configuration settings
        "COLUMN_CATALOG_SETTINGS", // Global column catalog settings (discovery hiding)
        "DOC_OFFICIAL_DOCUMENTS", // Official documentation written only by a GatewayAdmin
        "MIGRATION_PURGE_REPORT", // Purge report of the schema migration
        "VIRTUAL_FILTER_GENERATION", // Single-row cache generation of the virtual filters
        "CALLER_ATTRIBUTE_GENERATION", // Single-row cache generation of the caller attributes
        "AUTHERIS_CDC_WATERMARKS", // CDC watermarks per source table
        "AUTHERIS_CDC_STREAMS", // CDC streams per source table
        "AUTHERIS_CDC_STREAM_KEYS", // Wrapped data keys of the CDC streams
        "TRUSTED_DOCUMENT_APPS", // Registered trusted document applications
        "TRUSTED_DOCUMENT_APP_ORIGINS", // Allowed origins for trusted apps
        "TRUSTED_DOCUMENT_APP_VERSIONS", // Trusted document app versions
        "TRUSTED_DOCUMENT_HASHES", // Pre-approved document query hashes
        "TRUSTED_DOCUMENT_GENERATION", // Generation timestamps for trusted docs
        "UC_PROVISIONED_PRIVILEGES", // Unity Catalog privileges provisioned per data source
        "UC_PROVISIONING_FENCES", // Unity Catalog provisioning fence per data source
        "DATASOURCE_SECRETS", // Encrypted data source secrets
        "AUDIT_PURGE_CHECKPOINTS", // Signed audit purge checkpoints
        "AUDIT_LOG_TRUNCATE_GUARD", // Single-row database truncate guard (SQL Server)
    ];

    /// <summary>Classification tables keyed by <c>scope</c> (the platform default <c>*</c> or <c>local</c>).</summary>
    private static readonly string[] ScopeKeyedTables =
    [
        "DATA_CLASSIFICATIONS",
        "CLASSIFICATION_MASK_RULES",
        "COLUMN_CLASSIFICATIONS",
        "COLUMN_MASK_OVERRIDES",
    ];

    private static readonly HashSet<string> GlobalTables = new([.. Platform, .. ScopeKeyedTables], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ScopeKeyedSet = new(ScopeKeyedTables, StringComparer.OrdinalIgnoreCase);

    /// <summary>Tables whose rows belong to a parent row: child table, parent table, linking column. They are never global.</summary>
    public static IReadOnlyList<(string Table, string Parent, string Column)> ParentScoped { get; } =
    [
        ("CONSENT_COLUMN_RULES", "CONSENTS", "consent_id"),
        ("CONSENT_ROW_FILTERS", "CONSENTS", "consent_id"),
        ("APPROVAL_STEPS", "CONSENT_REQUESTS", "consent_request_id"),
        ("CONSENT_EVENT_DELIVERIES", "CONSENT_EVENTS", "event_id"),
    ];

    public static IReadOnlySet<string> All => GlobalTables;

    public static bool IsGlobal(string tableName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        return GlobalTables.Contains(tableName);
    }

    /// <summary>True for the classification tables keyed by <c>scope</c> (a subset of <see cref="All"/>).</summary>
    public static bool IsScopeKeyed(string tableName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);
        return ScopeKeyedSet.Contains(tableName);
    }
}
