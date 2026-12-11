namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

/// <summary>
/// Closed allowlist of governance tables that carry no tenant column (<c>tenant_id</c>, <c>owner_tenant_id</c>, <c>tenant_key</c>) and are
/// read without a tenant: platform-wide tables and the <c>scope</c>-keyed classification tables, whose rows belong to one tenant or to the
/// platform default (<c>scope = '*'</c>) and are filtered by scope. Tables without a tenant column whose rows belong to the tenant of a parent
/// row are parent-scoped (<see cref="ParentScoped"/>) and are never global. Every other table has a tenant column and requires a non-null
/// TenantId. An architecture test derives the expected global set from the governance base and steps, so the list cannot drift.
/// </summary>
public static class GovernanceGlobalTables
{
    /// <summary>Platform-wide tables (no tenant column, rows are not owned by a tenant).</summary>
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
        "DOC_OFFICIAL_DOCUMENTS", // Official documentation written only by canonical ClusterAdmin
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

    /// <summary>Classification tables keyed by <c>scope</c> (a tenant id or the platform default <c>*</c>) instead of <c>tenant_id</c>.</summary>
    private static readonly string[] ScopeKeyedTables =
    [
        "DATA_CLASSIFICATIONS",
        "CLASSIFICATION_MASK_RULES",
        "COLUMN_CLASSIFICATIONS",
        "COLUMN_MASK_OVERRIDES",
    ];

    private static readonly HashSet<string> GlobalTables = new([.. Platform, .. ScopeKeyedTables], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ScopeKeyedSet = new(ScopeKeyedTables, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Tables without a tenant column whose rows belong to the tenant of the parent row: child table, parent table, linking column.
    /// They are tenant-scoped and never global.
    /// </summary>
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

/// <summary>
/// Tenant scope validator and builder.
/// Enforces that every tenant-scoped statement receives a non-null, non-empty TenantId.
/// </summary>
public static class TenantScope
{
    public static TenantId RequireTenant(TenantId tenantId, string tableName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);

        if (GovernanceGlobalTables.IsGlobal(tableName))
        {
            return tenantId;
        }

        if (string.IsNullOrWhiteSpace(tenantId.Value))
        {
            throw new ArgumentException($"TenantId is required for tenant-scoped table '{tableName}'.", nameof(tenantId));
        }

        return tenantId;
    }

    public static TenantId RequireTenant(TenantId? tenantId, string tableName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);

        if (GovernanceGlobalTables.IsGlobal(tableName))
        {
            return tenantId ?? default;
        }

        if (tenantId is null || string.IsNullOrWhiteSpace(tenantId.Value.Value))
        {
            throw new ArgumentException($"TenantId is required for tenant-scoped table '{tableName}'.", nameof(tenantId));
        }

        return tenantId.Value;
    }

    public static string RequireTenantString(string? tenantId, string tableName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tableName);

        if (GovernanceGlobalTables.IsGlobal(tableName))
        {
            return tenantId ?? string.Empty;
        }

        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException($"TenantId is required for tenant-scoped table '{tableName}'.", nameof(tenantId));
        }

        return tenantId;
    }
}
