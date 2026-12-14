namespace Autheris.Domain.Security;

using System;
using System.Collections.Generic;

/// <summary>
/// K-K10: Strongly-typed canonical roles for the Gateway RBAC engine.
/// Standardizes disparate role strings into an enterprise hierarchy.
/// </summary>
public enum GatewayRole
{
    // Platform & Administration. Value 1 (the former cross-tenant administrator) is retired and never reused.

    /// <summary>The one IT administration role. The legacy names TenantAdmin, PlatformAdmin and ClusterAdmin are accepted as aliases.</summary>
    GatewayAdmin = 2,
    GovernanceAdmin = 3,
    SecurityAuditor = 4,

    // Schema Publishing & Consumption
    SchemaPublisher = 12,
    Consumer = 20,

    // Virtual filters: maintenance and repository sync are separate and never implied by GatewayAdmin or GovernanceAdmin.
    FilterAdmin = 30,
    FilterSync = 31,

    // Caller attributes: approving data-granting changes and revealing attribute values are separate and never implied by GatewayAdmin or GovernanceAdmin.
    CallerAttributeApprover = 32,
    CallerAttributeInspector = 33,

    // Discovery artifact ingestion: uploading or deleting pre-computed discovery artifacts for cataloged tables.
    CatalogArtifactUploader = 34,

    // Data products: creating products over any objects can expose data base owners would not release, and the Git sync identity
    // creates products from a repository. Both are granted explicitly and implied by NO role, GatewayAdmin included.
    DataProductAdmin = 35,
    DataProductSync = 36,

    // Deputy relations (issue #1126): the identity of an external absence/HR system that reconciles person-to-person deputy relations.
    // Granted explicitly and implied by NO role, GatewayAdmin included.
    DeputySync = 37,

    /// <summary>
    /// Narrow consent-API read role for governance overview (issue #1346). Effective only on consent-only tokens;
    /// implies no other role and is implied by no other role.
    /// </summary>
    ConsentReviewer = 38,

    /// <summary>Reads the Prometheus metrics endpoint. Implies no other role and is implied by no other role.</summary>
    MetricsScraper = 39,

    /// <summary>
    /// Service identity that ingests CDC events. Implies no other role and is implied by no other role.
    /// </summary>
    CdcIngestionService = 40,

    /// <summary>
    /// Administers the dbt integration (run results, manifest and semantic manifest import, health). Implies no other role and is implied
    /// by no other role.
    /// </summary>
    DbtAdmin = 41
}

public static class GatewayRoleExtensions
{
    private static readonly Dictionary<string, GatewayRole> NameToRole = new(StringComparer.Ordinal)
    {
        ["GatewayAdmin"] = GatewayRole.GatewayAdmin,
        ["TenantAdmin"] = GatewayRole.GatewayAdmin,
        ["PlatformAdmin"] = GatewayRole.GatewayAdmin,
        ["ClusterAdmin"] = GatewayRole.GatewayAdmin,
        ["GovernanceAdmin"] = GatewayRole.GovernanceAdmin,
        ["SecurityAuditor"] = GatewayRole.SecurityAuditor,
        ["SchemaPublisher"] = GatewayRole.SchemaPublisher,
        ["Consumer"] = GatewayRole.Consumer,
        ["FilterAdmin"] = GatewayRole.FilterAdmin,
        ["FilterSync"] = GatewayRole.FilterSync,
        ["CallerAttributeApprover"] = GatewayRole.CallerAttributeApprover,
        ["CallerAttributeInspector"] = GatewayRole.CallerAttributeInspector,
        ["CatalogArtifactUploader"] = GatewayRole.CatalogArtifactUploader,
        ["DataProductAdmin"] = GatewayRole.DataProductAdmin,
        ["DataProductSync"] = GatewayRole.DataProductSync,
        ["DeputySync"] = GatewayRole.DeputySync,
        ["ConsentReviewer"] = GatewayRole.ConsentReviewer,
        ["MetricsScraper"] = GatewayRole.MetricsScraper,
        ["CdcIngestionService"] = GatewayRole.CdcIngestionService,
        ["DbtAdmin"] = GatewayRole.DbtAdmin
    };

    /// <summary>The legacy names accepted as aliases of <see cref="GatewayRole.GatewayAdmin"/>.</summary>
    public static readonly IReadOnlyList<string> GatewayAdminAliases = ["TenantAdmin", "PlatformAdmin", "ClusterAdmin"];

    /// <summary>
    /// Strict parser: trims and performs an exact name lookup (aliases included). A value containing ':' (a formerly tenant-prefixed role) is
    /// rejected and grants nothing.
    /// </summary>
    public static bool TryParseRole(string? roleName, out GatewayRole role) => TryParseGlobalRole(roleName, out role);

    /// <summary>
    /// Strict parser for a role value: trims, rejects any value containing ':' and performs an exact name lookup (no prefix stripping).
    /// </summary>
    public static bool TryParseGlobalRole(string? roleName, out GatewayRole role)
    {
        role = default;
        if (string.IsNullOrWhiteSpace(roleName))
        {
            return false;
        }

        var trimmed = roleName.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        return NameToRole.TryGetValue(trimmed, out role);
    }

    /// <summary>
    /// Case-insensitive strict parser for a role name (aliases included). Rejects numeric strings, prefixed values (':') and unknown names.
    /// </summary>
    public static bool TryParseGatewayRoleValue(string? raw, out GatewayRole role)
    {
        role = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var (name, candidate) in NameToRole)
        {
            if (string.Equals(name, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                role = candidate;
                return true;
            }
        }

        return false;
    }

    /// <summary>The canonical claim value of a raw role value (an alias maps to its role name); null when the value is no gateway role.</summary>
    public static string? CanonicalName(string? raw) => TryParseGlobalRole(raw, out var role) ? role.ToString() : null;

    /// <summary>
    /// True for the roles that are only conferred by an explicit grant of exactly that role and are implied by no other role:
    /// <see cref="Implies"/> never derives them (not even from GatewayAdmin).
    /// </summary>
    public static bool IsExplicitOnly(this GatewayRole role) =>
        role is GatewayRole.DataProductAdmin or GatewayRole.DataProductSync or GatewayRole.DeputySync;

    /// <summary>
    /// Checks role hierarchy: returns true if the granted role satisfies the required role.
    /// </summary>
    public static bool Implies(this GatewayRole granted, GatewayRole required)
    {
        if (granted == required)
        {
            return true;
        }

        // Data products and deputy sync: these roles can expose data or decider capacity, so no role implies them, GatewayAdmin included.
        if (required.IsExplicitOnly())
        {
            return false;
        }

        // GatewayAdmin implies IT administration, auditing, publishing, consumption, and catalog artifact upload.
        // It does NOT imply GovernanceAdmin, Filter*, CallerAttribute*, DataProduct*, DeputySync or ConsentReviewer.
        if (granted == GatewayRole.GatewayAdmin)
        {
            return required is GatewayRole.SecurityAuditor
                or GatewayRole.SchemaPublisher
                or GatewayRole.Consumer
                or GatewayRole.CatalogArtifactUploader;
        }

        // GovernanceAdmin implies auditing, publishing, and consumer.
        if (granted == GatewayRole.GovernanceAdmin)
        {
            return required is GatewayRole.SecurityAuditor
                or GatewayRole.SchemaPublisher
                or GatewayRole.Consumer;
        }

        // SchemaPublisher and SecurityAuditor imply Consumer.
        if (granted is GatewayRole.SchemaPublisher or GatewayRole.SecurityAuditor)
        {
            return required is GatewayRole.Consumer;
        }

        return false;
    }
}
