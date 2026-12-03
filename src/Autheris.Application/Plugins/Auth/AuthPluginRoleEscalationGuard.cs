namespace Autheris.Application.Plugins.Auth;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.Plugins;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.Logging;

public sealed partial class AuthPluginRoleEscalationGuard
{
    /// <summary>
    /// Every administrative, approver, separation-of-duties, audit and service role the gateway evaluates. An auth plugin may only add
    /// business roles; none of these can be granted through enrichment. Sources: <c>GatewayRole</c> (and its name aliases),
    /// <c>GatewayPolicies</c> role sets, and the literal role checks of endpoints and services.
    /// </summary>
    internal static readonly IReadOnlyList<string> DefaultProhibitedRoles =
    [
        // GatewayRole
        "ClusterAdmin", "TenantAdmin", "GovernanceAdmin", "SecurityAuditor", "SchemaPublisher",
        "FilterAdmin", "FilterSync", "CallerAttributeApprover", "CallerAttributeInspector",
        "CatalogArtifactUploader", "DataProductAdmin", "DataProductSync", "DeputySync", "ConsentReviewer",

        // Privileged operational and service roles
        "MetricsScraper", "SCIM_PROVISIONER",

        // Literal role checks outside the policies
        "DbtAdmin", "DeveloperAdmin", "BillingAdmin", "BreakGlassOperator", "ComplianceOfficer", "ComplianceReviewer",
        "DATA_GOVERNANCE_REVIEWER", "CatalogSync", "CdcIngestionService", "CLUSTER_ADMIN", "GOVERNANCE_ADMIN", "admin",
        "governance:admin", "governance:simulate"
    ];

    // Lookup by normalized name (case and the separators '_', '-', '.' ignored), so "cluster_admin" or "tenant_admin" is caught too.
    private static readonly HashSet<string> NormalizedDefaultProhibitedRoles =
        new(DefaultProhibitedRoles.Select(NormalizeRoleName), StringComparer.Ordinal);

    private static readonly HashSet<string> ReservedSystemSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-544",
        "S-1-5-32-545"
    };

    [GeneratedRegex(@"^[a-zA-Z0-9_\-\.]{1,128}$")]
    private static partial Regex RoleNameRegex();

    [GeneratedRegex(@"^S-1-[0-9]+(-[0-9]+)+$", RegexOptions.IgnoreCase)]
    private static partial Regex StandardSidRegex();

    [GeneratedRegex(@"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")]
    private static partial Regex GuidRegex();

    private readonly AuthPluginOptions _options;
    private readonly HashSet<string> _prohibitedRoles;
    private readonly HashSet<string> _allowedRoles;
    private readonly List<string> _allowedSidPrefixes;
    private readonly HashSet<string> _allowedExactGuids;
    private readonly ILogger<AuthPluginRoleEscalationGuard>? _logger;
    private readonly IAuditWriter? _auditWriter;

    public AuthPluginRoleEscalationGuard(
        AuthPluginOptions options,
        ILogger<AuthPluginRoleEscalationGuard>? logger = null,
        IAuditWriter? auditWriter = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;
        _auditWriter = auditWriter;

        _prohibitedRoles = new HashSet<string>(NormalizedDefaultProhibitedRoles, StringComparer.Ordinal);
        if (_options.ProhibitedRoles != null)
        {
            foreach (var role in _options.ProhibitedRoles)
            {
                if (!string.IsNullOrWhiteSpace(role))
                {
                    _prohibitedRoles.Add(NormalizeRoleName(role));
                }
            }
        }

        _allowedRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_options.AllowedRoles != null)
        {
            foreach (var role in _options.AllowedRoles)
            {
                if (!string.IsNullOrWhiteSpace(role))
                {
                    _allowedRoles.Add(role.Trim());
                }
            }
        }

        _allowedSidPrefixes = [];
        _allowedExactGuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_options.AllowedGroupSidPrefixes != null)
        {
            foreach (var entry in _options.AllowedGroupSidPrefixes)
            {
                if (string.IsNullOrWhiteSpace(entry))
                {
                    continue;
                }

                var trimmed = entry.Trim();
                if (GuidRegex().IsMatch(trimmed))
                {
                    _allowedExactGuids.Add(trimmed);
                    continue;
                }

                var normalizedPrefix = trimmed.TrimEnd('-');
                if (IsValidAllowedSidPrefix(normalizedPrefix))
                {
                    _allowedSidPrefixes.Add(normalizedPrefix);
                }
            }
        }
    }

    /// <summary>
    /// True when the role names a prohibited role, case-insensitively, ignoring separators, and also in tenant-prefixed form
    /// ("tenant:Role", "a:b:Role"): the full value and the part after every ':' are checked.
    /// </summary>
    internal bool IsProhibitedRole(string role)
    {
        if (string.IsNullOrWhiteSpace(role))
        {
            return false;
        }

        var trimmed = role.Trim();
        if (_prohibitedRoles.Contains(NormalizeRoleName(trimmed)))
        {
            return true;
        }

        var colon = trimmed.IndexOf(':', StringComparison.Ordinal);
        while (colon >= 0)
        {
            if (_prohibitedRoles.Contains(NormalizeRoleName(trimmed[(colon + 1)..])))
            {
                return true;
            }

            colon = trimmed.IndexOf(':', colon + 1, StringComparison.Ordinal);
        }

        return false;
    }

    private static string NormalizeRoleName(string role)
    {
        var builder = new System.Text.StringBuilder(role.Length);
        foreach (var c in role.Trim())
        {
            if (c is '_' or '-' or '.' || char.IsWhiteSpace(c))
            {
                continue;
            }

            builder.Append(char.ToLowerInvariant(c));
        }

        return builder.ToString();
    }

    public PluginRoleEnrichmentResult Sanitize(
        string pluginName,
        PluginRoleEnrichmentResult rawResult,
        PluginSecurityContext context)
    {
        ArgumentNullException.ThrowIfNull(rawResult);
        ArgumentNullException.ThrowIfNull(context);

        var sanitizedRoles = new List<string>();
        foreach (var role in rawResult.AddedRoles)
        {
            if (string.IsNullOrWhiteSpace(role))
            {
                continue;
            }

            var trimmedRole = role.Trim();

            // Prohibited privileged role check (before the syntax check, so a tenant-prefixed admin role is reported as
            // an escalation attempt and not only as malformed)
            if (IsProhibitedRole(trimmedRole))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' attempted to assign prohibited superadmin role '{Role}'. Stripping role (SEC-BL08-05).",
                    pluginName, trimmedRole);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName, context, new { attemptedRole = trimmedRole, reason = "ProhibitedRole" });
                continue;
            }

            // Strict syntax regex allowlist
            if (!RoleNameRegex().IsMatch(trimmedRole))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' returned malformed role '{Role}'. Stripping role (SEC-BL08-05).",
                    pluginName, trimmedRole);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName, context, new { attemptedRole = trimmedRole, reason = "InvalidSyntax" });
                continue;
            }

            // Explicit business role allowlist (empty defaults to stripping all roles, fail closed)
            if (!_allowedRoles.Contains(trimmedRole))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' attempted to assign unlisted role '{Role}'. Stripping role.",
                    pluginName, trimmedRole);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.RoleEscalationAttempt, pluginName, context, new { attemptedRole = trimmedRole, reason = "UnlistedRole" });
                continue;
            }

            sanitizedRoles.Add(trimmedRole);
        }

        var sanitizedSids = new List<Sid>();
        foreach (var sid in rawResult.AddedGroupSids)
        {
            var sidStr = sid.Value?.Trim();
            if (string.IsNullOrWhiteSpace(sidStr))
            {
                continue;
            }

            // Reserved system SID check
            if (ReservedSystemSids.Contains(sidStr))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' attempted to assign reserved system SID '{Sid}'. Stripping SID (SEC-BL08-06).",
                    pluginName, sidStr);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName, context, new { attemptedSid = sidStr, reason = "ReservedSystemSid" });
                continue;
            }

            // SID structure validation
            if (!IsValidSidStructure(sidStr))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' returned malformed SID '{Sid}'. Stripping SID (SEC-BL08-06).",
                    pluginName, sidStr);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName, context, new { attemptedSid = sidStr, reason = "InvalidSidStructure" });
                continue;
            }

            // Explicit group SID allowlist (empty defaults to stripping all group SIDs, fail closed)
            if (!IsAllowedGroupSid(sidStr))
            {
                _logger?.LogWarning("Auth plugin '{PluginName}' attempted to assign unlisted group SID '{Sid}'. Stripping SID.",
                    pluginName, sidStr);
                AuthPluginDiagnostics.RecordSecurityAlert(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName);
                RecordAlertAudit(AuthPluginAuditEventTypes.SystemSidAttempt, pluginName, context, new { attemptedSid = sidStr, reason = "UnlistedGroupSid" });
                continue;
            }

            sanitizedSids.Add(new Sid(sidStr));
        }

        // Cardinality caps
        int maxRoles = Math.Clamp(_options.MaxEnrichedRolesPerCaller, 1, 256);
        if (sanitizedRoles.Count > maxRoles)
        {
            _logger?.LogWarning("Auth plugin '{PluginName}' added {Count} roles, exceeding maximum quota of {MaxRoles}. Truncating to quota (SEC-BL08-07).",
                pluginName, sanitizedRoles.Count, maxRoles);
            sanitizedRoles = sanitizedRoles.Take(maxRoles).ToList();
        }

        int maxSids = Math.Clamp(_options.MaxEnrichedGroupSidsPerCaller, 1, 1024);
        if (sanitizedSids.Count > maxSids)
        {
            _logger?.LogWarning("Auth plugin '{PluginName}' added {Count} group SIDs, exceeding maximum quota of {MaxSids}. Truncating to quota (SEC-BL08-07).",
                pluginName, sanitizedSids.Count, maxSids);
            sanitizedSids = sanitizedSids.Take(maxSids).ToList();
        }

        return new PluginRoleEnrichmentResult(sanitizedRoles, sanitizedSids);
    }

    private static bool IsValidAllowedSidPrefix(string normalizedPrefix)
    {
        if (!normalizedPrefix.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) ||
            !StandardSidRegex().IsMatch(normalizedPrefix))
        {
            return false;
        }

        // Require at least 3 sub-authority hyphens (e.g. S-1-5-21-... or S-1-5-32-... but not built-in S-1-5-32).
        int dashCount = 0;
        foreach (var ch in normalizedPrefix)
        {
            if (ch == '-') dashCount++;
        }

        if (dashCount < 4)
        {
            return false;
        }

        return !normalizedPrefix.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase) &&
               !normalizedPrefix.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase) &&
               !normalizedPrefix.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase) &&
               !normalizedPrefix.StartsWith("S-1-5-32-", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsAllowedGroupSid(string sidStr)
    {
        if (_allowedExactGuids.Contains(sidStr))
        {
            return true;
        }

        foreach (var prefix in _allowedSidPrefixes)
        {
            if (sidStr.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                sidStr.StartsWith(prefix + "-", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidSidStructure(string sidStr)
    {
        if (sidStr.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
        {
            return StandardSidRegex().IsMatch(sidStr);
        }

        return GuidRegex().IsMatch(sidStr);
    }

    private void RecordAlertAudit(string eventType, string pluginName, PluginSecurityContext context, object details)
    {
        if (_auditWriter == null) return;

        try
        {
            var entry = new AuditLogEntry
            {
                EventType = eventType,
                ActorSid = context.UserSid,
                TenantId = context.TenantId,
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new
                {
                    plugin = pluginName,
                    details
                })
            };

            _ = _auditWriter.RecordBestEffortAsync(entry);
        }
        catch
        {
            // Best-effort alert audit logging must not interrupt pipeline
        }
    }
}
