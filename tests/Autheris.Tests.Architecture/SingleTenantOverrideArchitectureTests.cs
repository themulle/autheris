using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// The only explicit tenant override is the X-Tenant-ID header, resolved once by the security context factory. Endpoint handlers take the
/// tenant from the request tenant and never bind a tenant selector of their own.
/// </summary>
[Trait("Category", "Security")]
public sealed class SingleTenantOverrideArchitectureTests
{
    // Files in which a tenant value names the resource (or a webhook identity), not the caller's tenant selection.
    private static readonly HashSet<string> TenantSelectorAllowlist = new(StringComparer.OrdinalIgnoreCase)
    {
        // DELETE /api/v1/docs/tenants/{tenantId}: the purged tenant is the target object; internal DocCaller helpers carry a local tenant.
        "src/Autheris.Api/Endpoints/DocIngestionEndpoints.cs",
        // POST /api/v1/products/sync/webhook/{tenant}: anonymous HMAC webhook, the tenant names the secret.
        "src/Autheris.Api/Endpoints/ProductEndpoints.Sync.cs",
        // POST /api/v1/admin/tenant-registry/{tenantId}/resolve-collision: the tenant spelling is the resource.
        "src/Autheris.Api/Endpoints/TenantRegistryAdminEndpoints.cs",
        // Tariff scope (tenant or the '*' wildcard) of the tariff routes; the selector is removed together with the other tariff scope forms in #1694.
        "src/Autheris.Api/Endpoints/UsageEndpoints.Tariffs.cs",
        // Internal helper (TableStreamEndpoints.cs ~:803) with a TenantId parameter; not route-bound, the caller passes the request tenant.
        "src/Autheris.Api/Endpoints/TableStreamEndpoints.cs",
        // Internal status helper with a tenant parameter; not route-bound, the caller passes the request tenant.
        "src/Autheris.Api/Endpoints/CatalogApiEndpoints.GraphQlSchemaStatus.cs",
    };

    // Single lines (file|trimmed line) that match the selector pattern but are output or derived values, never request-bound input.
    private static readonly Dictionary<string, string> TenantSelectorLineAllowlist = new(StringComparer.OrdinalIgnoreCase)
    {
        ["src/Autheris.Api/Endpoints/ConsentApiEndpoints.cs|string TenantId,"] = "Response DTOs (ConsentRequestDto, ConsentGrantDto): the tenant of a stored row, never bound from the request.",
        ["src/Autheris.Api/Endpoints/DevEndpoints.cs|public sealed record Persona(string Username, string Sid, string? Tenant, IReadOnlyList<string> Roles, string LoginUrl);"] = "Development persona list response: names the persona's claim tenant for the login page, not a request selector.",
        ["src/Autheris.Api/Endpoints/HitLEndpoints.cs|string TenantId,"] = "Pending ticket response item: the tenant of the stored ticket (listed only for the request tenant).",
        ["src/Autheris.Api/Endpoints/McpEndpoints.cs|string TenantId,"] = "McpCaller: derived per request from the authenticated principal, never bound from the request body.",
    };

    // Files that may read the tenant header: the factory resolves it, the gateway policy mirrors the same rule, the test auth handler
    // synthesizes claims, and the endpoint helper only names it in an error message.
    private static readonly HashSet<string> TenantHeaderReaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "src/Autheris.Api/Security/SecurityContextFactory.cs",
        "src/Autheris.Api/Security/GatewayPolicies.cs",
        "src/Autheris.Api/Security/TestAuthHandler.cs",
        "src/Autheris.Api/Endpoints/EndpointSecurity.cs",
    };

    private static readonly Regex SelectorParameter = new(
        @"\bstring\??\s+(tenant|tenantId)\b"
        + @"|\bTenantId\?\s+tenant\b"
        + @"|\bstring\??\s+Tenant(Id)?\s*\{"
        + @"|Request\.Query\[\s*""tenant(Id)?""\s*\]"
        + @"|JsonPropertyName\(\s*""tenant(Id)?""\s*\)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex SelectorRouteTemplate = new(@"\{(tenant|tenantId)(:[a-z]+)?\}", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex TenantHeaderRead = new(@"TenantHeaderName|""X-Tenant-ID""", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    [Fact]
    public void NoTenantSelectorParametersOutsideAllowlist()
    {
        var offenders = new List<string>();
        foreach (var file in RepositoryScan.ProductionFiles.Where(f => f.RelativePath.StartsWith("src/Autheris.Api/Endpoints/", StringComparison.OrdinalIgnoreCase)))
        {
            if (TenantSelectorAllowlist.Contains(file.RelativePath))
            {
                continue;
            }

            foreach (var line in RepositoryScan.CodeLines(file.Text))
            {
                if ((SelectorParameter.IsMatch(line) || SelectorRouteTemplate.IsMatch(line))
                    && !TenantSelectorLineAllowlist.ContainsKey(file.RelativePath + "|" + line.Trim()))
                {
                    offenders.Add(file.RelativePath + ": " + line.Trim());
                }
            }
        }

        offenders.ShouldBeEmpty("A tenant is selected only by the X-Tenant-ID header of a canonical ClusterAdmin; use EndpointSecurity.GetRequestTenant.");
    }

    [Fact]
    public void NoDirectTenantHeaderReads()
    {
        var offenders = new List<string>();
        foreach (var file in RepositoryScan.ProductionFiles.Where(f => f.RelativePath.StartsWith("src/Autheris.Api/", StringComparison.OrdinalIgnoreCase)))
        {
            if (TenantHeaderReaders.Contains(file.RelativePath))
            {
                continue;
            }

            foreach (var line in RepositoryScan.CodeLines(file.Text))
            {
                if (TenantHeaderRead.IsMatch(line))
                {
                    offenders.Add(file.RelativePath + ": " + line.Trim());
                }
            }
        }

        offenders.ShouldBeEmpty("Only SecurityContextFactory (and the mirrored GatewayPolicies rule) may read the tenant header.");
    }
}
