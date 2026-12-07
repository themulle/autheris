namespace Autheris.Api.Endpoints;

using System;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Allowlist of route prefixes that make up the generated admin OpenAPI document. Anything not listed here
/// (development helpers, test authentication, diagnostics, data planes) never appears in the document.
/// </summary>
internal static class AdminOpenApiScope
{
    internal const string DocumentName = "admin";

    private static readonly string[] AllowedPrefixes =
    [
        "api/v1/governance/",
        "api/v1/admin/",
        "api/admin/",
        "api/governance/",
        "api/v1/tenants/",
    ];

    private static readonly string[] ExcludedSegments =
    [
        "dev",
        "test-auth",
        "testauth",
        "diagnostics",
        "health",
    ];

    /// <summary>Registers the admin document (generated from the live routes; no route is mapped for it).</summary>
    internal static IServiceCollection AddAdminOpenApiDocument(this IServiceCollection services)
    {
        services.AddOpenApi(DocumentName, o => o.ShouldInclude = description => Includes(description.RelativePath));
        services.AddSingleton<AdminOpenApiDocumentCache>();
        return services;
    }

    /// <summary>True when the relative route path (no leading slash) belongs to the admin document.</summary>
    internal static bool Includes(string? relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
        {
            return false;
        }

        var path = relativePath.AsSpan();
        var allowed = false;
        foreach (var prefix in AllowedPrefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                allowed = true;
                break;
            }
        }

        if (!allowed)
        {
            return false;
        }

        foreach (var segment in path.ToString().Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var excluded in ExcludedSegments)
            {
                if (segment.Equals(excluded, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }

        return true;
    }
}
