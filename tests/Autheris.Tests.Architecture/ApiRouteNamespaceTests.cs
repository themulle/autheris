using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Routing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Every mapped route lives under <c>/api/v1</c> or under a documented protocol root, and no route starts with a retired prefix.
/// Entries marked temporary go away when the remaining prefix moves land.
/// </summary>
[Collection("HostStartupSequential")]
public sealed partial class ApiRouteNamespaceTests
{
    /// <summary>Protocol or UI roots that are not part of the versioned REST namespace, each with the reason.</summary>
    private static readonly (string Root, string Reason)[] AllowedRoots =
    [
        ("/graphql", "GraphQL protocol endpoint (configurable path)"),
        ("/mcp", "MCP protocol endpoint (configurable path)"),
        ("/health/", "health probes"),
        ("/metrics", "Prometheus scrape endpoint"),
        ("/ui/", "browser tooling (Swagger UI, Banana Cake Pop)"),
        ("/.well-known/", "OAuth and OpenID discovery documents"),
        ("/odata", "OData protocol"),
        ("/scim/v2/", "SCIM protocol"),
        ("/v1/statement", "Trino client protocol"),
        ("/modules/lakehouse/iceberg/v1/", "Iceberg REST catalog protocol"),
        // Temporary entries; each is removed when its prefix moves under /api/v1.
        ("/api/sql", "temporary: SQL statement routes move with the remaining prefix moves"),
    ];

    /// <summary>Governance routes that stay at their old prefix until the SQL and audit prefix move.</summary>
    private static readonly HashSet<string> TemporaryGovernanceRoutes = new(ApiNamespaceMoves.TemporaryUnmovedRoutes, StringComparer.Ordinal);

    /// <summary>Classification of the routes under <c>/api/v1/admin</c> against the Helm ingress deny rules.</summary>
    private static readonly (string Prefix, bool IngressDenied, string Reason)[] AdminClassification =
    [
        ("/api/v1/admin/trusted-documents", true, "ingress-denied: cluster-internal trusted document administration"),
        ("/api/v1/admin/tokens", true, "ingress-denied: cluster-internal token revocation"),
        ("/api/v1/admin/tenant-registry", true, "ingress-denied: cluster-internal tenant registry administration"),
        ("/api/v1/admin/authz", false, "ingress-allowed: existing exposure, protected by the authorization policy"),
        ("/api/v1/admin/consent", false, "ingress-allowed: existing exposure, protected by the authorization policy"),
        ("/api/v1/admin/datasources", false, "ingress-allowed: existing exposure, protected by the authorization policy"),
        ("/api/v1/admin/provisioning", false, "ingress-allowed: existing exposure, protected by the authorization policy"),
    ];

    private static string NormalizePattern(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        return raw.StartsWith('/') ? raw : "/" + raw;
    }

    private static List<(string Methods, string Pattern)> Routes()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var routes = inventory.Routes
            .Select(e =>
            {
                var methods = e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
                var joined = methods is null || methods.Count == 0
                    ? "ANY"
                    : string.Join(',', methods.Select(m => m.ToUpperInvariant()).OrderBy(m => m, StringComparer.Ordinal));
                return (joined, NormalizePattern(e));
            })
            .Distinct()
            .ToList();
        // Non-vacuity: a host that failed to map its routes must not pass these tests.
        routes.Count.ShouldBeGreaterThan(200);
        routes.Count(r => r.Item2.StartsWith("/api/v1/", StringComparison.Ordinal)).ShouldBeGreaterThan(150);
        return routes;
    }

    private static bool IsTemporaryGovernanceRoute((string Methods, string Pattern) route) =>
        TemporaryGovernanceRoutes.Contains($"{route.Methods} {route.Pattern}");

    [Fact]
    [Trait("Category", "Security")]
    public void EveryRouteIsV1OrAllowlistedRoot()
    {
        // SEC-1624-05
        var offenders = Routes()
            .Where(r => !r.Pattern.StartsWith("/api/v1/", StringComparison.Ordinal))
            .Where(r => !AllowedRoots.Any(a => r.Pattern.StartsWith(a.Root, StringComparison.Ordinal)))
            .Where(r => !IsTemporaryGovernanceRoute(r))
            .Select(r => $"{r.Methods} {r.Pattern}")
            .ToList();

        offenders.ShouldBeEmpty("Routes outside /api/v1 and outside the documented roots:\n" + string.Join("\n", offenders));
        AllowedRoots.All(a => a.Reason.Length > 0).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void NoRouteStartsWithRetiredPrefix()
    {
        // SEC-1624-05
        var offenders = Routes()
            .Where(r => ApiNamespaceMoves.RetiredPrefixes.Any(p => r.Pattern.Equals(p, StringComparison.OrdinalIgnoreCase)
                                                                   || r.Pattern.StartsWith(p + "/", StringComparison.OrdinalIgnoreCase)))
            .Where(r => !IsTemporaryGovernanceRoute(r))
            .Select(r => $"{r.Methods} {r.Pattern}")
            .ToList();

        offenders.ShouldBeEmpty("Routes under a retired prefix:\n" + string.Join("\n", offenders));

        // The temporary allowlist must not rot: every entry is still mapped.
        var mapped = Routes().Select(r => $"{r.Methods} {r.Pattern}").ToHashSet(StringComparer.Ordinal);
        ApiNamespaceMoves.TemporaryUnmovedRoutes.Where(t => !mapped.Contains(t)).ShouldBeEmpty("Stale temporary allowlist entries.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AdminRoutesUnderV1AdminAreClassified()
    {
        // SEC-1624-04
        var admin = Routes()
            .Where(r => r.Pattern.StartsWith("/api/v1/admin/", StringComparison.OrdinalIgnoreCase))
            .Select(r => r.Pattern)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        admin.Count.ShouldBeGreaterThan(10);

        var unclassified = admin
            .Where(p => !AdminClassification.Any(c => p.Equals(c.Prefix, StringComparison.OrdinalIgnoreCase)
                                                     || p.StartsWith(c.Prefix + "/", StringComparison.OrdinalIgnoreCase)))
            .ToList();
        unclassified.ShouldBeEmpty(
            "Admin routes under /api/v1/admin without an ingress classification (add a Helm deny rule or classify as ingress-allowed with a reason):\n" +
            string.Join("\n", unclassified));

        // Every classified prefix still has a route, so the classification cannot rot.
        foreach (var c in AdminClassification)
        {
            admin.Any(p => p.StartsWith(c.Prefix, StringComparison.OrdinalIgnoreCase)).ShouldBeTrue("No route under " + c.Prefix);
        }

        // The ingress-denied set equals the Helm deny paths.
        var template = File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", "templates", "ingress-traefik.yaml"));
        var helmDenied = HelmDenyPath().Matches(template).Select(m => m.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
        helmDenied.ShouldBe(AdminClassification.Where(c => c.IngressDenied).Select(c => c.Prefix).ToHashSet(StringComparer.Ordinal), ignoreOrder: true);
    }

    [GeneratedRegex("\"(/api/v1/admin/[a-z-]+)\"")]
    private static partial Regex HelmDenyPath();
}
