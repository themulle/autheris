using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Route contract of the whole host: the registered routes equal a checked-in golden, the generated admin document
/// equals the admin routes of the running host, and every path of the external contract and of the governance fuzz
/// schema is a mapped route.
/// </summary>
[Collection("HostStartupSequential")]
public sealed class ApiRouteContractTests
{
    private const string GoldenFile = "api-routes.txt";
    private const string AdminDocumentName = "admin";

    private static readonly string[] AdminPrefixes =
    [
        "/api/v1/governance/", "/api/v1/admin/", "/api/governance/", "/api/v1/tenants/",
    ];

    private static readonly string[] ExcludedSegments = ["dev", "test-auth", "testauth", "diagnostics", "health"];

    private static string NormalizePattern(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        return raw.StartsWith('/') ? raw : "/" + raw;
    }

    private static IEnumerable<string> MethodsOf(RouteEndpoint endpoint)
    {
        var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
        return methods is null || methods.Count == 0 ? ["ANY"] : methods.Select(m => m.ToUpperInvariant());
    }

    /// <summary>OpenAPI paths carry no route constraints, defaults, optional markers or catch-all stars.</summary>
    private static string ForDocument(string pattern)
    {
        var path = System.Text.RegularExpressions.Regex.Replace(pattern, @"\{\**([^}:?=*]+)[^}]*\}", "{$1}");
        return path.Length > 1 ? path.TrimEnd('/') : path;
    }

    private static List<string> DocumentRouteLines(IEnumerable<RouteEndpoint> routes) =>
        routes.SelectMany(e => MethodsOf(e).Select(m => $"{m} {ForDocument(NormalizePattern(e))}"))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(l => l, StringComparer.Ordinal)
            .ToList();

    private static List<string> RouteLines(IEnumerable<RouteEndpoint> routes) =>
        routes.SelectMany(e => MethodsOf(e).Select(m => $"{m} {NormalizePattern(e)}"))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(l => l, StringComparer.Ordinal)
            .ToList();

    [Fact]
    public void Registered_routes_match_golden()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var actual = RouteLines(inventory.Routes);
        actual.Count.ShouldBeGreaterThan(200);

        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", GoldenFile);
        if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_BASELINES") == "1")
        {
            const string header =
                "# Registered routes of the real host (Development, OData/MCP/procedures on, SqlEndpoints off, dbt/lakehouse/events mapped). Format: METHOD pattern.\n" +
                "# Routes that exist only in Production or only with MCP OAuth discovery are not listed. Regenerate with AUTHERIS_UPDATE_BASELINES=1.\n";
            File.WriteAllText(path, header + string.Join("\n", actual) + "\n");
        }

        var golden = RepositoryScan.ReadBaseline(GoldenFile);
        var added = actual.Except(golden, StringComparer.Ordinal).ToList();
        var removed = golden.Except(actual, StringComparer.Ordinal).ToList();
        added.ShouldBeEmpty("Routes missing from Baselines/api-routes.txt (review the API change, then regenerate): " + string.Join(", ", added));
        removed.ShouldBeEmpty("Baselines/api-routes.txt lists routes that are no longer mapped: " + string.Join(", ", removed));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Every_route_has_ingress_metadata_or_reviewed_exemption()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var exemptions = IngressExemptions.RouteKeys();

        var unstamped = inventory.Routes
            .Where(e => e.Metadata.GetMetadata<Autheris.Api.Endpoints.IngressTransportMetadata>() is null)
            .Select(e => e.RoutePattern.RawText ?? string.Empty)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(route => !exemptions.Any(x => IngressExemptions.Matches(x, route)))
            .OrderBy(r => r, StringComparer.Ordinal)
            .ToList();

        unstamped.ShouldBeEmpty("Routes without WithIngressTransport(...) and without a reviewed exemption:\n" + string.Join("\n", unstamped));
    }

    private static bool IsAdminRoute(string pattern)
    {
        if (!AdminPrefixes.Any(p => pattern.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return !pattern.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Any(s => ExcludedSegments.Contains(s, StringComparer.OrdinalIgnoreCase));
    }

    private static async Task<JsonDocument> LoadAdminDocumentAsync(RuntimeEndpointInventory inventory)
    {
        var provider = inventory.Services.GetKeyedService<IOpenApiDocumentProvider>(AdminDocumentName).ShouldNotBeNull();
        var document = await provider.GetOpenApiDocumentAsync(CancellationToken.None);
        using var stream = new MemoryStream();
        using (var writer = new StreamWriter(stream, new System.Text.UTF8Encoding(false), leaveOpen: true))
        {
            document.SerializeAsV31(new Microsoft.OpenApi.OpenApiJsonWriter(writer));
        }

        stream.Position = 0;
        return await JsonDocument.ParseAsync(stream);
    }

    private static HashSet<string> DocumentOperations(JsonDocument document)
    {
        var operations = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in document.RootElement.GetProperty("paths").EnumerateObject())
        {
            foreach (var op in path.Value.EnumerateObject())
            {
                operations.Add($"{op.Name.ToUpperInvariant()} {path.Name}");
            }
        }

        return operations;
    }

    [Fact]
    public async Task Admin_document_matches_registered_admin_routes()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        using var document = await LoadAdminDocumentAsync(inventory);

        var expected = DocumentRouteLines(inventory.Routes.Where(e => IsAdminRoute(NormalizePattern(e))))
            .Where(l => !l.StartsWith("ANY ", StringComparison.Ordinal) && !l.StartsWith("HEAD ", StringComparison.Ordinal))
            .ToHashSet(StringComparer.Ordinal);
        var actual = DocumentOperations(document);

        expected.Count.ShouldBeGreaterThan(20);
        actual.Except(expected).ShouldBeEmpty("Admin document lists operations that are not registered routes.");
        expected.Except(actual).ShouldBeEmpty("Registered admin routes missing from the admin document.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admin_document_has_no_disabled_or_dev_routes()
    {
        // SEC-1626-9
        using var inventory = RuntimeEndpointInventory.Build();
        using var document = await LoadAdminDocumentAsync(inventory);

        var registered = DocumentRouteLines(inventory.Routes).Select(l => l[(l.IndexOf(' ') + 1)..]).ToHashSet(StringComparer.Ordinal);
        foreach (var path in document.RootElement.GetProperty("paths").EnumerateObject().Select(p => p.Name))
        {
            if (!registered.Contains(path)) { throw new Shouldly.ShouldAssertException("Document path without a live route: " + path); }
            path.ShouldNotStartWith("/api/v1/dev");
            path.ShouldNotContain("test-auth");
            path.ShouldNotContain("diagnostics");
            path.ShouldNotContain("/odata/");
            path.ShouldNotContain("/health");
        }

        var json = document.RootElement.GetRawText();
        json.ShouldNotContain("/api/v1/dev/");
    }

    [Fact]
    public void External_document_paths_are_registered()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var registered = DocumentRouteLines(inventory.Routes).ToHashSet(StringComparer.Ordinal);

        var path = Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Api", "Contracts", "autheris-external-v1.openapi.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        AssertDocumentPathsRegistered(doc, registered, "external contract");
    }

    [Fact]
    public void Fuzz_schema_paths_are_registered()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var registered = DocumentRouteLines(inventory.Routes).ToHashSet(StringComparer.Ordinal);

        var path = Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Simulation", "ApiFuzz", "schemas", "governance-write.openapi.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        AssertDocumentPathsRegistered(doc, registered, "governance fuzz schema");
    }

    /// <summary>
    /// The benchmark harnesses run only nightly, so a moved or removed route would otherwise surface there first (#1812).
    /// Every <c>$BASE/api/...</c> path in <c>benchmarks/scripts/*.sh</c> must match a mapped route; a shell variable stands for
    /// one value inside a segment and a route parameter matches one segment.
    /// </summary>
    [Fact]
    public void Benchmark_script_routes_are_registered()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var routes = DocumentRouteLines(inventory.Routes)
            .Select(l => l[(l.IndexOf(' ') + 1)..])
            .Distinct(StringComparer.Ordinal)
            .Select(RoutePathRegex)
            .ToList();

        var scriptDir = Path.Combine(RepositoryScan.RepoRoot, "benchmarks", "scripts");
        var used = 0;
        var missing = new List<string>();
        foreach (var file in Directory.EnumerateFiles(scriptDir, "*.sh").Order(StringComparer.Ordinal))
        {
            foreach (System.Text.RegularExpressions.Match match in ScriptRoutePattern.Matches(File.ReadAllText(file)))
            {
                used++;
                var path = ShellVariablePattern.Replace(match.Groups["path"].Value, "x");
                if (!routes.Any(r => r.IsMatch(path)))
                {
                    missing.Add($"{Path.GetFileName(file)}: {match.Groups["path"].Value}");
                }
            }
        }

        used.ShouldBeGreaterThan(0, "No $BASE/api/... route found in benchmarks/scripts; the extraction pattern no longer matches the scripts.");
        missing.ShouldBeEmpty("Benchmark scripts call routes that are not mapped: " + string.Join(", ", missing));
    }

    private static readonly System.Text.RegularExpressions.Regex ScriptRoutePattern =
        new(@"\$\{?[A-Z_]*BASE\}?(?<path>/api/[^""'\s?]*)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly System.Text.RegularExpressions.Regex ShellVariablePattern =
        new(@"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static System.Text.RegularExpressions.Regex RoutePathRegex(string documentPath)
    {
        var parts = System.Text.RegularExpressions.Regex.Split(documentPath, @"\{[^}]+\}");
        var body = string.Join("[^/]+", parts.Select(System.Text.RegularExpressions.Regex.Escape));
        return new System.Text.RegularExpressions.Regex("^" + body + "$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    private static void AssertDocumentPathsRegistered(JsonDocument doc, HashSet<string> registered, string label)
    {
        var missing = new List<string>();
        foreach (var path in doc.RootElement.GetProperty("paths").EnumerateObject())
        {
            foreach (var op in path.Value.EnumerateObject())
            {
                if (op.Name is "parameters" or "summary" or "description" or "servers")
                {
                    continue;
                }

                var line = $"{op.Name.ToUpperInvariant()} {path.Name}";
                if (!registered.Contains(line))
                {
                    missing.Add(line);
                }
            }
        }

        missing.ShouldBeEmpty($"The {label} documents operations that are not mapped routes: " + string.Join(", ", missing));
    }
}
