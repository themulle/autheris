using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using Autheris.Api.Middleware;
using Microsoft.AspNetCore.Routing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Pins that moving routes under <c>/api/v1</c> changes nothing but the route pattern. The checked-in snapshot holds only the moved
/// routes, each under its old pattern and generated from the host before that route moved. It records, per endpoint, the HTTP methods,
/// authorization, audit, ingress, rate-limit, size-limit, CSRF and module metadata (every metadata type and its scalar properties) plus
/// the audit channel of the path. Only moved routes are compared, so later unrelated route changes do not break the test; the global
/// route set is covered by <c>ApiRouteNamespaceTests</c> and the endpoint-count ratchet.
/// Regeneration for a route that has not moved yet: run with <c>AUTHERIS_WRITE_ENDPOINT_METADATA=1</c> on the base before the move;
/// the generator adds or replaces the entries of the move map's old keys that the host still maps and keeps the others.
/// </summary>
[Collection("HostStartupSequential")]
public sealed partial class EndpointMetadataPreservationTests
{
    private const string SnapshotFile = "endpoint-metadata.json";
    private const int ExpectedMoveCount = 70;

    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    [System.Text.RegularExpressions.GeneratedRegex(@"b__\d+_\d+")]
    private static partial System.Text.RegularExpressions.Regex LambdaOrdinal();

    
    private static string NormalizePattern(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        return raw.StartsWith('/') ? raw : "/" + raw;
    }

    private static string MethodsOf(RouteEndpoint endpoint)
    {
        var methods = endpoint.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.IHttpMethodMetadata>()?.HttpMethods;
        return methods is null || methods.Count == 0
            ? "ANY"
            : string.Join(',', methods.Select(m => m.ToUpperInvariant()).OrderBy(m => m, StringComparer.Ordinal));
    }

    private static bool IsScalar(Type type) =>
        type.IsPrimitive || type.IsEnum || type == typeof(string) || type == typeof(Guid) || type == typeof(TimeSpan) || type == typeof(decimal);

    private static List<string> Describe(RouteEndpoint endpoint)
    {
        var raw = endpoint.RoutePattern.RawText ?? "/";
        var lines = new SortedSet<string>(StringComparer.Ordinal)
        {
            "Channel " + AccessAuditMiddleware.ResolvePathChannel(NormalizePattern(endpoint)),
        };

        foreach (var item in endpoint.Metadata)
        {
            if (item is MethodInfo method)
            {
                // Lambda ordinals (b__N_M) shift whenever a sibling lambda is added or removed; the declaring type and the name stem stay.
                lines.Add($"Handler {method.DeclaringType?.FullName}::{LambdaOrdinal().Replace(method.Name, "b__N")}");
                continue;
            }

            var type = item.GetType();
            lines.Add("Type " + type.FullName);
            foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (property.GetIndexParameters().Length != 0 || !property.CanRead)
                {
                    continue;
                }

                object? value;
                try
                {
                    value = property.GetValue(item);
                }
                catch (Exception)
                {
                    continue;
                }

                string? rendered = null;
                if (value is null)
                {
                    rendered = "null";
                }
                else if (IsScalar(property.PropertyType) || IsScalar(value.GetType()))
                {
                    rendered = Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture);
                }
                else if (value is IEnumerable sequence && value is not string && property.PropertyType.IsGenericType
                         && property.PropertyType.GetGenericArguments().All(IsScalar))
                {
                    rendered = string.Join(',', sequence.Cast<object?>().Select(o => Convert.ToString(o, System.Globalization.CultureInfo.InvariantCulture)).OrderBy(x => x, StringComparer.Ordinal));
                }

                if (rendered is null || rendered.Contains(raw, StringComparison.Ordinal))
                {
                    continue;
                }

                lines.Add($"{type.FullName}.{property.Name}={rendered}");
            }
        }

        return [.. lines];
    }

    private static SortedDictionary<string, List<string>> Capture()
    {
        using var inventory = RuntimeEndpointInventory.Build();
        var endpoints = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var endpoint in inventory.Routes)
        {
            var key = $"{MethodsOf(endpoint)} {NormalizePattern(endpoint)}";
            var described = Describe(endpoint);
            if (endpoints.TryGetValue(key, out var existing))
            {
                // Same method and pattern mapped twice (distinct endpoint instances): keep both descriptions, sorted.
                existing.AddRange(described);
                existing.Sort(StringComparer.Ordinal);
            }
            else
            {
                endpoints[key] = described;
            }
        }

        return endpoints;
    }

    private static string SnapshotPath() =>
        Path.Combine(RepositoryScan.RepoRoot, "tests", "Autheris.Tests.Architecture", "Baselines", SnapshotFile);

    private static SortedDictionary<string, List<string>> Load()
    {
        var path = SnapshotPath();
        File.Exists(path).ShouldBeTrue("Baselines/endpoint-metadata.json is missing (generated from the host before the namespace move).");
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var endpoints = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var property in document.RootElement.GetProperty("endpoints").EnumerateObject())
        {
            endpoints[property.Name] = property.Value.EnumerateArray().Select(e => e.GetString()!).ToList();
        }

        return endpoints;
    }

    /// <summary>One-off generator, run against the pre-move host: AUTHERIS_WRITE_ENDPOINT_METADATA=1.</summary>
    [Fact]
    public void Snapshot_Generator()
    {
        if (Environment.GetEnvironmentVariable("AUTHERIS_WRITE_ENDPOINT_METADATA") != "1")
        {
            return;
        }

        var captured = Capture();
        var merged = File.Exists(SnapshotPath()) ? Load() : new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var oldKey in ApiNamespaceMoves.Moves.Select(m => m.Old))
        {
            if (captured.TryGetValue(oldKey, out var lines))
            {
                merged[oldKey] = lines;
            }
        }

        var json = JsonSerializer.Serialize(new { endpoints = merged }, WriteOptions);
        File.WriteAllText(SnapshotPath(), json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MovedRoutes_PreserveAllMetadata_ExceptPattern()
    {
        // SEC-1624-06
        var before = Load();
        var after = Capture();

        before.ShouldNotBeEmpty();
        foreach (var oldKey in ApiNamespaceMoves.Moves.Select(m => m.Old))
        {
            before.ShouldContainKey(oldKey, "Snapshot lacks the pre-move route " + oldKey);
            after.ShouldNotContainKey(oldKey, "Retired route is still mapped: " + oldKey);
        }

        var normalized = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (oldKey, newPattern) in ApiNamespaceMoves.Moves)
        {
            var newKey = $"{oldKey[..oldKey.IndexOf(' ')]} {newPattern}";
            if (ApiNamespaceMoves.RemovedAfterMove.Contains(oldKey, StringComparer.Ordinal))
            {
                after.ShouldNotContainKey(newKey, "A move target removed by a later issue is mapped again: " + newKey);
                continue;
            }

            after.ShouldContainKey(newKey, "Moved route is not mapped: " + newKey);
            normalized[oldKey] = after[newKey];
        }

        var differing = before
            .Where(e => normalized.ContainsKey(e.Key))
            .Where(e => !e.Value.SequenceEqual(normalized[e.Key], StringComparer.Ordinal))
            .Select(e => e.Key + "\n  before: " + string.Join(" | ", e.Value.Except(normalized[e.Key])) + "\n  after:  " + string.Join(" | ", normalized[e.Key].Except(e.Value)))
            .ToList();
        differing.ShouldBeEmpty("Metadata changed beyond the route pattern:\n" + string.Join("\n", differing));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MoveMap_IsExactlyTheIssueRoutes()
    {
        // SEC-1624-06
        ApiNamespaceMoves.Moves.Count.ShouldBe(ExpectedMoveCount);
        ApiNamespaceMoves.Moves.Select(m => m.Old).Distinct(StringComparer.Ordinal).Count().ShouldBe(ExpectedMoveCount);
        ApiNamespaceMoves.Moves.Select(m => m.Old[..m.Old.IndexOf(' ')] + " " + m.New).Distinct(StringComparer.Ordinal).Count().ShouldBe(ExpectedMoveCount);
        foreach (var (old, @new) in ApiNamespaceMoves.Moves)
        {
            var oldPattern = old[(old.IndexOf(' ') + 1)..];
            ApiNamespaceMoves.RetiredPrefixes.Any(p => oldPattern.Equals(p, StringComparison.Ordinal) || oldPattern.StartsWith(p + "/", StringComparison.Ordinal)).ShouldBeTrue(old);
            @new.ShouldStartWith("/api/v1/");
        }

        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/governance/", StringComparison.Ordinal)).ShouldBe(14);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/auth/", StringComparison.Ordinal)).ShouldBe(4);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/admin/", StringComparison.Ordinal)).ShouldBe(6);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/webhooks/", StringComparison.Ordinal)).ShouldBe(2);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/dev/", StringComparison.Ordinal)).ShouldBe(3);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /modules/dbt/", StringComparison.Ordinal)).ShouldBe(9);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /modules/events/v1/cdc/", StringComparison.Ordinal)).ShouldBe(8);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/v1/consent/", StringComparison.Ordinal)).ShouldBe(17);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/v1/governance/consents/", StringComparison.Ordinal)).ShouldBe(4);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/v1/usage/me", StringComparison.Ordinal)).ShouldBe(1);
        ApiNamespaceMoves.Moves.Count(m => m.Old.Contains(" /api/v1/governance/2fa/", StringComparison.Ordinal)).ShouldBe(2);
        ApiNamespaceMoves.TemporaryUnmovedRoutes.Length.ShouldBe(5);
        ApiNamespaceMoves.RemovedAfterMove.ShouldAllBe(removed => ApiNamespaceMoves.Moves.Any(m => m.Old == removed));
    }
}
