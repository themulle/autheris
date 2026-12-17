using System.Text.Json;
using System.Text.RegularExpressions;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>SEC-SIMPL-10/11: the shipped configuration never defaults the governance store to SQLite and ships no connection string.</summary>
[Trait("Category", "Security")]
public sealed class ShippedGovernanceProviderTests
{
    [Theory]
    [InlineData("src/Autheris.Api/appsettings.json")]
    [InlineData("src/Autheris.Api/appsettings.Development.json")]
    public void Default_governance_provider_is_PostgreSql(string relativePath)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, relativePath)));
        var governanceDb = doc.RootElement.GetProperty("Gateway").GetProperty("GovernanceDb");

        governanceDb.GetProperty("Provider").GetString().ShouldBe("PostgreSql");
        governanceDb.TryGetProperty("ConnectionString", out var connectionString)
            .ShouldBeTrue("the shipped config must carry an empty ConnectionString so startup fails closed until it is supplied");
        connectionString.GetString().ShouldBeNullOrEmpty();
    }

    [Fact]
    public void Default_governance_provider_is_PostgreSql_in_helm_values()
    {
        var values = File.ReadAllLines(Path.Combine(RepositoryScan.RepoRoot, "deploy/helm/autheris/values.yaml"));
        var index = Array.FindIndex(values, l => l.TrimStart().StartsWith("governanceDb:", StringComparison.Ordinal));
        index.ShouldBeGreaterThanOrEqualTo(0);

        var provider = values.Skip(index + 1).Take(8).FirstOrDefault(l => l.TrimStart().StartsWith("provider:", StringComparison.Ordinal));
        provider.ShouldNotBeNull();
        provider.Split(':', 2)[1].Trim().Trim('"').ShouldBe("PostgreSql");
    }

    [Fact]
    public void Default_governance_provider_is_PostgreSql_in_podman_compose()
    {
        var compose = File.ReadAllLines(Path.Combine(RepositoryScan.RepoRoot, "deploy/podman-compose.yaml"));
        var provider = compose.FirstOrDefault(l => l.TrimStart().StartsWith("Gateway__GovernanceDb__Provider:", StringComparison.Ordinal));
        provider.ShouldNotBeNull("the compose gateway must set the governance provider explicitly");
        provider.Split(':', 2)[1].Trim().Trim('"').ShouldBe("PostgreSql");

        compose.Any(l => l.TrimStart().StartsWith("postgres:", StringComparison.Ordinal)).ShouldBeTrue();
        compose.Any(l => l.Contains("governance-seed", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();
    }

    [Theory]
    [InlineData("Dockerfile")]
    [InlineData("deploy/containers/gqlgateway-api/Containerfile")]
    [InlineData("benchmarks/load/docker/Dockerfile.gql")]
    public void Shipped_image_sets_no_governance_connection_string_and_no_sqlite_default(string relativePath)
    {
        var path = Path.Combine(RepositoryScan.RepoRoot, relativePath);
        File.Exists(path).ShouldBeTrue(relativePath);

        // The image ships no governance connection string: it is supplied at runtime, or startup fails closed.
        var image = File.ReadAllText(path);
        image.ShouldNotContain("GovernanceDb__ConnectionString", customMessage: relativePath);
        image.ShouldNotContain("GovernanceDb__Provider", customMessage: relativePath);
        image.ShouldNotContain("Data Source=", Case.Insensitive, relativePath);
        image.ShouldNotContain("sqlite", Case.Insensitive, relativePath);
        image.ShouldNotContain(".db\"", customMessage: relativePath);
    }

    private const string BaseCompose = "docker-compose.yml";
    private const string DevCompose = "docker-compose.dev.yml";

    private static readonly Regex PostgresImage = new(@"^postgres:[\w.\-]+@sha256:[0-9a-f]{64}$", RegexOptions.Compiled);
    private static readonly Regex LoopbackPort = new(
        @"^-\s*[""']?(?:127\.0\.0\.1|\[::1\]|\$\{[A-Z_]+:-(?:127\.0\.0\.1|\[::1\])\}):",
        RegexOptions.Compiled);
    private static readonly Regex WeakTls = new(
        @"SSL\s*Mode\s*=\s*(Disable|Prefer|Allow)\b|Trust\s*Server\s*Certificate\s*=\s*true",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Shipped compose files: git-tracked locations only (repo root, deploy/, benchmarks/load/docker/), discovered by glob.</summary>
    private static IReadOnlyList<string> DiscoverComposeFiles()
    {
        var root = RepositoryScan.RepoRoot;
        var files = new List<string>();
        foreach (var (dir, pattern) in new[] { ("", "*compose*.y*ml"), ("deploy", "*compose*.y*ml"), ("benchmarks/load/docker", "*compose*.y*ml") })
        {
            var full = Path.Combine(root, dir);
            if (!Directory.Exists(full))
            {
                continue;
            }

            files.AddRange(Directory.EnumerateFiles(full, pattern, SearchOption.TopDirectoryOnly)
                .Select(f => RepositoryScan.ToRelativePath(f)));
        }

        return files.OrderBy(f => f, StringComparer.Ordinal).ToArray();
    }

    private static string[] ReadCompose(string relativePath) => File.ReadAllLines(Path.Combine(RepositoryScan.RepoRoot, relativePath));

    private static string[] Code(string[] lines) =>
        lines.Where(l => !l.TrimStart().StartsWith('#')).ToArray();

    private static int Indent(string line) => line.Length - line.TrimStart().Length;

    /// <summary>Lines of one service entry (two-space indented key under services:), comments dropped.</summary>
    private static string[] ServiceBlock(string[] lines, string service)
    {
        var code = Code(lines);
        var start = Array.FindIndex(code, l => l == "  " + service + ":");
        if (start < 0)
        {
            return [];
        }

        var block = new List<string>();
        for (var i = start + 1; i < code.Length; i++)
        {
            if (code[i].Trim().Length > 0 && Indent(code[i]) <= 2)
            {
                break;
            }

            block.Add(code[i]);
        }

        return block.ToArray();
    }

    private static IEnumerable<string> PortEntries(string[] lines)
    {
        var code = Code(lines);
        for (var i = 0; i < code.Length; i++)
        {
            if (code[i].Trim() != "ports:")
            {
                continue;
            }

            var indent = Indent(code[i]);
            for (var j = i + 1; j < code.Length && (code[j].Trim().Length == 0 || Indent(code[j]) > indent); j++)
            {
                if (code[j].Trim().StartsWith('-'))
                {
                    yield return code[j].Trim();
                }
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Base_compose_contains_no_database_credentials()
    {
        var text = string.Join('\n', Code(ReadCompose(BaseCompose)));

        text.ShouldNotContain("Gateway__GovernanceDb__ConnectionString");
        Regex.IsMatch(text, @"Password\s*=|User\s*ID\s*=|Username\s*=|Data Source\s*=", RegexOptions.IgnoreCase).ShouldBeFalse();
        text.ShouldContain("Gateway__GovernanceDb__Provider=PostgreSql");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Base_compose_is_production_without_dev_in_container_opt_in()
    {
        var text = string.Join('\n', Code(ReadCompose(BaseCompose)));

        text.ShouldContain("ASPNETCORE_ENVIRONMENT=Production");
        text.ShouldNotContain("AUTHERIS_ALLOW_DEV_IN_CONTAINER");
        text.ShouldNotContain("ASPNETCORE_ENVIRONMENT=Development");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Dev_override_keeps_gateway_hardening_and_loopback_port()
    {
        var gateway = string.Join('\n', ServiceBlock(ReadCompose(DevCompose), "gql-gateway"));
        gateway.ShouldNotBeNullOrWhiteSpace();

        foreach (var key in new[] { "read_only", "cap_drop", "security_opt", "pids_limit", "ports", "network_mode", "privileged" })
        {
            gateway.ShouldNotContain(key + ":", customMessage: $"the dev override must not alter '{key}' of the gateway");
        }

        var baseGateway = string.Join('\n', ServiceBlock(ReadCompose(BaseCompose), "gql-gateway"));
        baseGateway.ShouldContain("read_only: true");
        baseGateway.ShouldContain("no-new-privileges:true");
        baseGateway.ShouldContain("- ALL");
        PortEntries(ReadCompose(BaseCompose)).ShouldAllBe(p => LoopbackPort.IsMatch(p));
        PortEntries(ReadCompose(DevCompose)).ShouldAllBe(p => LoopbackPort.IsMatch(p));
        PortEntries(ReadCompose(BaseCompose)).ShouldContain(p => p.Contains("127.0.0.1:8080:8080", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Dev_postgres_service_is_digest_pinned_unpublished_and_hardened()
    {
        var dev = ReadCompose(DevCompose);
        var postgres = ServiceBlock(dev, "postgres");
        postgres.ShouldNotBeEmpty();
        var text = string.Join('\n', postgres);

        var image = postgres.FirstOrDefault(l => l.TrimStart().StartsWith("image:", StringComparison.Ordinal));
        image.ShouldNotBeNull();
        PostgresImage.IsMatch(image.Split(':', 2)[1].Trim().Trim('"')).ShouldBeTrue("image must be postgres:<tag>@sha256:<64 hex>");

        text.ShouldNotContain("ports:");
        text.ShouldNotContain("network_mode");
        text.ShouldContain("no-new-privileges:true");
        text.ShouldContain("pg_isready");

        var gateway = string.Join('\n', ServiceBlock(dev, "gql-gateway"));
        gateway.ShouldContain("postgres:");
        gateway.ShouldContain("condition: service_healthy");

        var all = string.Join('\n', dev);
        all.ShouldContain("# DEV ONLY - never reuse");
        var passwordRefs = Regex.Matches(string.Join('\n', Code(dev)), @"\$\{AUTHERIS_DEV_PG_PASSWORD:-([^}]+)\}");
        passwordRefs.Count.ShouldBeGreaterThanOrEqualTo(2);
        var literal = passwordRefs[0].Groups[1].Value;
        passwordRefs.Select(m => m.Groups[1].Value).Distinct().Count().ShouldBe(1);
        Regex.Count(string.Join('\n', Code(dev)), Regex.Escape(literal)).ShouldBe(passwordRefs.Count,
            "the dev password literal must only appear as the default of the shared variable");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Non_dev_compose_files_never_disable_database_tls()
    {
        var offenders = DiscoverComposeFiles()
            .Where(f => !string.Equals(f, DevCompose, StringComparison.Ordinal))
            .Where(f => Code(ReadCompose(f)).Any(l => WeakTls.IsMatch(l)))
            .ToArray();

        offenders.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Compose_discovery_includes_base_and_dev_files()
    {
        var files = DiscoverComposeFiles();

        files.ShouldContain(BaseCompose);
        files.ShouldContain(DevCompose);
        files.ShouldContain("deploy/podman-compose.yaml");

        foreach (var file in files)
        {
            var lines = ReadCompose(file);
            var text = string.Join('\n', Code(lines));
            PortEntries(lines).ShouldAllBe(p => LoopbackPort.IsMatch(p), $"{file}: every published port must bind loopback");
            Regex.IsMatch(text, @"Gateway__GovernanceDb__(ConnectionString)?[=:]\s*""?Data Source=", RegexOptions.IgnoreCase)
                .ShouldBeFalse($"{file}: no SQLite governance connection string");
            Regex.IsMatch(text, @"network_mode:\s*""?host").ShouldBeFalse($"{file}: no host networking");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Read_only_gateway_sqlendpoints_directory_is_on_writable_mount()
    {
        var lines = ReadCompose(BaseCompose);
        var gateway = ServiceBlock(lines, "gql-gateway");
        string.Join('\n', gateway).ShouldContain("read_only: true");

        var entry = gateway.FirstOrDefault(l => l.Contains("Gateway__SqlEndpoints__Directory", StringComparison.Ordinal));
        entry.ShouldNotBeNull("a read-only gateway must relocate the SQL endpoints directory");
        var directory = entry.Split('=', 2)[1].Trim().Trim('"');

        var writable = new List<string>();
        foreach (var line in gateway.Select(l => l.Trim()))
        {
            // Named volume or bind mount "- source:/target[:opts]" and tmpfs entries "- /target[:opts]".
            if (line.StartsWith("- ", StringComparison.Ordinal) && line.Contains(":/", StringComparison.Ordinal) && !line.Contains(":ro", StringComparison.Ordinal))
            {
                writable.Add(line[2..].Split(':')[1]);
            }
            else if (line.StartsWith("- /", StringComparison.Ordinal))
            {
                writable.Add(line[2..].Split(':')[0]);
            }
        }

        writable.ShouldContain(m => directory == m || directory.StartsWith(m.TrimEnd('/') + "/", StringComparison.Ordinal),
            $"'{directory}' must live under a mounted writable volume or tmpfs");
    }
}
