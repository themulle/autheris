namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// Real Trino clients against the gateway on a real port: the Python client with its SQLAlchemy dialect, the JDBC driver and the CLI.
/// The client containers share the network of the test host, so the gateway needs no route from outside. Client versions are pinned by hash.
/// </summary>
[Collection(SerialIntegrationCollection.Name)]
public sealed class TrinoClientCompatibilityTests(TrinoClientCompatibilityTests.Fixture fixture) : IClassFixture<TrinoClientCompatibilityTests.Fixture>
{
    private const string TrinoVersion = "484";
    private const string CliUrl = $"https://github.com/trinodb/trino/releases/download/{TrinoVersion}/trino-cli-{TrinoVersion}";
    private const string CliSha256 = "9a4dc15cf68af58e05165cbf0b5de20fbeb8af0f5280cb43568ac9001aef9b4e";
    private const string DriverUrl = $"https://repo1.maven.org/maven2/io/trino/trino-jdbc/{TrinoVersion}/trino-jdbc-{TrinoVersion}.jar";
    private const string DriverSha256 = "46476af2968e6f3234e8b22d7e29c26e6d7213ce88ab546a29c4c318c921cd34";

    private static readonly JsonSerializerOptions Compact = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static readonly string[] VisibleTables = ["air1", "client", "facts", "numbers", "slow"];

    [Fact]
    public async Task PythonClient_And_SqlAlchemy_RunTheUseCasesOfABiTool()
    {
        var output = await fixture.RunAsync(
            TestImages.Python, ["client.py", "requirements.txt"],
            "pip install -q --disable-pip-version-check --root-user-action=ignore --require-hashes -r /client/requirements.txt && python /client/client.py \"$PORT\" \"$HEADERS_JSON\"");
        var cases = output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(static l => l.StartsWith('{'))
            .Select(static l => JsonDocument.Parse(l).RootElement)
            .ToDictionary(static e => e.GetProperty("case").GetString()!, static e => JsonSerializer.Serialize(e.GetProperty("value"), Compact));

        void Expect(string name, object? value) => cases.GetValueOrDefault(name).ShouldBe(JsonSerializer.Serialize(value, Compact), name + "\n" + output);

        Expect("catalogs", new[] { "default", "system" });
        Expect("schemas", new[] { "information_schema", "main" });
        Expect("tables", VisibleTables);
        Expect("default_schema_tables", VisibleTables);
        Expect("views", Array.Empty<string>());
        Expect("has_table", new[] { true, false });
        cases["columns"].ShouldContain("[\"amount\",\"DECIMAL(18, 2)\"]");
        cases["columns"].ShouldNotContain("secret");
        Expect("indexes", Array.Empty<string>());
        Expect("orm_query", new[] { 6, 7, 8 });
        Expect("bound_text", new[] { 7 });
        foreach (var suffix in new[] { "_immediate", "_prepared" })
        {
            cases["parameters" + suffix].ShouldBe("[[6],[7]]", output);
            cases["typed_parameters" + suffix].ShouldBe("[[1]]", output);
            cases["aware_parameters" + suffix].ShouldBe("[[[1]],[[1]]]", output);
        }

        Expect("types", new[] { "integer", "bigint", "decimal(18,2)", "double", "boolean", "date", "timestamp(3)", "timestamp(3) with time zone", "varchar", "uuid" });
        cases["values"].ShouldContain("9007199254740993");
        cases["values"].ShouldContain("Decimal('12.34')");
        cases["values"].ShouldContain("datetime.date(2026, 2, 28)");
        cases["describe"].ShouldBe("[[\"id\",\"integer\"],[\"total\",\"decimal(18,2)\"]]", output);
        cases["paging"].ShouldBe("[10000,1,10000]", output);
        cases["error_missing_table"].ShouldBe("[\"PERMISSION_DENIED\",4]", output);
        cases["error_hidden_table"].ShouldBe(cases["error_missing_table"], output);
        cases["error_describe_hidden"].ShouldBe("[\"TABLE_NOT_FOUND\",46]", output);
        cases["error_syntax"].ShouldBe("[\"SYNTAX_ERROR\",1]", output);
        cases["error_write"].ShouldBe("[\"PERMISSION_DENIED\",4]", output);
        cases["error_transaction"].ShouldBe("[\"NOT_SUPPORTED\",13]", output);
        var cancel = JsonDocument.Parse(cases["cancel"]).RootElement;
        cancel.GetProperty("alive").GetBoolean().ShouldBeFalse(output);
        cancel.GetProperty("seconds").GetDouble().ShouldBeLessThan(15, output);
        cases["cancel"].ShouldNotContain("finished");
    }

    [Fact]
    public async Task JdbcDriver_RunsTheUseCasesOfASqlTool()
    {
        var output = await fixture.RunAsync(
            TestImages.JavaDevelopmentKit, ["Client.java"],
            $"{Download(DriverUrl, DriverSha256, "/tmp/driver.jar")} && java -cp /tmp/driver.jar /client/Client.java \"$PORT\" \"$HEADERS_JDBC\"");
        var cases = output.Split('\n').Where(static l => l.Contains('=', StringComparison.Ordinal))
            .GroupBy(static l => l[..l.IndexOf('=', StringComparison.Ordinal)]).ToDictionary(static g => g.Key, static g => g.First()[(g.Key.Length + 1)..]);

        void Expect(string name, string value) => cases.GetValueOrDefault(name).ShouldBe(value, name + "\n" + output);

        Expect("product", "present");
        Expect("valid", "true");
        Expect("catalogs", "[default, system]");
        Expect("schemas", "[information_schema, main]");
        cases["tables"].ShouldContain("air1");
        cases["tables"].ShouldContain("facts");
        Expect("tables_none", "[]");
        cases["columns"].ShouldStartWith("[id:integer:4:1, big:bigint:-5:2, amount:decimal(18,2):3:3");
        cases["columns"].ShouldNotContain("secret");
        Expect("keys", "[]");
        Expect("imported_keys", "[]");
        Expect("procedures", "[]");
        Expect("types", "true");
        Expect("table_types", "[TABLE, VIEW]");
        Expect("query", "[5, 6, 7]");
        cases["show_create"].ShouldContain("id integer");
        Expect("describe", "[id:integer, client_id:integer, value:real]");
        Expect("paging", "10000");
        Expect("use", "default.information_schema");
        Expect("use_back", "main");
        Expect("error SELECT * FROM absent", "4");
        Expect("error SELECT * FROM crane", "4");
        Expect("error SELEC 1", "1");
        Expect("error DESCRIBE crane", "46");
        Expect("cancel", "cancelled early");
        foreach (var suffix in new[] { "prepared", "immediate" })
        {
            Expect("parameters_" + suffix, "[1]");
            Expect("null_parameter_" + suffix, "[]");
            Expect("prepared_metadata_" + suffix, "[id:integer, total:decimal(18,2), name:varchar]");
            Expect("parameter_count_" + suffix, "1");
        }
    }

    [Fact]
    public async Task Cli_RunsStatementsInOneSession()
    {
        const string statements =
            "SHOW CATALOGS; SHOW SCHEMAS FROM \\\"default\\\"; USE \\\"default\\\".main; SHOW TABLES LIKE 'air%'; DESCRIBE air1; " +
            "PREPARE p FROM SELECT id FROM air1 WHERE id > ? ORDER BY id LIMIT 2; DESCRIBE OUTPUT p; DESCRIBE INPUT p; EXECUTE p USING 6; DEALLOCATE PREPARE p; " +
            "SELECT count(*) FROM air1; SHOW SESSION; SELECT 1;";
        const string cli = "java -jar /tmp/trino --server http://127.0.0.1:$PORT --user ada $HEADERS_CLI";
        var output = await fixture.RunAsync(
            TestImages.JavaDevelopmentKit, [],
            $"{Download(CliUrl, CliSha256, "/tmp/trino")} && {cli} --execute \"{statements}\"; echo MISSING; {cli} --execute 'SELECT * FROM \"default\".main.absent' 2>&1; " +
            $"echo CANCEL; date +%s; timeout -s INT 6 {cli} --execute 'SELECT id, waited FROM \"default\".main.slow' 2>&1; date +%s");
        var lines = output[..output.IndexOf("MISSING", StringComparison.Ordinal)].Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(static l => l.Trim()).ToList();

        lines.ShouldBe(
            [
                "\"default\"", "\"system\"", "\"information_schema\"", "\"main\"", "\"air1\"",
                "\"id\",\"integer\",\"\",\"\"", "\"client_id\",\"integer\",\"\",\"\"", "\"value\",\"real\",\"\",\"\"",
                "\"id\",\"\",\"\",\"\",\"integer\",\"4\",\"false\"", "\"0\",\"unknown\"", "\"7\"", "\"8\"", "\"6\"", "\"1\""
            ],
            output);
        output.ShouldContain("Access to a referenced table or column is denied.");
        var times = output[output.IndexOf("CANCEL", StringComparison.Ordinal)..].Split('\n').Select(static l => long.TryParse(l.Trim(), out var t) ? t : 0).Where(static t => t > 0).ToList();
        (times[1] - times[0]).ShouldBeLessThan(15, output);
    }

    private static string Download(string url, string sha256, string path) =>
        $"for i in 1 2 3; do wget -q -O {path} {url} && break; sleep 2; done && echo '{sha256}  {path}' | sha256sum -c >/dev/null";

    /// <summary>The parity fixture on a real port, with a table of every type, a long table and a slow view.</summary>
    public sealed class Fixture : RowFilterChannelParityTests.Fixture
    {
        /// <summary>
        /// Docker network of the client containers. On a test host that is itself a container, set this variable to <c>container:&lt;id&gt;</c>.
        /// </summary>
        private const string NetworkVariable = "AUTHERIS_TEST_CLIENT_NETWORK";

        private int _port;

        protected override IReadOnlyCollection<string> RequiredGraphQlFields => [.. base.RequiredGraphQlFields, "default_main_facts"];

        protected override void ConfigureFactory(WebApplicationFactory<Program> factory) => factory.UseKestrel(0);

        protected override void FactoryStarted(WebApplicationFactory<Program> factory) => _port = factory.ClientOptions.BaseAddress.Port;

        protected override void ConfigureHost(IWebHostBuilder builder) => builder.UseSetting("Gateway:RowLimits:Trino:DefaultMaxRows", "10000");

        protected override void SeedExtraData(NpgsqlConnection connection)
        {
            using var command = connection.CreateCommand();
            command.CommandText =
                """
                CREATE TABLE facts (id INTEGER PRIMARY KEY, big BIGINT, amount NUMERIC(18,2), ratio DOUBLE PRECISION, flag BOOLEAN, day DATE, at TIMESTAMP,
                                    instant TIMESTAMPTZ, name TEXT, token UUID, secret TEXT);
                INSERT INTO facts VALUES (1, 9007199254740993, 12.34, 0.5, TRUE, '2026-02-28', '2026-02-28 10:11:12', '2026-02-28 10:11:12+00', 'O''Brien ?',
                                          '12151fd2-7586-11e9-8f9e-2a86e4085a59', 'hidden');
                CREATE TABLE numbers (id INTEGER PRIMARY KEY);
                INSERT INTO numbers SELECT generate_series(1, 10000);
                CREATE VIEW slow AS SELECT 1 AS id, pg_sleep(25)::text AS waited;
                """;
            command.ExecuteNonQuery();
        }

        protected override async Task SeedExtraGovernanceAsync(IGovernanceRepository repo)
        {
            async Task GrantAsync(string table, params (string Name, string Type)[] columns)
            {
                var id = new TableIdentifier("default", "main", table);
                var consent = Consent(await RegisterTableAsync(repo, id, columns), id, []);
                consent.ColumnRules =
                    [.. columns.Select(static c => new ConsentColumnRule { ColumnName = c.Name, AccessLevel = c.Name == "secret" ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear })];
                await repo.CreateConsentAsync(consent);
            }

            await GrantAsync("facts", ("id", "integer"), ("big", "bigint"), ("amount", "numeric(18,2)"), ("ratio", "double precision"), ("flag", "boolean"), ("day", "date"),
                ("at", "timestamp"), ("instant", "timestamptz"), ("name", "text"), ("token", "uuid"), ("secret", "text"));
            await GrantAsync("numbers", ("id", "integer"));
            await GrantAsync("slow", ("id", "integer"), ("waited", "text"));
        }

        /// <summary>Runs a shell command in a client container and returns its output; a failing command fails the test.</summary>
        internal async Task<string> RunAsync(string image, string[] files, string command)
        {
            var headers = new Dictionary<string, string> { ["X-Test-User-Sid"] = CallerSid, ["X-Test-Roles"] = "Reader", ["X-Test-Group-Sids"] = ReadersGroupSid };
            var builder = new ContainerBuilder(image)
                .WithCreateParameterModifier(p => p.HostConfig!.NetworkMode = Environment.GetEnvironmentVariable(NetworkVariable) is { Length: > 0 } network ? network : "host")
                .WithEnvironment("PORT", _port.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .WithEnvironment("HEADERS_JSON", JsonSerializer.Serialize(headers))
                .WithEnvironment("HEADERS_JDBC", string.Join(';', headers.Select(static h => $"{h.Key}:{h.Value}")))
                .WithEnvironment("HEADERS_CLI", string.Join(' ', headers.Select(static h => $"--extra-header {h.Key}={h.Value}")))
                .WithEntrypoint("sleep", "600");
            foreach (var file in files)
            {
                builder = builder.WithResourceMapping(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "TrinoClients", file)), "/client/" + file);
            }

            await using var container = builder.Build();
            await container.StartAsync();
            var result = await container.ExecAsync(["sh", "-c", command]);
            result.ExitCode.ShouldBe(0, result.Stdout + "\n" + result.Stderr + "\n" + string.Join('\n', Logs.Faults));
            return result.Stdout + result.Stderr;
        }
    }
}
