namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// The catalog labels a column the way the same caller reads it: REST detail, GraphQL catalog and MCP <c>describe_dataset</c> name exactly the
/// columns of the table that a statement returns, and call a column masked exactly when the statement returns it masked. The same holds for the
/// result columns of a procedure.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogColumnLabelParityTests(CatalogColumnLabelParityTests.LabelFixture fixture) : IClassFixture<CatalogColumnLabelParityTests.LabelFixture>
{
    private static readonly TableIdentifier Notes = new("default", "main", "notes");

    public static TheoryData<string, string, string> Callers => new()
    {
        // caller, roles, expected levels of (id, note, internal)
        { "S-1-5-21-2091-1", "Reader", "clear,mask,clear" },
        { "S-1-5-21-2091-2", "Reader", "clear,clear,clear" },
        { "S-1-5-21-2091-3", "Reader", "clear,mask," },
        { "S-1-5-21-2091-4", "Reader", "clear,mask,clear" },
        { "S-1-5-21-2091-5", "Reader", ",," },
        { "S-1-5-21-2091-6", "GovernanceAdmin,GOVERNANCE_ADMIN", ",," }
    };

    public sealed class LabelFixture : RowFilterChannelParityTests.Fixture
    {
        private readonly string _procedures = Path.Combine(Path.GetTempPath(), "autheris-labels-" + Guid.NewGuid().ToString("N"));

        protected override void SeedExtraData(NpgsqlConnection connection)
        {
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE notes (id INTEGER PRIMARY KEY, note TEXT, internal TEXT);
                INSERT INTO notes VALUES (1, 'call her at home', 'x');
                CREATE FUNCTION fn_notes() RETURNS TABLE (id integer, note text, internal text) LANGUAGE sql STABLE AS $$ SELECT n.id, n.note, n.internal FROM notes n $$;
                """;
            command.ExecuteNonQuery();
        }

        protected override void ConfigureHost(IWebHostBuilder builder)
        {
            Directory.CreateDirectory(_procedures);
            File.WriteAllText(Path.Combine(_procedures, "notes.proc.yaml"), "name: notes_proc\nsummary: Notes\nprocedure: main.fn_notes\nkind: tvf\nreferenced_tables:\n  - main.notes\nresult_table: main.notes\noutputs:\n  - id\n  - note\n  - internal\n");
            builder.UseSetting("Gateway:SqlEndpoints:Procedures:Enabled", "true");
            builder.UseSetting("Gateway:SqlEndpoints:Procedures:Directory", _procedures);
            builder.UseSetting("Gateway:SqlEndpoints:Procedures:ConnectionName", "default");
            builder.UseSetting("Gateway:SqlEndpoints:Procedures:AllowedSchemas:0", "main");
        }

        protected override async Task SeedExtraGovernanceAsync(IGovernanceRepository repo)
        {
            var table = await RegisterTableAsync(repo, Notes, ("id", "integer"), ("note", "text"), ("internal", "text"));
            await repo.UpsertTableMetadataAsync(table with { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("note") });

            await GrantAsync(repo, table, "S-1-5-21-2091-1");
            await GrantAsync(repo, table, "S-1-5-21-2091-2");
            await GrantAsync(repo, table, "S-1-5-21-2091-2", PermissionGrantKind.Unmask);
            await GrantAsync(repo, table, "S-1-5-21-2091-3", rules:
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "note", AccessLevel = ColumnAccessLevel.Mask },
                new ConsentColumnRule { ColumnName = "internal", AccessLevel = ColumnAccessLevel.Deny }
            ]);
            await GrantAsync(repo, table, "S-1-5-21-2091-3", PermissionGrantKind.Unmask);
            await GrantAsync(repo, table, "S-1-5-21-2091-4", pattern: "default.main.*");

            // The procedure was declared before its result table was registered.
            await Services.GetServices<IHostedService>().OfType<ProcedureRegistrationService>().Single().ValidateDueAsync(CancellationToken.None);
        }

        private static Task GrantAsync(IGovernanceRepository repo, TableMetadata table, string sid, PermissionGrantKind kind = PermissionGrantKind.Data, ConsentColumnRule[]? rules = null, string? pattern = null) =>
            repo.CreateConsentAsync(new Consent
            {
                Id = Guid.NewGuid(),
                TableId = pattern is null ? table.Table.Id : Guid.Empty,
                TableIdentifier = pattern is null ? Notes : default,
                ObjectPattern = pattern,
                DataSource = pattern is null ? null : "default",
                ColumnSetMode = pattern is null ? default : ColumnSetMode.AllNonHidden,
                WorkflowMode = pattern is null ? default : ConsentWorkflowMode.External,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(sid),
                GrantKind = kind,
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                ColumnRules = rules ?? []
            });
    }

    [Theory]
    [MemberData(nameof(Callers))]
    public async Task Every_channel_labels_the_columns_as_the_caller_reads_them(string caller, string roles, string expected)
    {
        var client = Client(caller, roles);
        var executed = await ExecutedAsync(client);

        var labels = new Dictionary<string, string>
        {
            ["execution"] = executed,
            ["rest"] = await RestAsync(client),
            ["graphql"] = await GraphQlAsync(client),
            ["mcp"] = await McpAsync(client, "default.main.notes")
        };

        labels.Values.ShouldAllBe(l => l == expected, string.Join("; ", labels.Select(l => $"{l.Key}={l.Value}")));
    }

    [Theory]
    [MemberData(nameof(Callers))]
    public async Task Procedure_result_columns_are_labelled_as_a_call_returns_them(string caller, string roles, string expected)
    {
        var client = Client(caller, roles);

        $"call={await CalledAsync(client)}; mcp={await McpAsync(client, "procedure:notes_proc", brief: true)}".ShouldBe($"call={expected}; mcp={expected}");

        await using var mcp = await McpTestClient.ConnectAsync(client);
        var (_, list) = await McpTestClient.CallAsync(mcp, "search_catalog", new { });
        using var doc = JsonDocument.Parse(list);
        var listed = doc.RootElement.GetProperty("datasets").EnumerateArray().Where(static d => d.GetProperty("id").GetString() == "procedure:notes_proc").ToList();
        (listed.Count == 0 ? 0 : listed[0].GetProperty("columnCount").GetInt32()).ShouldBe(expected.Split(',').Count(static l => l.Length > 0), list);
    }

    private static async Task<string> CalledAsync(HttpClient client)
    {
        var response = await client.GetAsync("/api/v1/procedures/notes_proc");
        if (!response.IsSuccessStatusCode)
        {
            return ",,";
        }

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var row = (doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement : doc.RootElement.GetProperty("rows"))[0];
        return Order(row.EnumerateObject().Select(static c => (c.Name, c.Name == "note" && c.Value.GetString() != "call her at home" ? "mask" : "clear")));
    }

    private HttpClient Client(string caller, string roles)
    {
        fixture.CallerSid = caller;
        var client = fixture.Client();
        client.DefaultRequestHeaders.Remove("X-Test-Roles");
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        return client;
    }

    private static string Order(IEnumerable<(string Name, string Level)> columns)
    {
        var byName = columns.ToDictionary(static c => c.Name, static c => c.Level, StringComparer.OrdinalIgnoreCase);
        return string.Join(',', new[] { "id", "note", "internal" }.Select(c => byName.GetValueOrDefault(c, string.Empty)));
    }

    /// <summary>Each column on its own: a statement that names a column the caller cannot read is refused.</summary>
    private static async Task<string> ExecutedAsync(HttpClient client)
    {
        var columns = new List<(string, string)>();
        foreach (var column in new[] { "id", "note", "internal" })
        {
            var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql = $"SELECT {column} FROM default.main.notes" });
            if (response.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                columns.Add((column, doc.RootElement.GetProperty("columns")[0].TryGetProperty("masked", out var masked) && masked.ValueKind == JsonValueKind.True ? "mask" : "clear"));
            }
        }

        return Order(columns);
    }

    private static async Task<string> RestAsync(HttpClient client)
    {
        var response = await client.GetAsync("/api/v1/catalog/datasets/default.main.notes");
        if (!response.IsSuccessStatusCode)
        {
            return ",,";
        }

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return Order(doc.RootElement.GetProperty("columns").EnumerateArray().Select(static c =>
            (c.GetProperty("name").GetString()!, c.GetProperty("maskingState").GetString() == "Clear" ? "clear" : "mask")));
    }

    private static async Task<string> GraphQlAsync(HttpClient client)
    {
        var response = await client.PostAsJsonAsync("/graphql", new { query = "{ catalog(first: 50) { tableName columns { name state } } }" });
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var table = doc.RootElement.GetProperty("data").GetProperty("catalog").EnumerateArray().Where(static t => t.GetProperty("tableName").GetString() == "notes").ToList();
        return table.Count == 0
            ? ",,"
            : Order(table[0].GetProperty("columns").EnumerateArray().Select(static c => (c.GetProperty("name").GetString()!, c.GetProperty("state").GetString() == "CLEAR" ? "clear" : "mask")));
    }

    private static async Task<string> McpAsync(HttpClient client, string dataset, bool brief = false)
    {
        await using var mcp = await McpTestClient.ConnectAsync(client);
        var (_, text) = await McpTestClient.CallAsync(mcp, "describe_dataset", new { dataset, brief });
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.TryGetProperty("columns", out var columns)
            ? Order(columns.EnumerateArray().Select(static c => (c.GetProperty("name").GetString()!, c.TryGetProperty("access", out var access) ? access.GetString()! : string.Empty)))
            : ",,";
    }
}
