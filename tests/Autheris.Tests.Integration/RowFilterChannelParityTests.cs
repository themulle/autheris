namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Apache.Arrow;
using Table = Autheris.Domain.Model.Table;
using Apache.Arrow.Ipc;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Npgsql;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

/// <summary>
/// Virtual filters, phase 0: the same correlated consent row
/// filter (the "David case": only rows of clients whose crane is not delivered yet) must yield the same rows in every
/// transport. Real consents (no consent bypass), real SQLite data. The expected set is computed directly in SQLite.
/// Run: dotnet test tests/Autheris.Tests.Integration --filter "FullyQualifiedName~RowFilterChannelParityTests"
/// </summary>
[Collection(SerialIntegrationCollection.Name)]
public sealed class RowFilterChannelParityTests : IClassFixture<RowFilterChannelParityTests.Fixture>
{
    private readonly Fixture _fixture;

    public RowFilterChannelParityTests(Fixture fixture) => _fixture = fixture;

    [Fact]
    public void Baseline_ExpectedSet_IsTheNotDeliveredClients()
    {
        // Clients 3, 4, 5 have undelivered cranes; 1 and 2 delivered; 6 has no crane; one row has no client at all.
        _fixture.ExpectedIds.ShouldBe([5L, 6L, 7L, 8L, 9L, 10L], ignoreOrder: true);
    }

    [Theory]
    [InlineData("websql")]
    [InlineData("trino")]
    [InlineData("sql-endpoint")]
    [InlineData("odata")]
    [InlineData("graphql")]
    [InlineData("graphql-tree")]
    [InlineData("mcp-sample-rows")]
    [InlineData("mcp-query-graphql")]
    [InlineData("arrow-export")]
    [InlineData("olap")]
    public async Task Channel_ReturnsExactlyTheRowsOfTheConsentFilter(string channel)
    {
        var ids = await ChannelMatrix.Channels[channel](_fixture);

        ids.ShouldBe(_fixture.ExpectedIds, ignoreOrder: true, customMessage: $"channel '{channel}'");
    }

    /// <summary>
    /// Issue #1851 (tenant removal): the automatic tenant-column filter is gone, the per-table row filter of the caller stays enforced
    /// on every data channel. The caller sends no tenant header and the table has no tenant column. Change events (GraphQL
    /// subscriptions, CDC webhooks) cannot be produced by this fixture's source; their enforcer is covered by
    /// <c>RowLevelSecurityAfterTenantRemovalTests.RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval_Cdc</c> (unit).
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("websql")]
    [InlineData("trino")]
    [InlineData("sql-endpoint")]
    [InlineData("odata")]
    [InlineData("graphql")]
    [InlineData("graphql-tree")]
    [InlineData("mcp-sample-rows")]
    [InlineData("mcp-query-graphql")]
    [InlineData("mcp-query-sql")]
    [InlineData("mcp-query-dataset")]
    [InlineData("rest")]
    [InlineData("arrow-export")]
    [InlineData("olap")]
    [InlineData("async-job")]
    [InlineData("bulk-stream")]
    public async Task RowLevelSecurity_PerTableRowFilter_StillEnforcedAfterTenantRemoval(string channel)
    {
        using (var probe = _fixture.Client())
        {
            probe.DefaultRequestHeaders.Contains("X-Tenant-ID").ShouldBeFalse();
        }

        // The filter is restrictive: rows of delivered cranes and the row without a client exist and must never be returned.
        _fixture.ExpectedIds.Count.ShouldBeGreaterThan(0);
        _fixture.ExpectedIds.Count.ShouldBeLessThan(Fixture.Air1RowCount);

        var ids = await ChannelMatrix.Channels[channel](_fixture);

        ids.ShouldBe(_fixture.ExpectedIds, ignoreOrder: true, customMessage: $"channel '{channel}' must apply the per-table row filter");
    }

    [Fact]
    public async Task GraphQl_E2E_SQLite_Air1_ReturnsSameRowsAsODataAndWebSql_UnderTwoSeconds()
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var webSqlIds = await ChannelMatrix.Channels["websql"](_fixture);
        var oDataIds = await ChannelMatrix.Channels["odata"](_fixture);
        var graphQlIds = await ChannelMatrix.Channels["graphql"](_fixture);

        sw.Stop();

        graphQlIds.ShouldBe(webSqlIds);
        graphQlIds.ShouldBe(oDataIds);
        graphQlIds.ShouldBe(_fixture.ExpectedIds);
        sw.ElapsedMilliseconds.ShouldBeLessThan(2000, $"Total execution took {sw.ElapsedMilliseconds} ms, expected under 2000 ms");
    }

    /// <summary>One delegate per transport; each returns the <c>air1.id</c> values the caller received.</summary>
    public static class ChannelMatrix
    {
        public static readonly IReadOnlyDictionary<string, Func<Fixture, Task<IReadOnlySet<long>>>> Channels =
            new Dictionary<string, Func<Fixture, Task<IReadOnlySet<long>>>>(StringComparer.Ordinal)
            {
                ["websql"] = WebSqlAsync,
                ["trino"] = TrinoAsync,
                ["sql-endpoint"] = SqlEndpointAsync,
                ["odata"] = ODataAsync,
                ["graphql"] = GraphQlAsync,
                ["graphql-tree"] = GraphQlTreeAsync,
                ["mcp-sample-rows"] = McpSampleRowsAsync,
                ["mcp-query-graphql"] = McpQueryGraphQlAsync,
                ["arrow-export"] = ArrowExportAsync,
                ["olap"] = OlapAsync,
                ["rest"] = RestAsync,
                ["mcp-query-sql"] = McpQuerySqlAsync,
                ["mcp-query-dataset"] = McpQueryDatasetAsync,
                ["async-job"] = AsyncJobAsync,
                ["bulk-stream"] = BulkStreamAsync
            };

        private static async Task<IReadOnlySet<long>> RestAsync(Fixture f)
        {
            var r = await f.Client().GetAsync("/api/v1/data/default/main/air1?select=id&limit=100");
            using var doc = await JsonOrFailAsync(r);
            doc.RootElement.GetProperty("hasMore").GetBoolean().ShouldBeFalse(doc.RootElement.ToString());
            return IdsOf(doc.RootElement.GetProperty("data"), columns: null);
        }

        private static async Task<IReadOnlySet<long>> McpQuerySqlAsync(Fixture f)
        {
            await using var mcp = await McpTestClient.ConnectAsync(f.Client());
            var (isError, payload) = await McpTestClient.CallJsonAsync(mcp, "query_sql", new { sql = "SELECT id FROM default.main.air1" });
            isError.ShouldBeFalse(payload.ToString());
            JsonElement? columns = payload.TryGetProperty("columns", out var c) ? c : null;
            return IdsOf(payload.GetProperty("rows"), columns);
        }

        private static async Task<IReadOnlySet<long>> McpQueryDatasetAsync(Fixture f)
        {
            await using var mcp = await McpTestClient.ConnectAsync(f.Client());
            var (isError, payload) = await McpTestClient.CallJsonAsync(mcp, "query_dataset", new { dataset = "default.main.air1", select = new[] { "id" }, limit = 100 });
            isError.ShouldBeFalse(payload.ToString());
            payload.GetProperty("hasMore").GetBoolean().ShouldBeFalse(payload.ToString());
            return IdsOf(payload.GetProperty("data"), columns: null);
        }

        /// <summary>Async query job: submit, wait for completion, then fetch the result file (a JSON array of row objects).</summary>
        private static async Task<IReadOnlySet<long>> AsyncJobAsync(Fixture f)
        {
            var client = f.Client();
            var submit = await client.PostAsJsonAsync("/api/v1/jobs/query", new { query = "SELECT id FROM default.main.air1", format = "json" });
            var submitBody = await submit.Content.ReadAsStringAsync();
            submit.StatusCode.ShouldBe(HttpStatusCode.Accepted, submitBody);
            string jobId;
            using (var accepted = JsonDocument.Parse(submitBody))
            {
                jobId = accepted.RootElement.GetProperty("id").GetString()!;
            }

            string? finalState = null;
            string? finalBody = null;
            await WaitHelper.WaitUntil(async () =>
            {
                var status = await client.GetAsync($"/api/v1/jobs/{jobId}");
                var statusBody = await status.Content.ReadAsStringAsync();
                status.StatusCode.ShouldBe(HttpStatusCode.OK, statusBody);
                using var statusJson = JsonDocument.Parse(statusBody);
                var state = statusJson.RootElement.GetProperty("state").ToString();
                if (state is not ("COMPLETED" or "FAILED" or "CANCELLED")) return false;
                finalState = state;
                finalBody = statusBody;
                return true;
            }, WaitHelper.HangGuard, "the async job did not complete in time", TimeSpan.FromMilliseconds(250));

            if (finalState is not "COMPLETED")
            {
                throw new ShouldAssertException($"the async job ended in state {finalState}: {finalBody}");
            }

            var result = await client.GetAsync($"/api/v1/jobs/{jobId}/result");
            using var rows = await JsonOrFailAsync(result);
            return IdsOf(rows.RootElement, columns: null);
        }

        /// <summary>Governed bulk keyset stream (NDJSON): one row object per line; the trailing <c>_meta</c> line is not a row.</summary>
        private static async Task<IReadOnlySet<long>> BulkStreamAsync(Fixture f)
        {
            var r = await f.Client().PostAsJsonAsync("/api/v1/data/default/main/air1/stream", new { select = new[] { "id" }, includeMetadata = true });
            var body = await r.Content.ReadAsStringAsync();
            if (r.StatusCode != HttpStatusCode.OK)
            {
                throw new ShouldAssertException($"HTTP {(int)r.StatusCode}: {body}; server faults: {string.Join(" | ", f.Logs.Faults)}");
            }

            var ids = new HashSet<long>();
            foreach (var line in body.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                using var doc = JsonDocument.Parse(line);
                if (doc.RootElement.TryGetProperty("_meta", out var meta))
                {
                    meta.GetProperty("hasMore").GetBoolean().ShouldBeFalse(line);
                    continue;
                }

                var value = doc.RootElement.GetProperty("id");
                ids.Add(value.ValueKind == JsonValueKind.String ? long.Parse(value.GetString()!, System.Globalization.CultureInfo.InvariantCulture) : value.GetInt64());
            }

            return ids;
        }

        private static async Task<IReadOnlySet<long>> WebSqlAsync(Fixture f)
        {
            var r = await f.Client().PostAsJsonAsync("/api/v1/sql", new { sql = "SELECT id FROM default.main.air1" });
            using var doc = await JsonOrFailAsync(r);
            return IdsOf(doc.RootElement.GetProperty("rows"), doc.RootElement.GetProperty("columns"));
        }

        private static async Task<IReadOnlySet<long>> TrinoAsync(Fixture f)
        {
            var c = f.Client();
            c.DefaultRequestHeaders.Add("X-Trino-User", "test-user");
            c.DefaultRequestHeaders.Add("X-Trino-Wait-Timeout", "30s");
            var r = await c.PostAsync("/v1/statement", new StringContent("SELECT id FROM default.main.air1", Encoding.UTF8, "text/plain"));
            using var doc = await JsonOrFailAsync(r);
            var root = doc.RootElement;
            root.GetProperty("stats").GetProperty("state").GetString().ShouldBe("FINISHED", root.ToString());
            var columns = root.GetProperty("columns").EnumerateArray().Select(col => col.GetProperty("name").GetString()).ToList();
            int idIndex = columns.IndexOf("id");
            return root.TryGetProperty("data", out var data)
                ? data.EnumerateArray().Select(row => row[idIndex].GetInt64()).ToHashSet()
                : new HashSet<long>();
        }

        private static async Task<IReadOnlySet<long>> SqlEndpointAsync(Fixture f)
        {
            var r = await f.Client().GetAsync("/api/v1/queries/air1_ids");
            using var doc = await JsonOrFailAsync(r);
            return IdsOf(doc.RootElement.GetProperty("rows"), doc.RootElement.GetProperty("columns"));
        }

        private static async Task<IReadOnlySet<long>> ODataAsync(Fixture f)
        {
            var r = await f.Client().GetAsync("/odata/v4/default/main/air1?$select=id&$top=1000");
            using var doc = await JsonOrFailAsync(r);
            return IdsOf(doc.RootElement.GetProperty("value"), columns: null);
        }

        private static async Task<IReadOnlySet<long>> GraphQlAsync(Fixture f)
        {
            using var doc = await f.GraphQlAsync("{ default_main_air1(first: 20) { id } }");
            return IdsOf(doc.RootElement.GetProperty("data").GetProperty("default_main_air1"), columns: null);
        }

        private static async Task<IReadOnlySet<long>> GraphQlTreeAsync(Fixture f)
        {
            // Nested child list under the (unfiltered) client table: the child rows must carry the air1 row filter.
            using var doc = await f.GraphQlAsync("{ default_main_client(first: 6) { client_id measurements(first: 2) { id } } }");
            return doc.RootElement.GetProperty("data").GetProperty("default_main_client").EnumerateArray()
                .SelectMany(client => client.GetProperty("measurements").EnumerateArray())
                .Select(row => row.GetProperty("id").GetInt64())
                .ToHashSet();
        }

        private static async Task<IReadOnlySet<long>> McpSampleRowsAsync(Fixture f)
        {
            await using var mcp = await McpTestClient.ConnectAsync(f.Client());
            var (isError, payload) = await McpTestClient.CallJsonAsync(mcp, "sample_rows", new { dataset = "default.main.air1", count = 20 });
            isError.ShouldBeFalse(payload.ToString());
            return IdsOf(FindArray(payload, "rows") ?? throw new ShouldAssertException($"no rows in {payload}"), columns: null);
        }

        private static async Task<IReadOnlySet<long>> McpQueryGraphQlAsync(Fixture f)
        {
            await using var mcp = await McpTestClient.ConnectAsync(f.Client());
            var (isError, payload) = await McpTestClient.CallJsonAsync(mcp, "query_graphql", new { query = "{ default_main_air1(first: 20) { id } }" });
            isError.ShouldBeFalse(payload.ToString());
            return IdsOf(payload.GetProperty("data").GetProperty("default_main_air1"), columns: null);
        }

        private static async Task<IReadOnlySet<long>> ArrowExportAsync(Fixture f)
        {
            var r = await f.Client().PostAsync("/api/v1/export/arrow?table=default.main.air1", content: null);
            if (r.StatusCode != HttpStatusCode.OK)
            {
                throw new ShouldAssertException($"HTTP {(int)r.StatusCode}: {await r.Content.ReadAsStringAsync()}");
            }

            return await ArrowIdsAsync(await r.Content.ReadAsStreamAsync());
        }

        private static async Task<IReadOnlySet<long>> OlapAsync(Fixture f)
        {
            var r = await f.Client().PostAsJsonAsync("/api/v1/olap/query", new { sql = "SELECT id FROM air1", tableNames = new[] { "default.main.air1" } });
            using var doc = await JsonOrFailAsync(r);
            return IdsOf(doc.RootElement.GetProperty("rows"), doc.RootElement.GetProperty("columns"));
        }

        private static async Task<JsonDocument> JsonOrFailAsync(HttpResponseMessage response)
        {
            var body = await response.Content.ReadAsStringAsync();
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new ShouldAssertException($"HTTP {(int)response.StatusCode}: {body}");
            }

            return JsonDocument.Parse(body);
        }

        /// <summary>Rows as objects (property "id") or as arrays (position of "id" in <paramref name="columns"/>).</summary>
        private static IReadOnlySet<long> IdsOf(JsonElement rows, JsonElement? columns)
        {
            var ids = new HashSet<long>();
            int idIndex = columns is { ValueKind: JsonValueKind.Array } cols
                ? cols.EnumerateArray().Select(c => c.ValueKind == JsonValueKind.String ? c.GetString() : c.GetProperty("name").GetString()).ToList().IndexOf("id")
                : -1;
            foreach (var row in rows.EnumerateArray())
            {
                var value = row.ValueKind == JsonValueKind.Array ? row[idIndex] : row.GetProperty("id");
                ids.Add(value.ValueKind == JsonValueKind.String ? long.Parse(value.GetString()!, System.Globalization.CultureInfo.InvariantCulture) : value.GetInt64());
            }

            return ids;
        }

        private static JsonElement? FindArray(JsonElement element, string name)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            foreach (var property in element.EnumerateObject())
            {
                if (property.NameEquals(name) && property.Value.ValueKind == JsonValueKind.Array)
                {
                    return property.Value;
                }

                if (FindArray(property.Value, name) is { } nested)
                {
                    return nested;
                }
            }

            return null;
        }

        private static async Task<IReadOnlySet<long>> ArrowIdsAsync(Stream body)
        {
            using var buffer = new MemoryStream();
            await body.CopyToAsync(buffer);
            buffer.Position = 0;
            var ids = new HashSet<long>();
            using var reader = new ArrowStreamReader(buffer);
            while (await reader.ReadNextRecordBatchAsync() is { } batch)
            {
                using (batch)
                {
                    if (batch.Length == 0)
                    {
                        continue;   // an empty result carries no column data
                    }

                    var column = batch.Column("id");
                    for (int i = 0; i < batch.Length; i++)
                    {
                        ids.Add(column switch
                        {
                            Int64Array a => a.GetValue(i)!.Value,
                            Int32Array a => a.GetValue(i)!.Value,
                            StringArray a => long.Parse(a.GetString(i), System.Globalization.CultureInfo.InvariantCulture),
                            _ => throw new ShouldAssertException($"unexpected Arrow type {column.GetType().Name} for id")
                        });
                    }
                }
            }

            return ids;
        }
    }

    public class Fixture : IAsyncLifetime
    {
        /// <summary>Virtual filters, phase 5: the David case as an access profile instead of a consent row filter.</summary>
        protected virtual bool UseVirtualFilters => false;

        /// <summary>Virtual filters, phase 7: the same filter written as a sql definition (predicate with target).</summary>
        protected virtual bool UseSqlDefinition => false;

        /// <summary>Hook for variants: more tables and rows in the PostgreSQL data source (called after the base data was written).</summary>
        protected virtual void SeedExtraData(NpgsqlConnection connection) { }

        /// <summary>Hook for variants: more host settings (called after the base settings were applied).</summary>
        protected virtual void ConfigureHost(IWebHostBuilder builder) { }

        /// <summary>Hook for variants: the host before it starts (for example to serve on a real port).</summary>
        protected virtual void ConfigureFactory(WebApplicationFactory<Program> factory) { }

        /// <summary>Hook for variants: called once the host runs.</summary>
        protected virtual void FactoryStarted(WebApplicationFactory<Program> factory) { }

        /// <summary>The caller of <see cref="Client"/> (default: David). Variants that compare callers set it before a channel call; the tests of one class run one after the other.</summary>
        public string CallerSid { get; set; } = DavidSid;

        /// <summary>Group every caller of <see cref="Client"/> belongs to; roles never grant access, so consents that apply to all callers address this group.</summary>
        public const string ReadersGroupSid = "S-1-5-21-7001-1001";

        /// <summary>More test headers for <see cref="Client"/> (for example an application-only caller).</summary>
        public Dictionary<string, string> ExtraHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Hook for variants: more governance records (called after the base records were written).</summary>
        /// <summary>Query fields that must be served before the first request: every table the fixture registers.</summary>
        protected virtual IReadOnlyCollection<string> RequiredGraphQlFields => ["default_main_air1", "default_main_client", "default_main_crane"];

        protected virtual Task SeedExtraGovernanceAsync(IGovernanceRepository repo) => Task.CompletedTask;

        public const string DavidSid = "S-1-5-21-LWE-DAVID";

        private static readonly TableIdentifier Air1 = new("default", "main", "air1");
        private static readonly TableIdentifier ClientTable = new("default", "main", "client");
        private static readonly TableIdentifier Crane = new("default", "main", "crane");

        private readonly string _workDir = Path.Combine(Path.GetTempPath(), "autheris-parity-" + Guid.NewGuid().ToString("N"));
        private WebApplicationFactory<Program>? _factory;

        /// <summary>Errors the host logged with an exception (type, message, first Autheris frames), for failure messages.</summary>
        internal Issue341GraphQlInternalErrorTests.CapturingLoggerProvider Logs { get; } = new();

        /// <summary>Rows of the air1 table before any filter (see <see cref="SeedData"/>).</summary>
        public const int Air1RowCount = 13;

        public IReadOnlySet<long> ExpectedIds { get; private set; } = new HashSet<long>();

        public async Task InitializeAsync()
        {
            var queriesDir = Path.Combine(_workDir, "queries");
            Directory.CreateDirectory(queriesDir);
            var dbPath = SeedData();
            using (var extra = new NpgsqlConnection(dbPath))
            {
                extra.Open();
                SeedExtraData(extra);
            }

            ExpectedIds = ComputeExpected(dbPath);

            File.WriteAllText(Path.Combine(queriesDir, "air1_ids.sql"),
                "-- @name air1_ids\n-- @datasource default\n-- @summary air1 ids\n-- @method GET\n\nSELECT id FROM default.main.air1");

            _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
            {
                b.UseEnvironment("Development");
                b.ConfigureLogging(logging => logging.AddProvider(Logs));
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                // Every channel of the theory runs against the same subject: the cost buckets must not throttle the matrix.
                b.UseSetting("Gateway:RateLimiting:PostAuthSidRateLimit:TokenBucketCapacity", "100000");
                b.UseSetting("Gateway:RateLimiting:PostAuthSidRateLimit:TokensPerSecond", "10000");
                b.UseSetting("Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxTokensCapacity", "100000");
                b.UseSetting("Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxCostPerQuery", "10000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("run"));

                b.UseSetting("Gateway:DataSources:Connections:default:Provider", "PostgreSql");
                b.UseSetting("Gateway:DataSources:Connections:default:DefaultSchema", "main");
                b.UseSetting("Gateway:DataSources:Connections:default:ConnectionString", dbPath);

                b.UseSetting("Gateway:WebSql:Enabled", "true");
                b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "default");
                b.UseSetting("Gateway:DuckDbOlap:Enabled", "true");

                b.UseSetting("Gateway:SqlEndpoints:Enabled", "true");
                b.UseSetting("Gateway:SqlEndpoints:Directory", queriesDir);
                b.UseSetting("Gateway:SqlEndpoints:EnableHotReload", "false");
                b.UseSetting("Gateway:SqlEndpoints:AutoSyncFromDbt", "false");

                b.UseSetting("Gateway:Mcp:Enabled", "true");
                b.UseSetting("Gateway:Mcp:EndpointPath", "/mcp");
                ConfigureHost(b);
            });
            ConfigureFactory(_factory);

            await SeedGovernanceAsync();
            FactoryStarted(_factory);
            await TestSupport.GraphQlSchemaReadiness.AwaitCatalogSchemaAsync(
                _factory.Services, RequiredGraphQlFields, TestSupport.GraphQlSchemaReadiness.DefaultTimeout);
        }

        public Task DisposeAsync()
        {
            _factory?.Dispose();
            NpgsqlConnection.ClearAllPools();
            try { Directory.Delete(_workDir, true); } catch { /* best effort */ }
            return Task.CompletedTask;
        }

        public HttpClient Client()
        {
            var client = _factory!.CreateClient();
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", CallerSid);
            client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
            client.DefaultRequestHeaders.Add("X-Test-Group-Sids", ReadersGroupSid);
            foreach (var (name, value) in ExtraHeaders)
            {
                client.DefaultRequestHeaders.Add(name, value);
            }

            return client;
        }

        public async Task<JsonDocument> GraphQlAsync(string query)
        {
            var c = Client();
            c.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
            var r = await c.PostAsJsonAsync("/graphql", new { query });
            var body = await r.Content.ReadAsStringAsync();
            var doc = JsonDocument.Parse(body);
            if (r.StatusCode != HttpStatusCode.OK || doc.RootElement.TryGetProperty("errors", out _))
            {
                throw new ShouldAssertException($"HTTP {(int)r.StatusCode}: {body}");
            }

            return doc;
        }

        private static string SeedData() => PostgresDataSource.Create("parity", """
            CREATE TABLE crane (serial_number TEXT PRIMARY KEY, is_delivered INTEGER);
            CREATE TABLE client (client_id INTEGER PRIMARY KEY, crane_serial_number TEXT);
            CREATE TABLE air1 (id INTEGER PRIMARY KEY, client_id INTEGER, value REAL);
            INSERT INTO crane VALUES ('C1', 1), ('C2', 1), ('C3', NULL), ('C4', NULL), ('C5', NULL);
            INSERT INTO client VALUES (1, 'C1'), (2, 'C2'), (3, 'C3'), (4, 'C4'), (5, 'C5'), (6, 'NO-CRANE');
            INSERT INTO air1 VALUES
              (1, 1, 1.0), (2, 1, 1.5), (3, 2, 2.0), (4, 2, 2.5),
              (5, 3, 3.0), (6, 3, 3.5), (7, 4, 4.0), (8, 4, 4.5), (9, 5, 5.0), (10, 5, 5.5),
              (11, 6, 6.0), (12, 6, 6.5), (13, NULL, 7.0);
            """);

        private static HashSet<long> ComputeExpected(string path)
        {
            using var conn = new NpgsqlConnection(path);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
SELECT a.id FROM air1 a
WHERE EXISTS (SELECT 1 FROM client c JOIN crane k ON k.serial_number = c.crane_serial_number
              WHERE c.client_id = a.client_id AND k.is_delivered IS NULL)";
            var ids = new HashSet<long>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                ids.Add(Convert.ToInt64(reader.GetValue(0)));
            }

            return ids;
        }

        protected static async Task<TableMetadata> RegisterTableAsync(IGovernanceRepository repo, TableIdentifier id, params (string Name, string Type)[] columns)
        {
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table { Id = Guid.NewGuid(), DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", SourceName = "default" },
                Identifier = id,
                Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
            });
            return (await repo.GetTableMetadataAsync(id))!;
        }

        protected IServiceProvider Services => _factory!.Services;

        private async Task SeedGovernanceAsync()
        {
            using var scope = _factory!.Services.CreateScope();
            var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();

            async Task<TableMetadata> RegisterAsync(TableIdentifier id, string? primaryKey, params (string Name, string Type)[] columns)
            {
                await repo.UpsertTableMetadataAsync(new TableMetadata
                {
                    Table = new Table { Id = Guid.NewGuid(), DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", SourceName = "default" },
                    Identifier = id,
                    PrimaryKeyColumns = primaryKey is null ? System.Array.Empty<string>() : new[] { primaryKey },
                    ReplaceKeyDefinition = primaryKey is not null,
                    Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
                });
                return (await repo.GetTableMetadataAsync(id))!;
            }

            // air1 declares its primary key: the governed bulk keyset stream serves only keyed tables.
            var air1 = await RegisterAsync(Air1, "id", ("id", "integer"), ("client_id", "integer"), ("value", "real"));
            var client = await RegisterAsync(ClientTable, null, ("client_id", "integer"), ("crane_serial_number", "varchar"));
            await RegisterAsync(Crane, null, ("serial_number", "varchar"), ("is_delivered", "integer"));

            if (UseVirtualFilters)
            {
                await SeedVirtualFiltersAsync(repo, air1, client);
            }
            else
            {
                await SeedConsentRowFilterAsync(repo, air1, client);
            }

            await SeedExtraGovernanceAsync(repo);

            var relations = scope.ServiceProvider.GetRequiredService<ITableRelationRepository>();
            await relations.CreateRelationAsync(new TableRelation
            {
                ParentTableId = client.Table.Id,
                ParentTableIdentifier = ClientTable,
                ChildTableId = air1.Table.Id,
                ChildTableIdentifier = Air1,
                RelationName = "measurements",
                JoinKeysParent = ["client_id"],
                JoinKeysChild = ["client_id"],
                Cardinality = RelationCardinality.OneToMany
            });
        }

        /// <summary>
        /// Phase 5: unrestricted consents (two on air1: the second is the attempt to lift the filter) plus a profile that
        /// binds the David filter to every object with client_id; crane has no client_id and is uncovered (deny).
        /// </summary>
        private async Task SeedVirtualFiltersAsync(IGovernanceRepository repo, TableMetadata air1, TableMetadata client)
        {
            await repo.CreateConsentAsync(Consent(air1, Air1, []));
            await repo.CreateConsentAsync(Consent(air1, Air1, []));
            await repo.CreateConsentAsync(Consent(client, ClientTable, []));
            var crane = (await repo.GetTableMetadataAsync(Crane))!;
            await repo.CreateConsentAsync(Consent(crane, Crane, []));

            await SeedDavidVirtualFilterAsync("default.main.*", UncoveredPolicy.Deny, "default.*.*.client_id");
        }

        private async Task SeedConsentRowFilterAsync(IGovernanceRepository repo, TableMetadata air1, TableMetadata client)
        {
            await repo.CreateConsentAsync(Consent(air1, Air1, []));
            // The client table is readable without filter: it is the parent of the nested GraphQL query.
            await repo.CreateConsentAsync(Consent(client, ClientTable, []));

            await SeedDavidVirtualFilterAsync("default.main.air1", UncoveredPolicy.Skip, "default.main.air1.client_id");
        }

        private async Task SeedDavidVirtualFilterAsync(string scope, UncoveredPolicy uncovered, string targetPattern)
        {
            using var scopeContainer = _factory!.Services.CreateScope();
            var admin = scopeContainer.ServiceProvider.GetRequiredService<Autheris.Application.VirtualFilters.VirtualFilterAdministrationService>();
            // Access profiles are declarative grants: the seeding actor is Data Governance (decision D5).
            var actor = new Autheris.Application.VirtualFilters.VirtualFilterActor(new Sid("S-1-5-21-FILTER-ADMIN"), IsSync: UseSqlDefinition, IsDataGovernance: true);
            await admin.SaveFilterAsync(UseSqlDefinition
                ? new VirtualFilter
                {
                    Name = "nicht_ausgelieferte_krane",
                    Source = "default",
                    Sql = """
                        from main.client client
                        join main.crane crane on crane.serial_number = client.crane_serial_number
                        where crane.is_delivered is null and target.client_id = client.client_id
                        """
                }
                : new VirtualFilter
                {
                    Name = "nicht_ausgelieferte_krane",
                    Source = "default",
                    KeyColumns = ["client.client_id"],
                    Structured = new StructuredFilterDefinition
                    {
                        From = ClientTable,
                        FromAlias = "client",
                        Joins = [new FilterJoin(Crane, "crane", "crane.serial_number", "client.crane_serial_number")],
                        Where = [new FilterCondition("crane.is_delivered", FilterConditionOperator.IsNull)]
                    }
                }, actor);
            await admin.SaveProfileAsync(new VirtualFilterAccessProfile
            {
                Name = "david",
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(DavidSid),
                Scope = scope,
                Uncovered = uncovered,
                Bindings = [new FilterBinding { FilterName = "nicht_ausgelieferte_krane", TargetPattern = targetPattern }]
            }, actor);
        }

        protected static Consent Consent(TableMetadata meta, TableIdentifier id, IReadOnlyList<ConsentRowFilter> rowFilters, ConsentEffect effect = ConsentEffect.Allow) => ConsentWith(Guid.NewGuid(), meta, id, rowFilters, effect);

        private static Consent ConsentWith(Guid consentId, TableMetadata meta, TableIdentifier id, IReadOnlyList<ConsentRowFilter> rowFilters, ConsentEffect effect) => new()
        {
            Id = consentId,
            TableId = meta.Table.Id,
            TableIdentifier = id,
            Effect = effect,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(DavidSid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = meta.Columns.Select(c => new ConsentColumnRule { ColumnName = c.ColumnName, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
            RowFilters = rowFilters
        };
    }
}
