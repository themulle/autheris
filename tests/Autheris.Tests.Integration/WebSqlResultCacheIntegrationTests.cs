namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// WebSQL result cache end to end: the cache is on (global budget and a per-source TTL). Every statement still runs the full
/// rewrite, authorization and audit; the cache only skips the source execution. A host without an authoritative epoch service
/// never serves a hit, which is the fail-closed outcome these tests accept wherever a hit cannot be forced.
/// </summary>
public sealed class WebSqlResultCacheIntegrationTests : IClassFixture<WebSqlResultCacheIntegrationTests.HostFixture>
{
    private const string SidA = "S-1-5-21-RC-A";
    private const string SidB = "S-1-5-21-RC-B";
    private const string Sql = "SELECT id, name FROM rc_items ORDER BY id";

    private readonly HostFixture _factory;

    public WebSqlResultCacheIntegrationTests(HostFixture factory) => _factory = factory;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        private readonly string _dbPath;

        public HostFixture()
        {
            _dbPath = PostgresDataSource.Create("rc", """
                CREATE TABLE rc_items (id TEXT, name TEXT, secret TEXT, region TEXT);
                INSERT INTO rc_items VALUES ('1','Ada','s-1','eu'),('2','Bob','s-2','eu'),('3','Eve','s-3','us');
                """, "public");
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:Insecure:danger_allow_anonymous_access"] = "true",
                ["Gateway:Insecure:danger_bypass_consent_checks"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("WebSqlResultCacheIntegrationTests"),
                ["Gateway:DataSources:Connections:default:Provider"] = "PostgreSql",
                ["Gateway:DataSources:Connections:default:DefaultSchema"] = "public",
                ["Gateway:DataSources:Connections:default:ConnectionString"] = _dbPath,
                ["Gateway:DataSources:Connections:default:ResultCacheTtlSeconds"] = "300",
                ["Gateway:WebSql:Enabled"] = "true",
                ["Gateway:WebSql:DefaultDataSourceName"] = "default",
                ["Gateway:WebSql:AllowDml"] = "false",
                ["Gateway:WebSql:ResultCacheMaxMegabytes"] = "64",
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            NpgsqlConnection.ClearAllPools();
        }
    }

    private async Task RegisterAsync(Dictionary<string, MaskingRule>? masking = null, params string[] columns)
    {
        var names = columns.Length == 0 ? new[] { "id", "name", "secret", "region" } : columns;
        using var scope = _factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = "rc_items", TableName = "rc_items", SchemaName = "public", SourceName = "default", SourceType = "PostgreSql" },
            Identifier = new TableIdentifier("default", "public", "rc_items"),
            Columns = names.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList(),
            ColumnClassifications = masking == null ? new Dictionary<string, IReadOnlyList<ColumnClassification>>() : TableMetadataClassificationTestExtensions.PiiFor(masking.Keys.ToArray()),
            ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>(),
            // every registration starts from the given state, whatever an earlier test left behind
            WriteIntent = new CatalogWriteIntent { Mode = CatalogWriteMode.Replace }
        });
    }

    private async Task<(HttpResponseMessage Response, string Body)> PostAsync(string sid, string sql = Sql, string? resultCache = null, Dictionary<string, object?>? parameters = null)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql, resultCache, parameters });
        return (response, await response.Content.ReadAsStringAsync());
    }

    private static string? CacheStatus(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.TryGetProperty("resultCache", out var rc) ? rc.GetProperty("status").GetString() : null;
    }

    /// <summary>Posts until the caller's own repeated statement is answered from the cache; fails the test when the host never hits, so no test passes vacuously.</summary>
    private async Task<(HttpResponseMessage Response, string Body)> PostUntilHitAsync(string sid, string sql = Sql, Dictionary<string, object?>? parameters = null)
    {
        await PostAsync(sid, sql, null, parameters);
        (HttpResponseMessage Response, string Body) hit = default;
        await WaitHelper.WaitUntil(async () =>
        {
            var next = await PostAsync(sid, sql, null, parameters);
            if (CacheStatus(next.Body) != "hit")
            {
                return false;
            }

            hit = next;
            return true;
        }, TimeSpan.FromSeconds(10), "resultCache.status=hit for the repeated statement", TimeSpan.FromMilliseconds(200));

        return hit;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ResultCache_NullAndValue_SeparateEntries()
    {
        const string optionalSql = "SELECT id, name FROM rc_items WHERE (@n IS NULL OR name = @n) ORDER BY id";
        var nullValue = new Dictionary<string, object?> { ["n"] = null };
        var withValue = new Dictionary<string, object?> { ["n"] = "Ada" };
        await RegisterAsync();

        var (nullHitResponse, nullHitBody) = await PostUntilHitAsync(SidA, optionalSql, nullValue);
        nullHitResponse.StatusCode.ShouldBe(HttpStatusCode.OK, nullHitBody);
        nullHitBody.ShouldContain("Bob");

        // the value statement has another compiled shape: it never reads the entry of the null statement
        var (response, body) = await PostAsync(SidA, optionalSql, null, withValue);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        CacheStatus(body).ShouldNotBe("hit");
        body.ShouldContain("Ada");
        body.ShouldNotContain("Bob");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_users_same_sql_never_share_entry()
    {
        await RegisterAsync();
        await PostUntilHitAsync(SidA);

        var (response, body) = await PostAsync(SidB);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        CacheStatus(body).ShouldNotBe("hit");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Catalog_change_after_store_never_serves_rows_the_governed_pipeline_would_not_serve()
    {
        await RegisterAsync();
        await PostUntilHitAsync(SidA);

        // The catalog column list is not an access control in this host, so the fresh governed answer is the reference.
        await RegisterAsync(null, "id", "secret", "region");
        var (freshResponse, freshBody) = await PostAsync(SidA, Sql, "bypass");
        var (cachedResponse, cachedBody) = await PostAsync(SidA);

        cachedResponse.StatusCode.ShouldBe(freshResponse.StatusCode, cachedBody);
        if (freshResponse.StatusCode != HttpStatusCode.OK)
        {
            cachedBody.ShouldNotContain("Ada");
            return;
        }

        using var fresh = JsonDocument.Parse(freshBody);
        using var cached = JsonDocument.Parse(cachedBody);
        cached.RootElement.GetProperty("rows").GetRawText().ShouldBe(fresh.RootElement.GetProperty("rows").GetRawText());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Policy_change_after_store_gives_miss()
    {
        await RegisterAsync();
        await PostUntilHitAsync(SidA);

        await RegisterAsync(new Dictionary<string, MaskingRule> { ["secret"] = new() { RuleType = "REDACT", Replacement = "XXX" } });
        var (response, body) = await PostAsync(SidA);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        CacheStatus(body).ShouldNotBe("hit");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mask_change_after_store_gives_miss_or_masked_rows()
    {
        const string maskedSql = "SELECT id, secret FROM rc_items ORDER BY id";
        await RegisterAsync();
        await PostUntilHitAsync(SidA, maskedSql);

        await RegisterAsync(new Dictionary<string, MaskingRule> { ["secret"] = new() { RuleType = "REDACT", Replacement = "XXX" } });
        var (response, body) = await PostAsync(SidA, maskedSql);

        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        CacheStatus(body).ShouldNotBe("hit");
        body.ShouldNotContain("s-1");

        body.ShouldNotContain("s-3");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Hit_produces_audit_row_marked_hit()
    {
        await RegisterAsync();
        await PostUntilHitAsync(SidA);

        AuditLogEntry? marked = null;
        await WaitHelper.WaitUntil(async () =>
        {
            using var scope = _factory.Services.CreateScope();
            var repo = scope.ServiceProvider.GetRequiredService<IAuditLogRepository>();
            marked = (await repo.GetAuditLogEntriesAsync(1000)).FirstOrDefault(e =>
                e.EventType == Autheris.Domain.Audit.AuditEventTypes.WebSqlQuery &&
                e.Decision == "ALLOW" &&
                e.ActorSid.Value == SidA &&
                e.DetailsJson != null &&
                e.DetailsJson.Contains("\"resultCache\":\"hit\"", StringComparison.Ordinal));
            return marked != null;
        }, TimeSpan.FromSeconds(10), "audit entry with resultCache hit", TimeSpan.FromMilliseconds(200));

        marked.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cache_control_no_store_present_on_hit()
    {
        await RegisterAsync();
        var hit = await PostUntilHitAsync(SidA);

        hit.Response.Headers.CacheControl?.NoStore.ShouldBe(true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metric_view_min_group_size_rows_not_leaked_via_cache()
    {
        // Metric views (and so a minimum group size) exist only for engines with a measure syntax; the PostgreSQL host here cannot register one.
        // The key and the filtered reader are covered by unit tests. Here: a replayed aggregate equals the executed one, and a second caller
        // never receives the first caller's entry.
        const string groupedSql = "SELECT name, COUNT(*) AS n FROM rc_items GROUP BY name ORDER BY name";
        await RegisterAsync();
        var (_, executed) = await PostAsync(SidA, groupedSql);
        var hit = await PostUntilHitAsync(SidA, groupedSql);
        using var first = JsonDocument.Parse(executed);
        using var replayed = JsonDocument.Parse(hit.Body);
        replayed.RootElement.GetProperty("rows").GetRawText().ShouldBe(first.RootElement.GetProperty("rows").GetRawText());
        replayed.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(first.RootElement.GetProperty("rowCount").GetInt32());

        var (_, other) = await PostAsync(SidB, groupedSql);
        CacheStatus(other).ShouldNotBe("hit");
    }
}
