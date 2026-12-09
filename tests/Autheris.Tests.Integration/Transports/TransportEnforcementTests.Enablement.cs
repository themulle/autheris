namespace Autheris.Tests.Integration.Transports;

using System;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Microsoft.Extensions.DependencyInjection;

/// <summary>Issue #1640: a source that is not enabled (default data source or <c>DataSources:Allowlist</c>) is denied on every channel and hidden from every listing, whatever its profile allows.</summary>
public sealed partial class TransportEnforcementTests
{
    // S is listed through the reloadable source (not UseSetting) so a test can remove it again at run time
    private const string AllowlistSKey = "Gateway:DataSources:Allowlist:1";

    // ------------------------------------------------------------------------------------------------------ enablement (#1640)

    /// <summary>S allows every transport but is removed from <c>DataSources:Allowlist</c> (hot reload: a removal denies at once).</summary>
    private async Task<IDisposable> DisableSourceSAsync()
    {
        await EnsureSeededAsync();
        SourceSAllows("All");
        _config.Put(AllowlistSKey, string.Empty);
        return new Restore(() => _config.Put(AllowlistSKey, SourceS));
    }

    // A source that was never configured: the reference answer of every channel for a disabled source (#1628: a source removed from
    // DataSources:Allowlist at run time answers like an unknown one on every channel, so a client cannot tell it was ever configured).
    private const string UnknownSource = "src_x";

    private static string AsUnknown(string text) => text.Replace(SourceS, UnknownSource, StringComparison.Ordinal);

    /// <summary>The response contract of a denial that must not tell a disabled source from an unknown one: status, problem type, title and detail.</summary>
    private static async Task<string> DenialShapeAsync(HttpResponseMessage response)
    {
        var body = await BodyAsync(response);
        body.ShouldNotContain("row-one");
        using var doc = System.Text.Json.JsonDocument.Parse(body);
        // problem+json (REST, WebSQL) or the OData error object
        var root = doc.RootElement.TryGetProperty("error", out var odataError) && odataError.ValueKind == System.Text.Json.JsonValueKind.Object
            ? odataError
            : doc.RootElement;
        string Field(params string[] names) =>
            names.Select(n => root.TryGetProperty(n, out var value) ? value.ToString() : null).FirstOrDefault(static v => v is not null) ?? "";
        var shape = $"{(int)response.StatusCode}|{Field("type", "code")}|{Field("title")}|{AsUnknown(Field("detail", "message"))}";
        shape.ShouldNotBe($"{(int)response.StatusCode}|||", "a denial carries a code: " + body);
        return shape;
    }

    /// <summary>The disabled-source answer equals the unknown-source answer of the same channel, and both are a 403 denial.</summary>
    private static async Task AssertSameDenialAsUnknownAsync(HttpClient client, Func<string, HttpRequestMessage> request)
    {
        var disabled = await DenialShapeAsync(await client.SendAsync(request(SourceS)));
        var unknown = await DenialShapeAsync(await client.SendAsync(request(UnknownSource)));
        disabled.ShouldStartWith("403|", customMessage: disabled);
        disabled.ShouldBe(unknown);
    }

    private async Task<int> DenyAuditsAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<Autheris.Application.Common.Interfaces.IAuditLogRepository>();
        return (await repo.GetAuditLogEntriesAsync(5000)).Count(static e => string.Equals(e.Decision, "DENY", StringComparison.OrdinalIgnoreCase));
    }

    private static HttpRequestMessage RestData(string source) => new(HttpMethod.Get, $"/api/v1/data/{source}/main/s_items");

    /// <summary>The allowlist element is removed from the configuration source itself (no blank or replacement value): the next request is denied.</summary>
    [Fact]
    public async Task AllowlistKeyRemoved_DeniesImmediatelyAfterReload()
    {
        await EnsureSeededAsync();
        SourceSAllows("All");
        using var client = Client();
        (await client.GetAsync("/api/v1/data/src_s/main/s_items")).IsSuccessStatusCode.ShouldBeTrue();

        _config.Remove(AllowlistSKey);
        using var restore = new Restore(() => _config.Put(AllowlistSKey, SourceS));

        var connections = _connections.ToS;
        await AssertSameDenialAsUnknownAsync(client, RestData);
        _connections.ToS.ShouldBe(connections, "no connection to a source removed from the allowlist");
    }

    [Fact]
    public async Task DisabledSource_RestDataWebSqlGraphQlODataMcpTrino_SameDenialAsUnknown()
    {
        using var restore = await DisableSourceSAsync();
        using var client = Client();
        var before = await TakeAsync();
        var denyAuditsBefore = await DenyAuditsAsync();

        // the profile allows every transport; only enablement denies, exactly like a source that was never configured, with no row data
        await AssertSameDenialAsUnknownAsync(client, RestData);
        await AssertSameDenialAsUnknownAsync(client, source => WebSql($"SELECT id, name FROM {source}.main.s_items"));
        // #1772: OData answers the gate's denial of a disabled source like an unknown entity set (no existence oracle)
        await AssertSameDenialAsUnknownAsync(client, source => new HttpRequestMessage(HttpMethod.Get, $"/odata/v4/{source}/main/s_items"));

        var trino = await BodyAsync(await client.SendAsync(Trino("SELECT id, name FROM src_s.main.s_items")));
        var trinoUnknown = await BodyAsync(await client.SendAsync(Trino($"SELECT id, name FROM {UnknownSource}.main.s_items")));
        trino.ShouldNotContain("row-one");
        ErrorName(trino).ShouldNotBeEmpty(trino);
        ErrorName(trino).ShouldBe(ErrorName(trinoUnknown), trino);

        var graphQl = await GraphQlAsync(client, $"{{ {SField}(first: 5) {{ id name }} }}");
        graphQl.ToString().ShouldNotContain("row-one");

        using var http = Client();
        await using var mcp = await McpTestClient.ConnectAsync(http);
        var (isError, text) = await McpTestClient.CallAsync(mcp, "query_sql", new { sql = "SELECT id, name FROM src_s.main.s_items" });
        var (unknownIsError, unknownText) = await McpTestClient.CallAsync(mcp, "query_sql", new { sql = $"SELECT id, name FROM {UnknownSource}.main.s_items" });
        isError.ShouldBeTrue(text);
        unknownIsError.ShouldBeTrue(unknownText);
        AsUnknown(text).ShouldBe(unknownText);
        text.ShouldNotContain("row-one");

        _connections.ToS.ShouldBe(before.ConnectionsToS, "no connection to a disabled source");
        (await DenyAuditsAsync()).ShouldBeGreaterThan(denyAuditsBefore, "the denials are audited");

        // the response never says why: the sub-reason is audit-only (MCP answers the fixed unknown-source text, compared above)
        text.ShouldNotContain("SourceNotEnabled", Case.Insensitive);
        foreach (var body in new[] { trino, graphQl.ToString() })
        {
            body.ShouldNotContain("SourceNotEnabled", Case.Insensitive);
            body.ShouldNotContain("not enabled", Case.Insensitive);
        }
    }

    [Fact]
    public async Task DisabledSource_AbsentFromCatalogODataMetadataOpenApiGraphQlSchemaMcp()
    {
        using var restore = await DisableSourceSAsync();
        using var client = Client();
        client.DefaultRequestHeaders.Remove("X-Test-Roles");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin,Reader,GovernanceAdmin");

        (await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"))).ShouldNotContain("s_items");
        (await BodyAsync(await client.GetAsync("/odata/v4/$metadata"))).ShouldNotContain("s_items");
        (await BodyAsync(await client.GetAsync("/odata/v4/$openapi"))).ShouldNotContain("s_items");

        await using var mcp = await McpTestClient.ConnectAsync(client);
        var (_, list) = await McpTestClient.CallAsync(mcp, "search_catalog", new { });
        list.ShouldNotContain("s_items");

        // t_items stays listed: hiding is per source
        (await BodyAsync(await client.GetAsync("/odata/v4/$metadata"))).ShouldContain("t_items");
    }

    [Fact]
    public async Task DisabledSource_CdcOlapFederationCrossSource_Denied()
    {
        using var restore = await DisableSourceSAsync();
        using var client = Client();
        var before = await TakeAsync();

        var olap = await client.PostAsJsonAsync("/api/v1/olap/query", new { sql = "SELECT * FROM s_items", tableNames = new[] { "src_s.main.s_items" } });
        olap.StatusCode.ShouldBe(HttpStatusCode.Forbidden, await BodyAsync(olap));

        // federation and cross-source: one disabled source denies the whole statement, the enabled one is not read either
        var tBefore = _connections.ToT;
        await AssertForbiddenCodeAsync(await client.SendAsync(WebSql("SELECT s.id, t.name FROM src_s.main.s_items s JOIN src_t.main.t_items t ON s.id = t.id")));
        _connections.ToT.ShouldBe(tBefore);

        await AssertForbiddenCodeAsync(await client.GetAsync("/api/v1/catalog/datasets/src_s.main.s_items/sample-rows"));
        _connections.ToS.ShouldBe(before.ConnectionsToS);
    }

    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }
}
