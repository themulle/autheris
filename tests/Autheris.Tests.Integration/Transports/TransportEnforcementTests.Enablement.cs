namespace Autheris.Tests.Integration.Transports;

using System.Net;
using System.Net.Http.Json;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;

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

        await AssertForbiddenCodeAsync(await client.GetAsync("/api/v1/data/src_s/main/s_items"));
    }

    [Fact]
    public async Task DisabledSource_RestDataWebSqlGraphQlODataMcpTrino_SameDenialAsUnknown()
    {
        using var restore = await DisableSourceSAsync();
        using var client = Client();
        var before = await TakeAsync();

        // the profile allows every transport; only enablement denies, with the stable transport denial and no row data
        await AssertForbiddenCodeAsync(await client.GetAsync("/api/v1/data/src_s/main/s_items"));
        await AssertForbiddenCodeAsync(await client.SendAsync(WebSql("SELECT id, name FROM src_s.main.s_items")));
        await AssertForbiddenCodeAsync(await client.GetAsync("/odata/v4/src_s/main/s_items"));

        var trino = await BodyAsync(await client.SendAsync(Trino("SELECT id, name FROM src_s.main.s_items")));
        ErrorName(trino).ShouldBe("TRANSPORT_NOT_ALLOWED", trino);

        var graphQl = await GraphQlAsync(client, $"{{ {SField}(first: 5) {{ id name }} }}");
        graphQl.ToString().ShouldNotContain("row-one");

        using var http = Client();
        await using var mcp = await McpTestClient.ConnectAsync(http);
        var (isError, text) = await McpTestClient.CallAsync(mcp, "query_sql", new { sql = "SELECT id, name FROM src_s.main.s_items" });
        isError.ShouldBeTrue(text);
        text.ShouldContain("TRANSPORT_NOT_ALLOWED");
        text.ShouldNotContain("row-one");

        _connections.ToS.ShouldBe(before.ConnectionsToS, "no connection to a disabled source");
        (await DenialAuditsAsync()).ShouldBeGreaterThan(before.Audits);

        // the response never says why: the sub-reason is audit-only
        foreach (var body in new[] { trino, graphQl.ToString(), text })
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
