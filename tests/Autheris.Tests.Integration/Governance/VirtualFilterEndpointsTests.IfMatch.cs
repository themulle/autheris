namespace Autheris.Tests.Integration.Governance;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

public sealed partial class VirtualFilterEndpointsTests
{
    private const string FilterName = "nicht_ausgelieferte_krane";
    private const string StaleTag = "\"0000000000000000000000000000000000000000000000000000000000000000\"";

    private async Task<string> SeedFilterAsync(string? evaluationMode = null, int? keySetMaxKeys = null)
    {
        var put = Context(Tenant, DavidFilterBody(evaluationMode: evaluationMode, keySetMaxKeys: keySetMaxKeys), "FilterAdmin");
        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, put, _service), put)).ShouldBe(StatusCodes.Status200OK);
        return put.Response.Headers.ETag.ToString();
    }

    private async Task<string> SeedProfileAsync()
    {
        await SeedFilterAsync();
        var put = Context(Tenant, DavidProfileBody(), "GovernanceAdmin");
        (await StatusAsync(await VirtualFilterEndpoints.PutProfileAsync("david", put, _service), put)).ShouldBe(StatusCodes.Status200OK);
        return put.Response.Headers.ETag.ToString();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stale_if_match_returns_412_without_change()
    {
        var etag = await SeedFilterAsync();
        etag.ShouldNotBeEmpty();
        var before = (await _repository.LoadSnapshotAsync()).Filters.Single();

        var stale = Context(Tenant, DavidFilterBody(evaluationMode: "KEY_SET", keySetMaxKeys: 250), "FilterAdmin");
        stale.Request.Headers.Remove("If-None-Match");
        stale.Request.Headers.IfMatch = StaleTag;

        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, stale, _service), stale)).ShouldBe(StatusCodes.Status412PreconditionFailed);
        stale.Response.Headers.ETag.ToString().ShouldBeEmpty();
        var after = await _repository.LoadSnapshotAsync();
        after.Filters.Single().ComputeDefinitionHash().ShouldBe(before.ComputeDefinitionHash());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Matching_if_match_updates_and_returns_the_new_etag()
    {
        var etag = await SeedFilterAsync();

        var put = Context(Tenant, DavidFilterBody(evaluationMode: "KEY_SET", keySetMaxKeys: 250), "FilterAdmin");
        put.Request.Headers.Remove("If-None-Match");
        put.Request.Headers.IfMatch = etag;

        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, put, _service), put)).ShouldBe(StatusCodes.Status200OK);
        put.Response.Headers.ETag.ToString().ShouldNotBe(etag);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Concurrent_writer_between_get_and_put_returns_412()
    {
        var etagOfFirstRead = await SeedFilterAsync();
        var concurrent = Context(Tenant, DavidFilterBody(evaluationMode: "KEY_SET", keySetMaxKeys: 100), "FilterAdmin");
        concurrent.Request.Headers.Remove("If-None-Match");
        concurrent.Request.Headers.IfMatch = etagOfFirstRead;
        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, concurrent, _service), concurrent)).ShouldBe(StatusCodes.Status200OK);

        var late = Context(Tenant, DavidFilterBody(evaluationMode: "KEY_SET", keySetMaxKeys: 250), "FilterAdmin");
        late.Request.Headers.Remove("If-None-Match");
        late.Request.Headers.IfMatch = etagOfFirstRead;

        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, late, _service), late)).ShouldBe(StatusCodes.Status412PreconditionFailed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unauthorized_put_with_stale_if_match_returns_403()
    {
        await SeedFilterAsync();
        var unauthorized = Context(Tenant, DavidFilterBody(), "Consumer");
        unauthorized.Request.Headers.Remove("If-None-Match");
        unauthorized.Request.Headers.IfMatch = StaleTag;

        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, unauthorized, _service), unauthorized)).ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Star_if_match_on_a_missing_filter_returns_412_and_creates_nothing()
    {
        var put = Context(Tenant, DavidFilterBody(), "FilterAdmin");
        put.Request.Headers.Remove("If-None-Match");
        put.Request.Headers.IfMatch = "*";

        (await StatusAsync(await VirtualFilterEndpoints.PutFilterAsync(FilterName, put, _service), put)).ShouldBe(StatusCodes.Status412PreconditionFailed);
        (await _repository.LoadSnapshotAsync()).Filters.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Stale_if_match_on_a_profile_returns_412_without_change()
    {
        var etag = await SeedProfileAsync();
        etag.ShouldNotBeEmpty();
        var before = (await _repository.LoadSnapshotAsync()).Profiles.Single();

        var stale = Context(Tenant, DavidProfileBody(), "GovernanceAdmin");
        stale.Request.Headers.Remove("If-None-Match");
        stale.Request.Headers.IfMatch = StaleTag;

        (await StatusAsync(await VirtualFilterEndpoints.PutProfileAsync("david", stale, _service), stale)).ShouldBe(StatusCodes.Status412PreconditionFailed);
        (await _repository.LoadSnapshotAsync()).Profiles.Single().ComputeDefinitionHash().ShouldBe(before.ComputeDefinitionHash());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Matching_if_match_on_a_profile_returns_the_new_etag()
    {
        var etag = await SeedProfileAsync();

        var put = Context(Tenant, DavidProfileBody(), "GovernanceAdmin");
        put.Request.Headers.Remove("If-None-Match");
        put.Request.Headers.IfMatch = etag;

        (await StatusAsync(await VirtualFilterEndpoints.PutProfileAsync("david", put, _service), put)).ShouldBe(StatusCodes.Status200OK);
        put.Response.Headers.ETag.ToString().ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unauthorized_profile_put_with_stale_if_match_returns_403()
    {
        await SeedProfileAsync();
        var unauthorized = Context(Tenant, DavidProfileBody(), "FilterAdmin");
        unauthorized.Request.Headers.Remove("If-None-Match");
        unauthorized.Request.Headers.IfMatch = StaleTag;

        (await StatusAsync(await VirtualFilterEndpoints.PutProfileAsync("david", unauthorized, _service), unauthorized)).ShouldBe(StatusCodes.Status403Forbidden);
    }
}
