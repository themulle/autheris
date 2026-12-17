namespace Autheris.Tests.Unit.GraphQL;

using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.TestSupport;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>GraphQL <c>containers</c> / <c>container</c> queries: same service as REST and MCP; a missing container answers null.</summary>
[Trait("Category", "Security")]
public sealed class ContainerQueryTests : IDisposable
{
    private const string UserSid = "S-1-5-21-1001";

    private readonly FakeContainerDomainRepository _domains = new();
    private readonly GovernanceEpochProvider _epochs;
    private readonly ContainerVisibilitySnapshotProvider _provider;
    private readonly ContainerCatalogService _service;

    public ContainerQueryTests()
    {
        _epochs = new GovernanceEpochProvider(_domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        _provider = new ContainerVisibilitySnapshotProvider(
            _domains, new FakeCatalogGrantRepository(), new Autheris.Tests.Unit.Governance.FakeConsentRepository(), new FakeGovernanceCapabilities(), _epochs);
        _service = new ContainerCatalogService(_provider, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Common.Interfaces.IConsentApprovalRepository>(), maxPageSize: 2);
    }

    public void Dispose()
    {
        _provider.Dispose();
        _epochs.Dispose();
    }

    private static IHttpContextAccessor Accessor() =>
        new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = Wp0.User(UserSid) } };

    [Fact]
    public async Task Containers_lists_tiles_capped_by_the_service_page_size()
    {
        for (var i = 0; i < 4; i++)
        {
            _domains.Add($"d{i}", CatalogVisibilityMode.Open);
        }

        var tiles = await new Query().GetContainersAsync(limit: 100, containerCatalog: _service, httpContextAccessor: Accessor());

        tiles.Count.ShouldBe(2);
        tiles.ShouldAllBe(t => t.AccessState == "OPEN");
    }

    [Fact]
    public async Task Missing_container_and_unknown_kind_return_null()
    {
        var existing = _domains.Add("existing", CatalogVisibilityMode.Open);

        var missing = await new Query().GetContainerAsync("domain", Guid.NewGuid(), _service, Accessor());
        var badKind = await new Query().GetContainerAsync("nonsense", existing.Id, _service, Accessor());

        missing.ShouldBeNull();
        badKind.ShouldBeNull();
    }

    [Fact]
    public async Task Unauthenticated_caller_is_rejected()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };

        await Should.ThrowAsync<GraphQLException>(async () =>
            await new Query().GetContainersAsync(containerCatalog: _service, httpContextAccessor: accessor));
    }
}
