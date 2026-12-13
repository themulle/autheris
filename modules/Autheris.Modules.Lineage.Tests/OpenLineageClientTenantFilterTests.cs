namespace Autheris.Extensions.Tests;

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Extensions.Lineage;
using Autheris.Modules.Lineage.Domain;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class OpenLineageClientTenantFilterTests
{
    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.Created);
        }
    }

    private static (OpenLineageClient Client, CapturingHandler Handler) Create(params LineageNode[] nodes) => CreateWithDefault(nodes);

    private static (OpenLineageClient Client, CapturingHandler Handler) CreateWithDefault(params LineageNode[] nodes)
    {
        var handler = new CapturingHandler();
        var store = new InMemoryLineageGraphStore();
        store.UpdateGraph(nodes);
        var options = Options.Create(new LineageModuleOptions { OpenLineageEndpoint = "https://openlineage.internal/api/v1/lineage" });
        var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = new TenancyOptions { DefaultTenantId = defaultTenant } });
        return (new OpenLineageClient(new HttpClient(handler), store, options, NullLogger<OpenLineageClient>.Instance, gatewayOptions), handler);
    }

    private static LineageNode Node(string id, params string[] downstream)
        => new(id, id, LineageNodeType.Table, downstream);

    [Fact]
    public async Task Push_OtherTenantNodes_AreExcluded()
    {
        var (client, handler) = Create(Node("a.table"), Node("b.table"));

        (await client.PushLineageGraphAsync()).ShouldBeTrue();

        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("a.table");
        handler.Body.ShouldNotContain("b.table");
    }

    [Fact]
    public async Task Push_UntenantedNodes_ExcludedForNonLegacyTenant()
    {
        var (client, handler) = Create(Node("legacy.table"), Node("a.table"));

        await client.PushLineageGraphAsync();

        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("a.table");
        handler.Body.ShouldNotContain("legacy.table");
    }

    [Fact]
    public async Task Push_UntenantedNodes_IncludedForLegacyTenant()
    {
        var (client, handler) = CreateWithDefault(Node("legacy.table"), Node("b.table"));

        await client.PushLineageGraphAsync();

        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("legacy.table");
        handler.Body.ShouldNotContain("b.table");
    }

    [Fact]
    public async Task Push_UntenantedNodes_BelongToTheConfiguredDefaultTenantOnly()
    {
        var (client, handler) = CreateWithDefault(Node("legacy.table"), Node("b.table"));

        await client.PushLineageGraphAsync();
        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("legacy.table");
        handler.Body.ShouldNotContain("b.table");

        await client.PushLineageGraphAsync();
        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldNotContain("legacy.table");
    }

    [Fact]
    public async Task Push_UntenantedNodes_ExcludedForEveryTenantWithoutDefaultTenant()
    {
        var (client, handler) = Create(Node("legacy.table"), Node("a.table"));

        await client.PushLineageGraphAsync();
        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldNotContain("legacy.table");
    }

    [Fact]
    public async Task Push_DownstreamReferenceToOtherTenant_DoesNotMakeNodeAnInput()
    {
        var (client, handler) = Create(Node("a.table", "b.table"), Node("b.table"));

        await client.PushLineageGraphAsync();

        handler.Body.ShouldNotBeNull();
        handler.Body.ShouldContain("\"outputs\":[{");
        handler.Body.ShouldContain("\"inputs\":[]");
    }
}
