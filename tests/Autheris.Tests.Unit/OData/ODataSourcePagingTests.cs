namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.OData;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using static ODataExtensionTestSupport;

/// <summary>OData over the real execution service and an HTTP source: the next links lead through all rows, whatever keys the table declares.</summary>
public sealed class ODataSourcePagingTests
{
    private static readonly TableIdentifier Items = new("crm", "api", "items");

    private static TableMetadata Table() => new()
    {
        Identifier = Items,
        Table = new Table
        {
            SourceName = "crm", SchemaName = "api", TableName = "items", DataSourceType = DataSourceType.HttpDeclarative, IsActive = true,
            HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://api.example.com", PathTemplate = "/v1/items", JsonRootPath = "items" }
        },
        PrimaryKeyColumns = ["id"],
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "name", DataType = "varchar" }]
    };

    private static ODataHandler HandlerOver(int rows, GatewayOptions options)
    {
        var body = "{\"items\":[" + string.Join(',', Enumerable.Range(1, rows).Select(static i => $"{{\"id\":{i},\"name\":\"n{i}\"}}")) + "]}";
        var table = Table();
        var service = new GatewayExecutionService(
            new InMemoryTableMetadataRepository(table), new InMemoryConsentRepository(), new InMemoryAuditLogRepository(), StubConsentResolutionService.AllowUnconstrained(),
            new InMemoryConsentCacheService(), StubColumnMaskingProvider.Null, Options.Create(options),
            dataSourceExecutors: [new DeclarativeHttpDataSourceExecutor(new Upstream(body), NullLogger<DeclarativeHttpDataSourceExecutor>.Instance, environment: new TestHostEnvironment("Development"))],
            auditWriter: new InMemoryAuditWriter(), transportGate: AllowAllTransportGate.Instance, accessDecisionPoint: new FakeAccessDecisionPoint(static _ => Clear(Items)));
        return Handler(new StubGatewayExecutionService { OnExecutePage = service.ExecuteTablePageAsync }, [table], Encoder());
    }

    [Theory]
    [InlineData(5, 2, 5000, 3)]
    [InlineData(4, 2, 5000, 2)]
    // The limit of a response: the page that reaches it has a next link, and a larger $top is cut to it.
    [InlineData(250, 100, 100, 3)]
    [InlineData(250, 200, 100, 3)]
    public async Task NextLink_LeadsThroughAllRows(int rows, int top, int maxResponseRows, int pages)
    {
        var handler = HandlerOver(rows, new GatewayOptions { GraphQL = new GraphQLOptions { MaxResponseRows = maxResponseRows } });
        var caller = PipelinePrincipals.MarkComplete(Caller());
        var ids = new List<object?>();
        var read = 0;
        int? skip = null;
        string? token = null;
        string? link;
        do
        {
            var page = await handler.ExecuteEntitySetQueryAsync(
                caller, Root, Items, top: top, skip: skip, select: null, includeCount: false, headers: null, orderBy: null, filter: null,
                token is null ? ODataQueryExtensions.None : new ODataQueryExtensions(SkipToken: token));
            page.StatusCode.ShouldBe(200, page.ErrorMessage);
            ids.AddRange(((IEnumerable<IReadOnlyDictionary<string, object?>>)Payload(page)["value"]!).Select(static r => r["id"]));
            link = NextLink(page);
            token = SkipTokenOf(link);
            skip = link is null ? null : int.Parse(System.Web.HttpUtility.ParseQueryString(new Uri(link).Query)["$skip"] ?? "0", System.Globalization.CultureInfo.InvariantCulture);
            read++;
        }
        while (link is not null && read < 10);

        read.ShouldBe(pages);
        ids.Select(static id => Convert.ToInt32(id, System.Globalization.CultureInfo.InvariantCulture)).ShouldBe(Enumerable.Range(1, rows));
    }

    private sealed class Upstream(string body) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new Answer(body));

        private sealed class Answer(string body) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
