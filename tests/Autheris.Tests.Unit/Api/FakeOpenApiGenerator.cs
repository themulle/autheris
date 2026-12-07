namespace Autheris.Tests.Unit.Api;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.OData.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

internal sealed class FakeOpenApiGenerator : IDynamicOpenApiGenerator
{
    public Task<string> GenerateOpenApiJsonAsync(string? domainScope = null, bool modular = false, CancellationToken ct = default) => Task.FromResult("{}");
    public Task<string> GenerateOpenApiYamlAsync(string? domainScope = null, bool modular = false, CancellationToken ct = default) => Task.FromResult(string.Empty);
    public Task<string?> GenerateEntitySchemaJsonAsync(TableIdentifier tableId, CancellationToken ct = default) => Task.FromResult<string?>(null);
    public Task<OpenApiIndexDocument> GetIndexDocumentAsync(string? baseUrl = null, CancellationToken ct = default) =>
        Task.FromResult(new OpenApiIndexDocument(1, 1, [], [new OpenApiApiEntry("All Domains (Monolithic)", "https://h/odata/v4/$openapi")]));
}
