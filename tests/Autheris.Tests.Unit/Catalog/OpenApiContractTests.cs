namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.External;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Grants.Records;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Xunit;

[Trait("Category", "Security")]
public sealed class OpenApiContractTests
{
    private const string EmbeddedSpecName = "Autheris.Api.Contracts.autheris-external-v1.openapi.json";

    [Fact]
    public async Task Document_Matches_Mapped_Routes_And_Methods()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var endpoints = await harness.GetAllExternalV1RouteEndpointsAsync();

        var actualOperations = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var endpoint in endpoints)
        {
            var raw = endpoint.RoutePattern.RawText ?? string.Empty;
            var normalizedPath = NormalizeRouteTemplate(raw);
            var methods = endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? [];
            foreach (var method in methods)
            {
                actualOperations.Add($"{method.ToUpperInvariant()} {normalizedPath}");
            }
        }

        using var doc = LoadEmbeddedSpec();
        var documentedOperations = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paths = doc.RootElement.GetProperty("paths");
        foreach (var pathProp in paths.EnumerateObject())
        {
            foreach (var methodProp in pathProp.Value.EnumerateObject())
            {
                documentedOperations.Add($"{methodProp.Name.ToUpperInvariant()} {pathProp.Name}");
            }
        }

        Assert.Equal(
            documentedOperations.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList(),
            actualOperations.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList());
    }

    [Fact]
    public void Dto_Schemas_Match_Document()
    {
        using var doc = LoadEmbeddedSpec();
        var schemas = doc.RootElement.GetProperty("components").GetProperty("schemas");

        var dtoTypes = new[]
        {
            typeof(ExternalCatalogOwnerDto),
            typeof(ExternalCatalogOriginDto),
            typeof(ExternalCatalogCallerStateDto),
            typeof(ExternalCatalogColumnDto),
            typeof(ExternalCatalogObjectDto),
            typeof(ExternalCatalogPageDto),
            typeof(ExternalCatalogRelationTargetDto),
            typeof(ExternalCatalogRelationColumnPairDto),
            typeof(ExternalCatalogRelationDto),
            typeof(ExternalCatalogRelationsDto),
            typeof(ExternalCatalogRelationPageDto),
            typeof(ExternalCatalogSchemaFacetDto),
            typeof(ExternalCatalogDomainFacetDto),
            typeof(ExternalCatalogFacetsDto),
            typeof(ExternalCatalogChangeDto),
            typeof(ExternalCatalogChangesResponseDto),
            typeof(ConsentRequestDto),
            typeof(ConsentEventDto),
            typeof(ConsentGrantDto),
            typeof(Autheris.Api.Endpoints.Grants.GrantListItem),
            typeof(GrantProvisioningDto),
            typeof(CreateConsentRequestBody),
            typeof(CreateConsentRequestTarget),
            typeof(GranteeRefDto),
            typeof(SelfGrantRequestBody),
            typeof(ConsentDecisionBody),
            typeof(RevokeConsentGrantBody),
            typeof(GrantRecordVerifyRequest)
        };

        foreach (var dtoType in dtoTypes)
        {
            schemas.TryGetProperty(dtoType.Name, out var schemaElement)
                .Should().BeTrue($"OpenAPI components.schemas must define {dtoType.Name}");

            var docProperties = schemaElement.GetProperty("properties").EnumerateObject()
                .Select(p => p.Name)
                .OrderBy(x => x, StringComparer.Ordinal)
                .ToList();

            var dtoProperties = dtoType.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Select(p => JsonNamingPolicy.CamelCase.ConvertName(p.Name))
                .OrderBy(x => x, StringComparer.Ordinal)
                .ToList();

            Assert.Equal(dtoProperties, docProperties);
        }
    }

    /// <summary>Path prefixes whose list routes already use the common paging binder; later work packages extend this list.</summary>
    private static readonly string[] BinderPathPrefixes =
        ["/api/v1/catalog/", "/api/v1/consents/", "/api/v1/governance/containers/", "/api/v1/grants"];

    [Fact]
    public void Documented_Paging_Parameters_Match_Binder()
    {
        using var doc = LoadEmbeddedSpec();
        var retired = Autheris.Api.Endpoints.Paging.PageRequestBinder.LegacyNames
            .Concat(["since", "changedSince", "updatedSince"])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var expectedMax = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            ["/api/v1/catalog/objects"] = PagingLimits.Standard.Max,
            ["/api/v1/catalog/objects/{objectId}/relations"] = PagingLimits.Standard.Max,
            ["/api/v1/catalog/changes"] = PagingLimits.Feed.Max,
            ["/api/v1/consents/requests"] = PagingLimits.Standard.Max,
            ["/api/v1/consents/events"] = PagingLimits.Feed.Max,
            ["/api/v1/governance/containers/{kind}/{id}/grants"] = PagingLimits.Standard.Max,
            ["/api/v1/grants"] = PagingLimits.Standard.Max,
        };

        var checkedOperations = 0;
        foreach (var path in doc.RootElement.GetProperty("paths").EnumerateObject()
                     .Where(p => BinderPathPrefixes.Any(prefix => p.Name.StartsWith(prefix, StringComparison.Ordinal))))
        {
            foreach (var operation in path.Value.EnumerateObject())
            {
                if (!operation.Value.TryGetProperty("parameters", out var parameters))
                {
                    continue;
                }

                checkedOperations++;
                var queryNames = parameters.EnumerateArray()
                    .Where(p => p.GetProperty("in").GetString() == "query")
                    .Select(p => p.GetProperty("name").GetString()!)
                    .ToList();

                queryNames.Where(retired.Contains).Should().BeEmpty($"{operation.Name} {path.Name} must not document a retired paging name");

                if (operation.Name == "get" && expectedMax.TryGetValue(path.Name, out var max))
                {
                    var limit = parameters.EnumerateArray().Single(p => p.GetProperty("name").GetString() == "limit");
                    limit.GetProperty("schema").GetProperty("maximum").GetInt32().Should().Be(max, path.Name);
                    limit.GetProperty("schema").GetProperty("minimum").GetInt32().Should().Be(1, path.Name);
                }
            }
        }

        checkedOperations.Should().BeGreaterThan(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OpenApi_CallerState_RowScopeDescription_IsNullableAndBounded()
    {
        using var doc = LoadEmbeddedSpec();
        var field = doc.RootElement.GetProperty("components").GetProperty("schemas")
            .GetProperty("ExternalCatalogCallerStateDto").GetProperty("properties").GetProperty("rowScopeDescription");

        Assert.Equal("string", field.GetProperty("type").GetString());
        Assert.True(field.GetProperty("nullable").GetBoolean());
        Assert.Equal(Autheris.Domain.Options.GovernanceTextOptions.ConsentDescriptionCeiling, field.GetProperty("maxLength").GetInt32());
        Assert.Contains("not instructions", field.GetProperty("description").GetString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExternalOpenApiEndpoint_ServesEmbeddedDocument_WithETagAnd304()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var caller = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync");

        var first = await harness.GetExternalOpenApiSpecAsync(caller);
        first.StatusCode.Should().Be(StatusCodes.Status200OK);
        var etag = first.Headers.ETag.ToString();
        Assert.StartsWith("\"", etag);
        Assert.EndsWith("\"", etag);

        var json = first.ReadJson();
        json.GetProperty("openapi").GetString().Should().Be("3.0.3");
        Assert.True(json.GetProperty("paths").EnumerateObject().Any());

        var cached = await harness.GetExternalOpenApiSpecAsync(caller, ifNoneMatch: etag);
        cached.StatusCode.Should().Be(StatusCodes.Status304NotModified);

        var unauth = await harness.GetExternalOpenApiSpecAsync(new System.Security.Claims.ClaimsPrincipal());
        unauth.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    private static JsonDocument LoadEmbeddedSpec()
    {
        var assembly = typeof(ExternalCatalogApiEndpoints).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedSpecName)
            ?? throw new InvalidOperationException($"Missing embedded OpenAPI resource '{EmbeddedSpecName}'.");
        using var reader = new StreamReader(stream);
        return JsonDocument.Parse(reader.ReadToEnd());
    }

    private static string NormalizeRouteTemplate(string raw)
    {
        var withLeadingSlash = raw.StartsWith('/') ? raw : "/" + raw;
        return Regex.Replace(withLeadingSlash, @"\{([^}:]+):[^}]+\}", "{$1}");
    }
}
