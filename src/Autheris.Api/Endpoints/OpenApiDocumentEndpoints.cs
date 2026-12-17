namespace Autheris.Api.Endpoints;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Caching;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Application.OData.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;

/// <summary>
/// The single OpenAPI entry point: <c>GET /api/v1/openapi</c> lists the documents, <c>GET /api/v1/openapi/admin.json</c>
/// serves the generated admin document. Restricted to canonical cluster administrators.
/// </summary>
public static class OpenApiDocumentEndpoints
{
    private const string AdminDocumentFile = "admin.json";
    private const string ExternalDocumentUrl = "/api/v1/openapi/external.json";
    private const string AdminDocumentUrl = "/api/v1/openapi/" + AdminDocumentFile;

    public static IEndpointRouteBuilder MapOpenApiDocumentEndpoints(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.MapGet("/api/v1/openapi/{document?}", HandleAsync)
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithName("GetOpenApiDocument")
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        return app;
    }

    internal static async Task<IResult> HandleAsync(
        string? document,
        HttpContext context,
        IOptionsMonitor<GatewayOptions> liveOptions,
        IDynamicOpenApiGenerator generator,
        [Microsoft.AspNetCore.Mvc.FromServices] AdminOpenApiDocumentCache adminCache,
        CancellationToken ct = default)
    {
        // Authorization first: a non-admin learns nothing about which document names exist.
        if (!Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User))
        {
            return context.User?.Identity?.IsAuthenticated == true ? ApiProblems.Forbidden(httpContext: context) : Results.Challenge();
        }

        if (string.IsNullOrEmpty(document))
        {
            var origin = $"{context.Request.Scheme}://{context.Request.Host}";
            var index = await BuildIndexAsync(liveOptions.CurrentValue, generator, origin, ct).ConfigureAwait(false);
            return ConditionalGet.Respond(
                context,
                System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(index, IndexJson),
                "application/json;charset=utf-8");
        }

        if (!string.Equals(document, AdminDocumentFile, StringComparison.Ordinal))
        {
            return ApiProblems.Problem(StatusCodes.Status404NotFound, "RESOURCE_NOT_FOUND", "The requested document was not found.", context);
        }

        var provider = context.RequestServices.GetKeyedService<IOpenApiDocumentProvider>(AdminOpenApiScope.DocumentName);
        if (provider is null)
        {
            return ApiProblems.Problem(StatusCodes.Status404NotFound, "RESOURCE_NOT_FOUND", "The requested document was not found.", context);
        }

        var bytes = await adminCache.GetAsync(provider, ct).ConfigureAwait(false);
        return ConditionalGet.Respond(context, bytes, "application/json;charset=utf-8");
    }

    private static readonly System.Text.Json.JsonSerializerOptions IndexJson =
        new(System.Text.Json.JsonSerializerDefaults.Web);

    private static async Task<OpenApiIndexDocument> BuildIndexAsync(
        GatewayOptions options, IDynamicOpenApiGenerator generator, string origin, CancellationToken ct)
    {
        var fixedEntries = new[]
        {
            new OpenApiApiEntry("External Catalog and Consent API", ExternalDocumentUrl),
            new OpenApiApiEntry("Admin and Governance API", AdminDocumentUrl),
        };

        if (!options.OData.Enabled)
        {
            return new OpenApiIndexDocument(0, 0, [], fixedEntries);
        }

        // The generator appends the configured OData server prefix itself, so it only gets the origin.
        var odata = await generator.GetIndexDocumentAsync(origin, ct).ConfigureAwait(false);
        var apis = new System.Collections.Generic.List<OpenApiApiEntry>(odata.Apis.Count + fixedEntries.Length);
        apis.AddRange(odata.Apis);
        apis.AddRange(fixedEntries);
        return odata with { Apis = apis };
    }
}

/// <summary>Builds the admin document once per host lifetime (routes are static after startup), so repeated calls cannot be a CPU DoS.</summary>
public sealed class AdminOpenApiDocumentCache : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private byte[]? _bytes;

    public void Dispose() => _gate.Dispose();

    internal async Task<byte[]> GetAsync(IOpenApiDocumentProvider provider, CancellationToken ct)
    {
        if (_bytes is { } cached)
        {
            return cached;
        }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_bytes is null)
            {
                var doc = await provider.GetOpenApiDocumentAsync(ct).ConfigureAwait(false);
                using var stream = new System.IO.MemoryStream();
                using (var writer = new System.IO.StreamWriter(stream, new System.Text.UTF8Encoding(false), leaveOpen: true))
                {
                    var jsonWriter = new OpenApiJsonWriter(writer);
                    doc.SerializeAsV31(jsonWriter);
                }

                _bytes = stream.ToArray();
            }

            return _bytes;
        }
        finally
        {
            _gate.Release();
        }
    }
}
