namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Functions;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Functions;

public static partial class WebSqlEndpoints
{
    private const int MaxFunctionsQueryLength = 2048;

    private static readonly JsonSerializerOptions FunctionsJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>One listed function (camelCase wire shape of <c>GET /api/v1/sql/functions</c>).</summary>
    internal sealed record WebSqlFunctionDto(
        string Name,
        string Kind,
        string Scope,
        string[] Dialects,
        bool Federated,
        bool Instance,
        bool Translated,
        bool Deterministic,
        string Description,
        WebSqlFunctionSignatureDto[] Signatures,
        string? Example);

    internal sealed record WebSqlFunctionSignatureDto(string[] Args, string Returns);

    internal sealed record WebSqlConstructDto(string Name, string Syntax, string Description);

    internal sealed record WebSqlFunctionsDto(WebSqlFunctionDto[] Functions, WebSqlConstructDto[] Constructs);

    /// <summary>
    /// Lists the WebSQL functions permitted for the named visible sources. Gate order: authentication (route), WebSQL enabled, bounds,
    /// visibility, resolve, ETag compare. An invisible source never reaches the ETag comparison.
    /// </summary>
    internal static async Task HandleWebSqlFunctionsRequest(
        HttpContext httpContext,
        IWebSqlFunctionReferenceService functions,
        IOptionsMonitor<GatewayOptions> liveOptions,
        ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("Autheris.Api.WebSql");
        var ct = httpContext.RequestAborted;

        var ingress = ResolveIngress(httpContext);
        if (SqlTransports.ForIngress(ingress) == null)
        {
            await WriteFunctionsErrorAsync(httpContext, new Autheris.Domain.Exceptions.TransportNotAllowedException(null, ingress), logger, ct);
            return;
        }

        if (string.IsNullOrWhiteSpace(EndpointSecurity.GetCallerIdentity(httpContext)))
        {
            httpContext.Response.Headers.CacheControl = "no-store";
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "A canonical user identity is required.", ct);
            return;
        }

        try
        {
            if (liveOptions.CurrentValue.WebSql?.Enabled != true)
            {
                throw new WebSqlPolicyException("WebSQL execution is disabled by gateway configuration.", GovernedSqlErrorCodes.EndpointDisabled);
            }

            var sources = ParseFunctionSources(httpContext.Request);
            var securityContext = EndpointSecurity.GetSecurityContext(httpContext);
            var tenantId = securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(httpContext);

            var set = await functions.ResolveAsync(sources, httpContext.User, tenantId, ct).ConfigureAwait(false);

            var response = httpContext.Response;
            response.Headers.CacheControl = "private, no-cache";
            response.Headers.Vary = "Authorization";
            response.Headers.ETag = set.ETag;
            if (IfNoneMatchMatches(httpContext.Request.Headers.IfNoneMatch, set.ETag))
            {
                response.StatusCode = StatusCodes.Status304NotModified;
                return;
            }

            response.StatusCode = StatusCodes.Status200OK;
            response.ContentType = "application/json";
            await JsonSerializer.SerializeAsync(response.Body, ToDto(set), FunctionsJson, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await WriteFunctionsErrorAsync(httpContext, ex, logger, ct);
        }
    }

    private static async Task WriteFunctionsErrorAsync(HttpContext httpContext, Exception ex, ILogger logger, System.Threading.CancellationToken ct)
    {
        if (!httpContext.Response.HasStarted)
        {
            httpContext.Response.Headers.Remove(HeaderNames.ETag);
            httpContext.Response.Headers.CacheControl = "no-store";
            httpContext.Response.Headers.Vary = "Authorization";
        }

        await WriteWebSqlErrorAsync(httpContext, ex, logger, ct);
    }

    /// <summary>Reads <c>?sources=a,b</c>. An oversized query string, an empty token or surplus sources are refused with the one source denial.</summary>
    private static IReadOnlyList<string> ParseFunctionSources(HttpRequest request)
    {
        if (request.QueryString.HasValue && request.QueryString.Value!.Length > MaxFunctionsQueryLength)
        {
            throw new WebSqlTableDeniedException(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
        }

        if (!request.Query.TryGetValue("sources", out var values) || values.Count == 0)
        {
            return [];
        }

        if (values.Count > 1)
        {
            throw new WebSqlTableDeniedException(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
        }

        var raw = values[0] ?? string.Empty;
        if (raw.Length == 0)
        {
            return [];
        }

        var tokens = raw.Split(',').Select(static t => t.Trim()).ToList();
        if (tokens.Count > TrinoMetadataQueryHandler.MaxFunctionSources ||
            tokens.Any(static t => t.Length == 0 || t.Length > TrinoMetadataQueryHandler.MaxFunctionSourceNameLength))
        {
            throw new WebSqlTableDeniedException(TrinoMetadataQueryHandler.FunctionSourceDeniedMessage);
        }

        return tokens;
    }

    private static bool IfNoneMatchMatches(Microsoft.Extensions.Primitives.StringValues header, string etag)
    {
        foreach (var value in header)
        {
            if (value is null)
            {
                continue;
            }

            foreach (var part in value.Split(','))
            {
                var token = part.Trim();
                if (token == "*" || string.Equals(token, etag, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static WebSqlFunctionsDto ToDto(SqlFunctionSet set) => new(
        [.. set.Functions.Select(static f => new WebSqlFunctionDto(
            f.Name,
            f.Kind switch { SqlFunctionKind.Aggregate => "aggregate", SqlFunctionKind.Window => "window", _ => "scalar" },
            f.Scope == SqlFunctionScope.Core ? "core" : "source",
            [.. f.Dialects.Select(static d => d.ToString().ToLowerInvariant())],
            f.Federated,
            f.Instance,
            f.Translated,
            f.Deterministic,
            f.Description,
            f.Signatures.IsDefaultOrEmpty ? [] : [.. f.Signatures.Select(static s => new WebSqlFunctionSignatureDto([.. s.Args], s.Returns))],
            f.Example))],
        [.. set.Constructs.Select(static c => new WebSqlConstructDto(c.Name, c.Syntax, c.Description))]);
}
