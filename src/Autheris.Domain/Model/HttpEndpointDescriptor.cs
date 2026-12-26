using System;
using System.Collections.Generic;

namespace Autheris.Domain.Model;

public enum DataSourceType
{
    Sql = 0,
    HttpDeclarative = 1,
    HttpPlugin = 2,
    LakehouseIceberg = 3,
    LakehouseDelta = 7
}

public enum HttpAuthMode
{
    None = 0,
    StaticApiKey = 1,
    ClientCredentials = 2,
    ForwardBearerToken = 3, // On-Behalf-Of
    OAuth2ClientCredentials = 4,

    /// <summary>
    /// OAuth2 resource owner password credentials grant (<c>grant_type=password</c>) with a technical user. Deprecated in OAuth 2.1;
    /// client credentials remain the recommended flow, so this mode is opt-in per source.
    /// </summary>
    OAuth2Password = 5,

    /// <summary>
    /// HTTP Basic authentication (RFC 7617) with a gateway-owned credential: the password is resolved from the secret store
    /// (<see cref="HttpEndpointDescriptor.ApiKeySecretName"/>), the user from <see cref="HttpEndpointDescriptor.BasicUsername"/>
    /// or, when that is empty, from a secret of the form <c>user:password</c>.
    /// </summary>
    Basic = 6
}

public enum HttpOAuth2ClientAuthMethod
{
    ClientSecretBasic = 0,
    ClientSecretPost = 1,

    /// <summary>Public client: only <c>client_id</c> is sent, no client secret. Valid only for <see cref="HttpAuthMode.OAuth2Password"/>.</summary>
    None = 2
}

/// <summary>
/// Non-secret OAuth2 token settings of a declarative HTTP endpoint. <paramref name="Username"/> is the technical user of the
/// password grant (<see cref="HttpAuthMode.OAuth2Password"/>); the password and client secret are only referenced through the secret store.
/// </summary>
public sealed record HttpOAuth2Config(
    string TokenUrl,
    string ClientId,
    string? Scope = null,
    HttpOAuth2ClientAuthMethod ClientAuthMethod = HttpOAuth2ClientAuthMethod.ClientSecretBasic,
    int ExpirySkewSeconds = 60,
    string? Username = null);

public enum HttpBatchType
{
    None = 0,
    QueryParameterList = 1, // ?ids=1,2,3
    JsonBodyArray = 2,      // POST /items/batch with ["1", "2"]
    ParallelSingleRequests = 3 // Concurrency-throttled fallback
}

public sealed class HttpEndpointDescriptor
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Name { get; init; } = string.Empty;
    public string BaseUrl { get; init; } = string.Empty;
    public string PathTemplate { get; init; } = string.Empty; // e.g. "/api/v1/customers/{id}"
    public string Method { get; init; } = "GET";

    // Auth & Header Delegation (Default to None to prevent arbitrary token forwarding to external specs)
    public HttpAuthMode AuthMode { get; init; } = HttpAuthMode.None;
    public string? ApiKeyHeaderName { get; init; }
    public string? ApiKeySecretName { get; init; }
    public HttpOAuth2Config? OAuth2 { get; init; }

    /// <summary>User of <see cref="HttpAuthMode.Basic"/> (not secret); null when the secret holds <c>user:password</c>.</summary>
    public string? BasicUsername { get; init; }

    public IReadOnlyDictionary<string, string> ForwardHeaders { get; init; } = new Dictionary<string, string>();

    // Pushdown Rules
    public HttpBatchType BatchType { get; init; } = HttpBatchType.ParallelSingleRequests;
    public string? BatchParamName { get; init; } // e.g. "ids"
    public int MaxConcurrentRequests { get; init; } = 10;

    /// <summary>
    /// The time limit of one request. The default applies to single requests. A page of a paged read has a limit of its own only when the value
    /// differs from the default (it is stored with every table, so only then was it declared); otherwise the limit of the HTTP client (100 s) applies.
    /// </summary>
    public TimeSpan Timeout { get; init; } = DefaultTimeout;

    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    // Response Mapping
    public string? JsonRootPath { get; init; } // e.g. "data.items" or null for root
    public string PrimaryKeyField { get; init; } = "id";
    public bool CompleteResponse { get; init; } = false;

    /// <summary>
    /// Declared upper estimate of the rows one read of this table returns. Bounds the price and the delivered rows of a statement
    /// that reads only this table (see <see cref="HttpEndpointParameterRules.ResolveRowBound"/>); null when not declared.
    /// </summary>
    public int? ExpectedRows { get; init; }

    // Pagination Configuration (R-56)
    public HttpPaginationConfig? Pagination { get; init; }

    /// <summary>
    /// Explicit operation arguments (path placeholders and GET query parameters) exposed by the declarative HTTP table.
    /// </summary>
    public IReadOnlyList<HttpEndpointParameter> Parameters { get; init; } = [];

    /// <summary>
    /// #1935: non-secret settings of an HTTP plugin table (source settings merged with the table's overrides), handed to the plugin
    /// read-only; null when none are declared. Never used by declarative HTTP tables.
    /// </summary>
    public IReadOnlyDictionary<string, string>? PluginSettings { get; init; }

    /// <summary>
    /// #1935: named secret references of an HTTP plugin table (references only, never values), each inside the source's plugin namespace
    /// <c>datasource:{domain}:_plugin:{sourceName}:</c>; null when none are declared.
    /// </summary>
    public IReadOnlyDictionary<string, string>? PluginSecretRefs { get; init; }
}

/// <summary>Location of a declarative HTTP operation argument.</summary>
public enum HttpParameterLocation
{
    Path,
    Query
}

/// <summary>Declared path or query argument on a <see cref="HttpEndpointDescriptor"/>.</summary>
/// <param name="Name">The argument name callers use (SQL column filter, GraphQL and MCP argument).</param>
/// <param name="WireName">The query parameter name sent upstream (for example <c>devices[]</c>); null sends <paramref name="Name"/>.</param>
/// <param name="FixedValue">A constant sent on every request; a fixed parameter is never caller-facing and cannot be overridden.</param>
public sealed record HttpEndpointParameter(
    string Name,
    HttpParameterLocation Location,
    string Type = "string",
    bool Required = false,
    string? Format = null,
    string? Description = null,
    string? WireName = null,
    string? FixedValue = null);

public enum HttpPaginationStrategy
{
    None = 0,
    OffsetLimit = 1,     // ?offset={offset}&limit={limit}
    PageNumber = 2,      // ?page={page}&size={size}
    NextLinkUrl = 3,     // Body contains next page URL (e.g. @odata.nextLink)
    Cursor = 4           // ?cursor={next_cursor}
}

public sealed record HttpPaginationConfig(
    HttpPaginationStrategy Strategy = HttpPaginationStrategy.None,
    string? PageParamName = "page",
    string? SizeParamName = "limit",
    int DefaultPageSize = 100,
    int MaxPages = 50,
    string? NextCursorJsonPath = null,
    string? NextLinkJsonPath = null,
    bool ZeroIndexedPage = false,
    bool EnforceSameHost = true,
    int MaxStagedRows = 100_000,
    long MaxStagedBytes = 52_428_800);
