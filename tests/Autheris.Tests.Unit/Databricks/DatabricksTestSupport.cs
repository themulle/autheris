namespace Autheris.Tests.Unit.Databricks;

using System.Net;
using System.Net.Http;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Common;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;

internal sealed record RecordedRequest(HttpMethod Method, Uri Uri, string Body, string? Authorization);

internal sealed class FakeDatabricksHandler(Func<RecordedRequest, HttpResponseMessage> router) : HttpMessageHandler
{
    public List<RecordedRequest> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var recorded = new RecordedRequest(request.Method, request.RequestUri!, body, request.Headers.Authorization?.ToString());
        lock (Requests)
        {
            Requests.Add(recorded);
        }

        return router(recorded);
    }
}

internal sealed class FakeHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
{
    public FakeHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> syncHandler)
        : this((req, _) => Task.FromResult(syncHandler(req)))
    {
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        handler(request, cancellationToken);
}

internal static class DatabricksTestSupport
{
    public const string Host = "adb-123.azuredatabricks.net";
    public const string StatementId = "01ef1234-5678-9abc-def0-123456789abc";
    public const string OtherStatementId = "01ef9999-5678-9abc-def0-123456789abc";
    public const string AccessToken = "tok-ABC-super-secret";
    public const string ClientSecret = "sp-secret-value-xyz";
    public const string Pat = "dapi-pat-secret-123";

    public static string StatementsUrl => $"https://{Host}/api/2.0/sql/statements/";

    public static HttpResponseMessage Json(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Ok(string json) => Json(HttpStatusCode.OK, json);

    public static HttpResponseMessage TokenOk() => Ok("{\"access_token\":\"" + AccessToken + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}");

    public static string Succeeded(string id, string rowsJson, string? nextLink = null, bool truncated = false, string? extra = null, long? totalRows = null, int? nextIndex = null) =>
        "{\"statement_id\":\"" + id + "\",\"status\":{\"state\":\"SUCCEEDED\"}," +
        "\"manifest\":{\"format\":\"JSON_ARRAY\"," + (totalRows is { } t ? "\"total_row_count\":" + t + "," : string.Empty) + "\"truncated\":" + (truncated ? "true" : "false") + "," +
        "\"schema\":{\"column_count\":2,\"columns\":[{\"name\":\"id\",\"type_name\":\"INT\",\"position\":0},{\"name\":\"name\",\"type_name\":\"STRING\",\"position\":1}]}}," +
        "\"result\":{\"chunk_index\":0,\"row_offset\":0,\"data_array\":" + rowsJson +
        (nextLink is null ? string.Empty : ",\"next_chunk_internal_link\":\"" + nextLink + "\"") +
        (nextIndex is { } n ? ",\"next_chunk_index\":" + n : string.Empty) + extra + "}}";

    public static string InlineChunkPath(string statementId, int index, bool withRowOffset = false) =>
        $"/api/2.0/sql/statements/{statementId}/result/chunks/{index}" + (withRowOffset ? "?row_offset=" + (index * 1000) : string.Empty);

    public static string State(string id, string state) =>
        "{\"statement_id\":\"" + id + "\",\"status\":{\"state\":\"" + state + "\"}}";

    public static GatewayOptions Options(
        DatabricksAuthMode mode = DatabricksAuthMode.OAuthM2M,
        string host = Host,
        long byteLimit = 26214400,
        Action<Dictionary<string, DataSourceConnectionOptions>>? extra = null,
        string? oboModeAuthClientId = null,
        int commandTimeoutSeconds = 30,
        int pollIntervalMilliseconds = 10,
        DatabricksResultDisposition disposition = DatabricksResultDisposition.Inline,
        IReadOnlyList<string>? externalLinkHosts = null,
        long maxStreamedBytes = 1073741824,
        long maxStreamedRows = 10000000,
        int prefetchChunks = 0)
    {
        var connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
        {
            ["dbx"] = new()
            {
                Provider = "databricks",
                CommandTimeoutSeconds = commandTimeoutSeconds,
                Databricks = new DatabricksDataSourceOptions
                {
                    Host = host,
                    WarehouseId = "wh-1",
                    Catalog = "main",
                    Schema = "default",
                    ByteLimit = byteLimit,
                    PollIntervalMilliseconds = pollIntervalMilliseconds,
                    ResultDisposition = disposition,
                    ExternalLinkAllowedHosts = externalLinkHosts ?? [],
                    MaxStreamedBytes = maxStreamedBytes,
                    MaxStreamedRows = maxStreamedRows,
                    ExternalLinkPrefetchChunks = prefetchChunks,
                    Auth = mode switch
                    {
                        DatabricksAuthMode.Pat => new DatabricksAuthOptions { Mode = DatabricksAuthMode.Pat, PatRef = "kv://dbx-pat" },
                        DatabricksAuthMode.OAuthObo => new DatabricksAuthOptions
                        {
                            Mode = DatabricksAuthMode.OAuthObo,
                            ClientId = oboModeAuthClientId,
                            Obo = new DatabricksOboOptions
                            {
                                TenantId = "tenant-123",
                                ClientId = "obo-client-id",
                                ClientSecretRef = "kv://dbx-obo-secret",
                                Scopes = "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d/.default"
                            }
                        },
                        _ => new DatabricksAuthOptions { Mode = DatabricksAuthMode.OAuthM2M, ClientId = "sp-id", ClientSecretRef = "kv://dbx-sp-secret" }
                    }
                }
            }
        };
        extra?.Invoke(connections);
        return new GatewayOptions { DataSources = new SqlDataSourceOptions { Connections = connections } };
    }

    public static IHostEnvironment Env(string name)
    {
        IHostEnvironment env = new TestHostEnvironment(name);
        return env;
    }

    private sealed class FakeTestVault : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => secretRef switch
        {
            "kv://dbx-sp-secret" => Encoding.UTF8.GetBytes(ClientSecret),
            "kv://dbx-pat" => Encoding.UTF8.GetBytes(Pat),
            "kv://dbx-obo-secret" => Encoding.UTF8.GetBytes(ClientSecret),
            _ => throw new KeyNotFoundException(secretRef)
        };
    }

    /// <summary>Key Vault that resolves the known references to distinct secrets.</summary>
    public static IKeyVaultSecretProvider Vault() => new FakeTestVault();

    public static DatabricksStatementExecutionClient Client(
        FakeDatabricksHandler handler,
        GatewayOptions? options = null,
        string environment = "Production",
        IKeyVaultSecretProvider? vault = null,
        ILogger<DatabricksStatementExecutionClient>? logger = null,
        HttpMessageHandler? outer = null,
        TimeProvider? timeProvider = null)
    {
        var http = new HttpClient(outer ?? handler);
        return new DatabricksStatementExecutionClient(
            http,
            Microsoft.Extensions.Options.Options.Create(options ?? Options()),
            vault ?? Vault(),
            Env(environment),
            new DatabricksTokenCache(),
            logger,
            timeProvider);
    }

    public static DatabricksStatementRequest Request(
        string statement = "SELECT id, name FROM t WHERE a = :p0",
        IEnumerable<DatabricksParameter>? parameters = null,
        TimeSpan? wait = null) =>
        new(statement, [.. parameters ?? [new DatabricksParameter("p0", "1", "INT")]], "main", "default", wait ?? TimeSpan.FromSeconds(30));

    /// <summary>Standard router: token endpoint, POST statement, optional extra routes.</summary>
    public static Func<RecordedRequest, HttpResponseMessage> Router(
        Func<RecordedRequest, HttpResponseMessage?> statementRoutes) =>
        r => r.Uri.AbsolutePath == "/oidc/v1/token" ? TokenOk() : statementRoutes(r) ?? Json(HttpStatusCode.NotFound, "{}");

    public static async Task<Exception> CaptureAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            return ex;
        }

        throw new Xunit.Sdk.XunitException("Expected an exception but none was thrown.");
    }
}
