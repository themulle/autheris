using System;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Modules.OpenMetadata;

public sealed class OpenMetadataClient : IOpenMetadataClient
{
    private readonly HttpClient _httpClient;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<OpenMetadataClient> _logger;
    private const long MaxAllowedResponseBytes = 10 * 1024 * 1024; // 10 MB maximum per-page payload cap
    internal const int DefaultMaxPages = 1000;
    internal const int DefaultMaxPagedItems = 100_000;
    internal const long DefaultMaxTotalResponseBytes = 100L * 1024 * 1024;

    internal int MaxPagedItems { get; init; } = DefaultMaxPagedItems;
    internal long MaxTotalResponseBytes { get; init; } = DefaultMaxTotalResponseBytes;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private sealed record PagedResponse<T>(
        [property: JsonPropertyName("data")] List<T>? Data,
        [property: JsonPropertyName("paging")] PagingInfo? Paging);

    private sealed record PagingInfo(
        [property: JsonPropertyName("total")] int Total,
        [property: JsonPropertyName("after")] string? After);

    public OpenMetadataClient(
        HttpClient httpClient,
        IOptions<GatewayOptions> options,
        ILogger<OpenMetadataClient> logger,
        Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider? secretProvider = null,
        Microsoft.Extensions.Hosting.IHostEnvironment? environment = null)
    {
        _httpClient = httpClient;
        _options = options;
        _logger = logger;

        var omOptions = options.Value.OpenMetadata;
        if (!string.IsNullOrWhiteSpace(omOptions.ServerUrl) && _httpClient.BaseAddress == null)
        {
            var serverUrl = omOptions.ServerUrl.TrimEnd('/') + "/";
            _httpClient.BaseAddress = new Uri(serverUrl);
        }

        var authToken = SecretReferenceResolver.Resolve(
            secretProvider,
            omOptions.AuthToken,
            environment,
            allowPlaintextInDevelopment: true,
            logger: _logger,
            secretDescription: "OpenMetadata auth token");

        if (!string.IsNullOrWhiteSpace(authToken) &&
            _httpClient.DefaultRequestHeaders.Authorization == null)
        {
            _httpClient.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", authToken);
        }
    }

    public async Task<IReadOnlyList<OpenMetadataTable>> GetTablesAsync(string? service = null, CancellationToken ct = default)
    {
        var relativeUrl = "tables?limit=1000&fields=columns,tags,owners,database,databaseSchema,service,tableConstraints";
        var tables = await GetPagedEntitiesAsync<OpenMetadataTable>(relativeUrl, ct);

        if (!string.IsNullOrWhiteSpace(service))
        {
            return tables.Where(t =>
                string.Equals(t.Service?.Name, service, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(t.Service?.FullyQualifiedName, service, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        return tables;
    }

    public async Task<OpenMetadataTable?> GetTableByFqnAsync(string fqn, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fqn);

        var relativeUrl = $"tables/name/{Uri.EscapeDataString(fqn)}?fields=columns,tags,owners,database,databaseSchema,service,tableConstraints";
        using var response = await _httpClient.GetAsync(relativeUrl, ct);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();

        await using var stream = await BoundedHttpContentReader.ReadBoundedStreamAsync(response, "OpenMetadata", MaxAllowedResponseBytes, ct);
        return await JsonSerializer.DeserializeAsync<OpenMetadataTable>(stream, JsonOptions, ct);
    }

    public Task<IReadOnlyList<OpenMetadataPolicy>> GetPoliciesAsync(CancellationToken ct = default) =>
        GetPagedEntitiesAsync<OpenMetadataPolicy>("policies?limit=1000&fields=rules,location", ct);

    public Task<IReadOnlyList<OpenMetadataRole>> GetRolesAsync(CancellationToken ct = default) =>
        GetPagedEntitiesAsync<OpenMetadataRole>("roles?limit=1000&fields=policies,users,teams", ct);

    public Task<IReadOnlyList<OpenMetadataTeam>> GetTeamsAsync(CancellationToken ct = default) =>
        GetPagedEntitiesAsync<OpenMetadataTeam>("teams?limit=1000&fields=defaultRoles,policies,users", ct);

    public Task<IReadOnlyList<OpenMetadataUser>> GetUsersAsync(CancellationToken ct = default) =>
        GetPagedEntitiesAsync<OpenMetadataUser>("users?limit=1000&fields=roles,teams", ct);

    private async Task<IReadOnlyList<T>> GetPagedEntitiesAsync<T>(string baseUrl, CancellationToken ct)
    {
        var allItems = new List<T>();
        string? afterCursor = null;
        var visitedCursors = new HashSet<string>(StringComparer.Ordinal);
        int pageCount = 0;
        long totalBytes = 0;

        try
        {
            do
            {
                if (++pageCount > DefaultMaxPages)
                {
                    _logger.LogError("Pagination limit of {MaxPages} pages reached while fetching from {Url}. Aborting to prevent partial synchronization.", DefaultMaxPages, baseUrl);
                    throw new InvalidOperationException($"Pagination limit of {DefaultMaxPages} pages reached while fetching from {baseUrl}. Aborting to prevent partial synchronization.");
                }

                if (!string.IsNullOrEmpty(afterCursor) && !visitedCursors.Add(afterCursor))
                {
                    _logger.LogError("Duplicate cursor detected '{Cursor}' while fetching from {Url}. Aborting to prevent partial synchronization.", afterCursor, baseUrl);
                    throw new InvalidOperationException($"Duplicate cursor detected '{afterCursor}' while fetching from {baseUrl}. Aborting to prevent partial synchronization.");
                }

                long remainingBytes = MaxTotalResponseBytes - totalBytes;
                if (remainingBytes <= 0)
                {
                    _logger.LogError("Cumulative response size limit of {MaxTotalBytes} bytes reached while fetching from {Url}. Aborting to prevent partial synchronization.", MaxTotalResponseBytes, baseUrl);
                    throw new InvalidOperationException($"Total response size limit of {MaxTotalResponseBytes} bytes exceeded while fetching from {baseUrl}. Aborting to prevent partial synchronization.");
                }

                var separator = baseUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?";
                var url = string.IsNullOrEmpty(afterCursor)
                    ? baseUrl
                    : $"{baseUrl}{separator}after={Uri.EscapeDataString(afterCursor)}";

                using var response = await _httpClient.GetAsync(url, ct);
                response.EnsureSuccessStatusCode();

                var pageByteCap = Math.Min(MaxAllowedResponseBytes, remainingBytes);
                await using var stream = await BoundedHttpContentReader.ReadBoundedStreamAsync(response, "OpenMetadata", pageByteCap, ct);
                totalBytes += stream.Length;
                var paged = await JsonSerializer.DeserializeAsync<PagedResponse<T>>(stream, JsonOptions, ct);

                if (paged?.Data == null || paged.Data.Count == 0)
                {
                    break;
                }

                if (paged.Data.Count > MaxPagedItems - allItems.Count)
                {
                    _logger.LogError("Total item limit of {MaxItems} items exceeded while fetching from {Url}. Aborting to prevent partial synchronization.", MaxPagedItems, baseUrl);
                    throw new InvalidOperationException($"Total item limit of {MaxPagedItems} items exceeded while fetching from {baseUrl}. Aborting to prevent partial synchronization.");
                }

                allItems.AddRange(paged.Data);
                afterCursor = paged.Paging?.After;
            } while (!string.IsNullOrEmpty(afterCursor));

            return allItems;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Failed to retrieve OpenMetadata entities from endpoint: {Url}", baseUrl);
            throw;
        }
    }
}
