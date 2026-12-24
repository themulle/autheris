using System.Net.Http.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Security;
using Microsoft.Extensions.Logging;

namespace Autheris.Application.Catalog.Search;

/// <summary>
/// Honest Ollama embedding generator with SSRF prevention and outgoing secret scrubbing.
/// </summary>
public sealed class OllamaEmbeddingGenerator : ICatalogEmbeddingGenerator
{
    private readonly HttpClient? _httpClient;
    private readonly string _endpoint;
    private readonly string _model;
    private readonly int _dimensions;
    private readonly ILogger<OllamaEmbeddingGenerator>? _logger;
    private readonly bool _isValid;
    private readonly TimeSpan _syncTimeout;

    /// <summary>Upper bound for the synchronous <see cref="GenerateNormalizedEmbedding"/> path (search falls back to BM25 after it).</summary>
    private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(10);
    private const int MaxConsecutiveFailures = 3;

    public static readonly TimeSpan DefaultSyncTimeout = TimeSpan.FromSeconds(5);

    public int EmbeddingDimensions => _dimensions;
    public string ModelIdentifier => $"ollama:{_model}";
    public bool IsAvailable => _isValid;

    public OllamaEmbeddingGenerator(
        string? endpoint,
        string? model = "nomic-embed-text",
        int dimensions = 384,
        HttpClient? httpClient = null,
        ILogger<OllamaEmbeddingGenerator>? logger = null,
        TimeSpan? syncTimeout = null)
    {
        _endpoint = endpoint ?? string.Empty;
        _model = string.IsNullOrWhiteSpace(model) ? "nomic-embed-text" : model;
        _dimensions = dimensions;
        _httpClient = httpClient;
        _logger = logger;
        _isValid = ValidateEndpoint(_endpoint);
        _syncTimeout = syncTimeout is { } t && t > TimeSpan.Zero ? t : DefaultSyncTimeout;
    }

    public static bool ValidateEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        // Loopback targets are always refused by the outbound egress policy: fail at configuration time instead of at call time.
        if (IsLoopbackHost(uri.Host))
        {
            return false;
        }

        // SSRF Defense: reject cloud metadata endpoints (e.g. AWS/GCP/Azure 169.254.169.254)
        var host = uri.Host;
        if (string.Equals(host, "169.254.169.254", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".metadata", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    /// <summary>True for <c>localhost</c> and loopback IP literals (127.0.0.0/8, ::1).</summary>
    public static bool IsLoopbackHost(string host)
    {
        var h = host.Trim().TrimEnd('.');
        if (h.Length > 1 && h[0] == '[' && h[^1] == ']') h = h[1..^1];
        return string.Equals(h, "localhost", StringComparison.OrdinalIgnoreCase) ||
               h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
               (System.Net.IPAddress.TryParse(h, out var ip) && System.Net.IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip));
    }

    public ReadOnlyMemory<float> GenerateNormalizedEmbedding(string text)
    {
        if (!_isValid || string.IsNullOrWhiteSpace(text))
        {
            return ReadOnlyMemory<float>.Empty;
        }

        // The synchronous interface member cannot take a caller token: bound the blocking wait with a timeout token that also
        // cancels the HTTP call, and run the async call on the thread pool so no captured synchronization context can deadlock.
        // Prefer GenerateNormalizedEmbeddingsAsync (CatalogSearchEngine.SearchAsync) wherever the call chain is async.
        try
        {
            using var cts = new CancellationTokenSource(_syncTimeout);
            var token = cts.Token;
            var results = Task.Run(() => GenerateNormalizedEmbeddingsAsync([text], token), token).GetAwaiter().GetResult();
            return results.Count > 0 ? results[0] : ReadOnlyMemory<float>.Empty;
        }
        catch (OperationCanceledException ex)
        {
            _logger?.LogWarning(ex, "Ollama embedding generation exceeded {TimeoutMs} ms; degrading to BM25.", _syncTimeout.TotalMilliseconds);
            return ReadOnlyMemory<float>.Empty;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Ollama embedding generation failed; degrading to BM25.");
            return ReadOnlyMemory<float>.Empty;
        }
    }

    public async Task<IReadOnlyList<ReadOnlyMemory<float>>> GenerateNormalizedEmbeddingsAsync(
        IReadOnlyList<string> texts,
        CancellationToken ct = default)
    {
        if (!_isValid || texts.Count == 0 || _httpClient == null)
        {
            var empty = new ReadOnlyMemory<float>[texts.Count];
            Array.Fill(empty, ReadOnlyMemory<float>.Empty);
            return empty;
        }

        var results = new List<ReadOnlyMemory<float>>(texts.Count);
        var consecutiveFailures = 0;
        foreach (var text in texts)
        {
            ct.ThrowIfCancellationRequested();

            // An endpoint that keeps failing is not called for the rest of the batch: the texts get no vector instead of holding the index build.
            if (consecutiveFailures >= MaxConsecutiveFailures)
            {
                results.Add(ReadOnlyMemory<float>.Empty);
                continue;
            }

            // Secret scrubbing on outgoing prompt
            var cleanText = SecretScrubber.Redact(text);
            try
            {
                var request = new OllamaEmbeddingRequest
                {
                    Model = _model,
                    Prompt = cleanText
                };

                using var callTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                callTimeout.CancelAfter(CallTimeout);
                using var response = await _httpClient.PostAsJsonAsync($"{_endpoint.TrimEnd('/')}/api/embeddings", request, callTimeout.Token).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    var data = await response.Content.ReadFromJsonAsync<OllamaEmbeddingResponse>(cancellationToken: callTimeout.Token).ConfigureAwait(false);
                    if (data?.Embedding != null && data.Embedding.Length > 0)
                    {
                        var vec = data.Embedding;
                        NormalizeInPlace(vec);
                        results.Add(vec);
                        consecutiveFailures = 0;
                        continue;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Caller cancellation (or the sync-path timeout) ends the batch instead of degrading every remaining text.
                throw;
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to call Ollama embedding endpoint; degrading to empty vector.");
            }

            consecutiveFailures++;
            results.Add(ReadOnlyMemory<float>.Empty);
        }

        return results;
    }

    private static void NormalizeInPlace(Span<float> vector)
    {
        float sumSquares = 0f;
        for (int i = 0; i < vector.Length; i++)
        {
            sumSquares += vector[i] * vector[i];
        }

        if (sumSquares <= 0f) return;
        float invNorm = 1.0f / MathF.Sqrt(sumSquares);

        for (int i = 0; i < vector.Length; i++)
        {
            vector[i] *= invNorm;
        }
    }

    private sealed class OllamaEmbeddingRequest
    {
        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("prompt")]
        public string Prompt { get; set; } = string.Empty;
    }

    private sealed class OllamaEmbeddingResponse
    {
        [JsonPropertyName("embedding")]
        public float[]? Embedding { get; set; }
    }
}
