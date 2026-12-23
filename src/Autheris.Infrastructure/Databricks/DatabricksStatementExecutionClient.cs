namespace Autheris.Infrastructure.Databricks;

using System.Buffers;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Budgets;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Databricks SQL Statement Execution API 2.0 client (design §6.3, WP-X0i). Security controls: every URL is built
/// from the configured host and fixed paths; server-supplied ids and chunk links are validated and never used as URLs;
/// disposition is INLINE (<c>external_links</c> are rejected) unless a data source opts into <c>ExternalLinks</c> for
/// streamed readers (#2006, see <see cref="DatabricksResultStream"/>); redirects are never followed; response buffers are
/// bounded; tokens are held in memory only and never logged or put into exception messages; errors carry no driver text.
/// </summary>
public sealed partial class DatabricksStatementExecutionClient(
    HttpClient http,
    IOptions<GatewayOptions> options,
    IKeyVaultSecretProvider? secrets = null,
    IHostEnvironment? environment = null,
    DatabricksTokenCache? tokenCache = null,
    ILogger<DatabricksStatementExecutionClient>? logger = null,
    TimeProvider? timeProvider = null,
    IDatabricksCredentialProvider? credentialProvider = null,
    DatabricksExternalLinkFetcher? externalLinkFetcher = null,
    GlobalInFlightByteBudget? inFlightBudget = null)
{
    /// <summary>Allowance for the manifest and JSON framing on top of <c>ByteLimit</c> (also used for the HttpClient buffer).</summary>
    public const int ResponseOverheadBytes = 256 * 1024;

    private const int MaxParameters = 1000;
    private const int MaxChunks = 10_000;
    private const int MaxQueryTags = 20;
    private const int MaxTokenResponseBytes = 64 * 1024;
    private static readonly TimeSpan MinWait = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxWait = TimeSpan.FromSeconds(50);
    private static readonly TimeSpan CancelTimeout = TimeSpan.FromSeconds(10);

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly IDatabricksCredentialProvider _credentialProvider = credentialProvider
        ?? new DatabricksOboTokenProvider(http, options, secrets, environment, tokenCache, null, timeProvider);

    [GeneratedRegex("^[0-9a-fA-F-]{36}$", RegexOptions.CultureInvariant)]
    private static partial Regex StatementIdRegex();

    [GeneratedRegex(@"^(STRING|BOOLEAN|TINYINT|SMALLINT|INT|BIGINT|FLOAT|DOUBLE|DATE|TIMESTAMP|TIMESTAMP_NTZ|BINARY|DECIMAL\(\d{1,2},\d{1,2}\))$", RegexOptions.CultureInvariant)]
    private static partial Regex ParameterTypeRegex();

    private sealed record Settings(DatabricksDataSourceOptions Databricks, int CommandTimeoutSeconds);

    public Task<DatabricksStatementResult> ExecuteAsync(DatabricksStatementRequest request, CancellationToken ct) =>
        RunStatementAsync(
            request,
            externalLinks: false,
            (context, root, cancellation) => ReadResultAsync(context.Db, context.Token, context.StatementId, root, context.Delegation, cancellation),
            ct);

    /// <summary>The settings, credential and statement id a result reader needs after the statement reached a terminal state.</summary>
    private sealed record StatementContext(DatabricksDataSourceOptions Db, string Token, string StatementId, DelegationContext? Delegation, int CommandTimeoutSeconds)
    {
        /// <summary>Never prints the token.</summary>
        public override string ToString() => $"Databricks statement {StatementId}";
    }

    private async Task<T> RunStatementAsync<T>(
        DatabricksStatementRequest request,
        bool externalLinks,
        Func<StatementContext, JsonElement, CancellationToken, Task<T>> readResult,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var settings = ResolveSettings(request.DataSource);
        ValidateRequest(request);
        if (externalLinks)
        {
            EnsureExternalLinksConfigured(settings.Databricks);
        }

        var token = await _credentialProvider.AcquireTokenAsync(settings.Databricks, request.Delegation, ct).ConfigureAwait(false);

        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(settings.CommandTimeoutSeconds), _time);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        string? statementId = null;
        bool terminal = false;
        try
        {
            var db = settings.Databricks;
            using var firstDoc = await SubmitAsync(db, token, BuildBody(request, db, settings.CommandTimeoutSeconds, externalLinks), request.Delegation, settings.CommandTimeoutSeconds, deadline.Token).ConfigureAwait(false);
            statementId = ReadStatementId(firstDoc.RootElement);
            var current = firstDoc;

            JsonDocument? polled = null;
            try
            {
                while (IsInProgress(current.RootElement))
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(db.PollIntervalMilliseconds), _time, deadline.Token).ConfigureAwait(false);
                    polled?.Dispose();
                    polled = await SendAsync(db, token, HttpMethod.Get, $"/api/2.0/sql/statements/{statementId}", null, request.Delegation, deadline.Token).ConfigureAwait(false);
                    if (!string.Equals(ReadStatementId(polled.RootElement), statementId, StringComparison.Ordinal))
                    {
                        throw Protocol("The statement id changed between calls.");
                    }

                    current = polled;
                }

                terminal = IsTerminalState(ReadState(current.RootElement));
                var context = new StatementContext(db, token, statementId, request.Delegation, settings.CommandTimeoutSeconds);
                return await readResult(context, current.RootElement, deadline.Token).ConfigureAwait(false);
            }
            finally
            {
                polled?.Dispose();
            }
        }
        catch (OperationCanceledException) when (statementId is not null)
        {
            if (!terminal)
            {
                await TryCancelAsync(settings.Databricks, token, statementId, request.Delegation).ConfigureAwait(false);
            }

            if (ct.IsCancellationRequested)
            {
                throw;
            }

            throw new DatabricksProviderException(
                DatabricksErrorCodes.Timeout,
                terminal
                    ? "The Databricks statement exceeded the command timeout."
                    : "The Databricks statement exceeded the command timeout and was cancelled.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new DatabricksProviderException(DatabricksErrorCodes.Timeout, "The Databricks statement exceeded the command timeout.");
        }
        catch (Exception) when (statementId is not null && !terminal)
        {
            await TryCancelAsync(settings.Databricks, token, statementId, request.Delegation).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Posts the statement. The statement id is only known once the POST returns, which can take the whole synchronous wait. The request
    /// therefore runs on its own command-timeout token: when the caller gives up before it returned, the caller is released at once and
    /// the request is left to finish in the background, where the statement it started is cancelled on the warehouse.
    /// </summary>
    private async Task<JsonDocument> SubmitAsync(DatabricksDataSourceOptions db, string token, string body, DelegationContext? delegation, int commandTimeoutSeconds, CancellationToken deadline)
    {
        var postCts = new CancellationTokenSource(TimeSpan.FromSeconds(commandTimeoutSeconds), _time);
        var post = SendAsync(db, token, HttpMethod.Post, "/api/2.0/sql/statements/", body, delegation, postCts.Token);
        var detached = false;
        try
        {
            return await post.WaitAsync(deadline).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Also when the request completed just now: the helper reads the statement it started and cancels it.
            _ = CancelStatementOfPendingPostAsync(post, postCts, db, token, delegation);
            detached = true;
            throw;
        }
        finally
        {
            if (!detached)
            {
                postCts.Dispose();
            }
        }
    }

    private async Task CancelStatementOfPendingPostAsync(Task<JsonDocument> post, CancellationTokenSource postCts, DatabricksDataSourceOptions db, string token, DelegationContext? delegation)
    {
        try
        {
            using var doc = await post.ConfigureAwait(false);
            var statementId = ReadStatementId(doc.RootElement);
            if (!IsTerminalState(ReadState(doc.RootElement)))
            {
                await TryCancelAsync(db, token, statementId, delegation).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The request failed or was cut by the command timeout: there is no statement to cancel.
            logger?.LogDebug("The abandoned Databricks statement request ended without a statement ({ExceptionType}).", ex.GetType().Name);
        }
        finally
        {
            postCts.Dispose();
        }
    }

    public Task CancelAsync(string statementId, CancellationToken ct) => CancelAsync(statementId, null, null, ct);

    public Task CancelAsync(string statementId, string? dataSource, CancellationToken ct) => CancelAsync(statementId, dataSource, null, ct);

    public async Task CancelAsync(string statementId, string? dataSource, DelegationContext? delegation, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(statementId) || !StatementIdRegex().IsMatch(statementId))
        {
            throw new DatabricksProviderException(DatabricksErrorCodes.InvalidRequest, "The statement id has an invalid format.");
        }

        var settings = ResolveSettings(dataSource);
        var token = await AcquireTokenAsync(settings.Databricks, delegation, ct).ConfigureAwait(false);
        using var _ = await SendAsync(settings.Databricks, token, HttpMethod.Post, $"/api/2.0/sql/statements/{statementId}/cancel", null, delegation, ct).ConfigureAwait(false);
    }

    private async Task TryCancelAsync(DatabricksDataSourceOptions db, string token, string statementId, DelegationContext? delegation)
    {
        try
        {
            using var cts = new CancellationTokenSource(CancelTimeout);
            using var _ = await SendAsync(db, token, HttpMethod.Post, $"/api/2.0/sql/statements/{statementId}/cancel", null, delegation, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger?.LogWarning("Databricks cancel call failed ({ExceptionType}).", ex.GetType().Name);
        }
    }

    // ---- configuration ----

    private Settings ResolveSettings(string? dataSource)
    {
        var connections = options.Value.DataSources.Connections;
        DataSourceConnectionOptions? match = null;
        if (!string.IsNullOrWhiteSpace(dataSource))
        {
            if (!connections.TryGetValue(dataSource, out match) || !DataSourceProvider.Is(match.Provider, DatabaseDialect.Databricks))
            {
                throw Config("The requested data source is not a configured Databricks data source.");
            }
        }
        else
        {
            var all = connections.Values.Where(c => DataSourceProvider.Is(c.Provider, DatabaseDialect.Databricks)).ToList();
            if (all.Count != 1)
            {
                throw Config("Exactly one Databricks data source must be configured unless the data source is named.");
            }

            match = all[0];
        }

        var db = match.Databricks ?? throw Config("The Databricks section of the data source is missing.");
        if (!DatabricksHostPolicy.IsValidHost(db.Host))
        {
            throw Config("The Databricks host must be one exact DNS name without scheme, port, path or wildcard.");
        }

        if (string.IsNullOrWhiteSpace(db.WarehouseId))
        {
            throw Config("The Databricks warehouse id is missing.");
        }

        return new Settings(db, match.CommandTimeoutSeconds);
    }

    private static void ValidateRequest(DatabricksStatementRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Statement))
        {
            throw Invalid("The statement is empty.");
        }

        if (request.Parameters.IsDefault)
        {
            return;
        }

        if (request.Parameters.Length > MaxParameters)
        {
            throw Invalid("Too many statement parameters.");
        }

        foreach (var p in request.Parameters)
        {
            if (!SqlIdentifierGuard.IsValidIdentifier(p.Name))
            {
                throw Invalid("A statement parameter name is invalid.");
            }

            if (p.Type is null || !ParameterTypeRegex().IsMatch(p.Type))
            {
                throw Invalid("A statement parameter type is not supported.");
            }
        }
    }

    // ---- authentication ----

    private Task<string> AcquireTokenAsync(DatabricksDataSourceOptions db, DelegationContext? delegation, CancellationToken ct) =>
        _credentialProvider.AcquireTokenAsync(db, delegation, ct);

    // ---- HTTP ----

    private Task<JsonDocument> SendAsync(DatabricksDataSourceOptions db, string token, HttpMethod method, string path, string? body, DelegationContext? delegation, CancellationToken ct) =>
        SendInternalAsync(db, token, method, path, body, delegation, retryAllowed: true, ct);

    private async Task<JsonDocument> SendInternalAsync(DatabricksDataSourceOptions db, string token, HttpMethod method, string path, string? body, DelegationContext? delegation, bool retryAllowed, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, new Uri($"https://{db.Host}{path}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }

        using var response = await SendRawAsync(request, ct).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (status is >= 300 and < 400)
        {
            throw new DatabricksProviderException(DatabricksErrorCodes.Http, "Databricks answered with a redirect, which is never followed.");
        }

        if (!response.IsSuccessStatusCode)
        {
            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                _credentialProvider.EvictToken(db, delegation);
                if (retryAllowed)
                {
                    var refreshedToken = await _credentialProvider.AcquireTokenAsync(db, delegation, ct).ConfigureAwait(false);
                    return await SendInternalAsync(db, refreshedToken, method, path, body, delegation, retryAllowed: false, ct).ConfigureAwait(false);
                }

                throw new DatabricksProviderException(DatabricksErrorCodes.AuthFailed, $"Databricks rejected the credentials (HTTP {status}).");
            }

            if (response.StatusCode == HttpStatusCode.Forbidden)
            {
                _credentialProvider.EvictToken(db, delegation);
                throw new DatabricksProviderException(DatabricksErrorCodes.AuthFailed, $"Databricks rejected the credentials (HTTP {status}).");
            }

            logger?.LogWarning("Databricks call failed with HTTP {StatusCode}.", status);
            throw new DatabricksProviderException(DatabricksErrorCodes.Http, $"Databricks answered with HTTP {status}.");
        }

        return ParseJson(await ReadBoundedAsync(response, checked((int)Math.Min(int.MaxValue - 1, db.ByteLimit + ResponseOverheadBytes)), ct).ConfigureAwait(false));
    }

    private Task<HttpResponseMessage> SendRawAsync(HttpRequestMessage request, CancellationToken ct) =>
        http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

    private static async Task<ReadOnlyMemory<byte>> ReadBoundedAsync(HttpResponseMessage response, int limit, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength is { } length && length > limit)
        {
            throw new DatabricksResultTooLargeException();
        }

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = new ArrayBufferWriter<byte>(8192);
        while (true)
        {
            var memory = buffer.GetMemory(8192);
            var read = await stream.ReadAsync(memory, ct).ConfigureAwait(false);
            if (read == 0)
            {
                return buffer.WrittenMemory;
            }

            buffer.Advance(read);
            if (buffer.WrittenCount > limit)
            {
                throw new DatabricksResultTooLargeException();
            }
        }
    }

    private static JsonDocument ParseJson(ReadOnlyMemory<byte> bytes)
    {
        try
        {
            return JsonDocument.Parse(bytes);
        }
        catch (JsonException)
        {
            throw Protocol("The response is not valid JSON.");
        }
    }

    // ---- request / response mapping ----

    private static string BuildBody(DatabricksStatementRequest request, DatabricksDataSourceOptions db, int commandTimeoutSeconds, bool externalLinks)
    {
        var waitTimeout = FormatWaitTimeout(request.WaitTimeout, commandTimeoutSeconds);
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream))
        {
            w.WriteStartObject();
            w.WriteString("statement", request.Statement);
            w.WriteString("warehouse_id", db.WarehouseId);
            w.WriteString("catalog", string.IsNullOrWhiteSpace(request.Catalog) ? db.Catalog : request.Catalog);
            w.WriteString("schema", string.IsNullOrWhiteSpace(request.Schema) ? db.Schema : request.Schema);
            w.WriteStartArray("parameters");
            if (!request.Parameters.IsDefault)
            {
                foreach (var p in request.Parameters)
                {
                    w.WriteStartObject();
                    w.WriteString("name", p.Name);
                    if (p.Value is null)
                    {
                        w.WriteNull("value");
                    }
                    else
                    {
                        w.WriteString("value", p.Value);
                    }

                    w.WriteString("type", p.Type);
                    w.WriteEndObject();
                }
            }

            w.WriteEndArray();
            w.WriteString("wait_timeout", waitTimeout);
            w.WriteString("on_wait_timeout", "CONTINUE");
            w.WriteString("disposition", externalLinks ? "EXTERNAL_LINKS" : "INLINE");
            w.WriteString("format", externalLinks ? "ARROW_STREAM" : "JSON_ARRAY");
            w.WriteNumber("byte_limit", externalLinks ? db.MaxStreamedBytes : db.ByteLimit);

            var queryTags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (request.QueryTags is not null)
            {
                foreach (var (k, v) in request.QueryTags)
                {
                    queryTags[k] = v;
                }
            }

            if (!string.IsNullOrWhiteSpace(request.Delegation?.CorrelationId) && !queryTags.ContainsKey("autheris_correlation_id"))
            {
                queryTags["autheris_correlation_id"] = request.Delegation.CorrelationId;
            }

            if (!string.IsNullOrWhiteSpace(request.Delegation?.TraceId) && !queryTags.ContainsKey("autheris_trace_id"))
            {
                queryTags["autheris_trace_id"] = request.Delegation.TraceId;
            }

            if (queryTags.Count > 0)
            {
                // The API takes an array of key/value objects with at most MaxQueryTags entries.
                w.WriteStartArray("query_tags");
                foreach (var (k, v) in queryTags.Take(MaxQueryTags))
                {
                    w.WriteStartObject();
                    w.WriteString("key", k);
                    w.WriteString("value", v);
                    w.WriteEndObject();
                }

                w.WriteEndArray();
            }

            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static string FormatWaitTimeout(TimeSpan requestedWait, int commandTimeoutSeconds)
    {
        var commandCap = TimeSpan.FromSeconds(Math.Max(0, commandTimeoutSeconds - 2));
        var candidate = requestedWait < commandCap ? requestedWait : commandCap;
        if (candidate > MaxWait)
        {
            candidate = MaxWait;
        }

        return candidate < MinWait
            ? "0s"
            : $"{((int)candidate.TotalSeconds).ToString(CultureInfo.InvariantCulture)}s";
    }

    private static string ReadStatementId(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("statement_id", out var el) || el.ValueKind != JsonValueKind.String ||
            el.GetString() is not { } id || !StatementIdRegex().IsMatch(id))
        {
            throw Protocol("The statement id has an invalid format.");
        }

        return id;
    }

    private static string ReadState(JsonElement root)
    {
        if (root.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.Object &&
            status.TryGetProperty("state", out var state) && state.ValueKind == JsonValueKind.String)
        {
            return state.GetString()!;
        }

        throw Protocol("The response has no statement state.");
    }

    private static bool IsInProgress(JsonElement root) => ReadState(root) is "PENDING" or "RUNNING";

    private static bool IsTerminalState(string state) => state is "SUCCEEDED" or "FAILED" or "CANCELED" or "CLOSED";

    /// <summary>
    /// The error class of a failed statement and the coarse service code. The SQL error class is the bracketed token that starts
    /// <c>status.error.message</c> (only the top-level class is kept); without it the validated service code, else <c>UNKNOWN</c>. Nothing else
    /// of the provider message is read.
    /// </summary>
    internal static (string ErrorClass, string ServiceCode) ReadFailure(JsonElement root)
    {
        if (!root.TryGetProperty("status", out var status) || status.ValueKind != JsonValueKind.Object ||
            !status.TryGetProperty("error", out var err) || err.ValueKind != JsonValueKind.Object)
        {
            return ("UNKNOWN", "UNKNOWN");
        }

        var serviceCode = err.TryGetProperty("error_code", out var codeEl) && codeEl.ValueKind == JsonValueKind.String &&
                          codeEl.GetString() is { } c && SqlIdentifierGuard.IsValidIdentifier(c, maxLength: 64, allowLeadingDigit: true)
            ? c
            : "UNKNOWN";
        if (err.TryGetProperty("message", out var messageEl) && messageEl.ValueKind == JsonValueKind.String &&
            messageEl.GetString() is { } message && TryReadLeadingErrorClass(message, out var topLevel))
        {
            return (topLevel, serviceCode);
        }

        return (serviceCode, serviceCode);
    }

    /// <summary>Reads <c>[CLASS]</c> or <c>[CLASS.SUB_CLASS]</c> at the very start of the text (token length at most 128) and returns the part before the first dot.</summary>
    internal static bool TryReadLeadingErrorClass(ReadOnlySpan<char> message, out string topLevel)
    {
        topLevel = string.Empty;
        if (message.Length < 3 || message[0] != '[')
        {
            return false;
        }

        var segmentStart = 1;
        var firstSegmentEnd = -1;
        for (var i = 1; i < message.Length && i <= 129; i++)
        {
            var ch = message[i];
            if (ch == '.' || ch == ']')
            {
                // A segment is [A-Z][A-Z0-9_]*, never empty.
                if (i == segmentStart)
                {
                    return false;
                }

                if (firstSegmentEnd < 0)
                {
                    firstSegmentEnd = i;
                }

                if (ch == ']')
                {
                    topLevel = message[1..firstSegmentEnd].ToString();
                    return true;
                }

                segmentStart = i + 1;
                continue;
            }

            var first = i == segmentStart;
            if (!(char.IsAsciiLetterUpper(ch) || (!first && (char.IsAsciiDigit(ch) || ch == '_'))))
            {
                return false;
            }
        }

        return false;
    }

    /// <summary>Throws the sanitised failure for a statement that did not succeed (only the validated error class is kept).</summary>
    private void EnsureSucceeded(JsonElement root)
    {
        var state = ReadState(root);
        switch (state)
        {
            case "SUCCEEDED":
                return;
            case "FAILED":
                var (errorClass, serviceCode) = ReadFailure(root);
                logger?.LogWarning("Databricks statement failed with service error code {ServiceErrorCode} and error class {ErrorClass}.", serviceCode, errorClass);
                throw new DatabricksStatementFailedException($"The Databricks statement failed (error code {errorClass}).") { ErrorClass = errorClass };
            case "CANCELED" or "CLOSED":
                throw new DatabricksStatementFailedException($"The Databricks statement ended in state {state}.");
            default:
                throw Protocol("The statement state is not recognised.");
        }
    }

    private async Task<DatabricksStatementResult> ReadResultAsync(DatabricksDataSourceOptions db, string token, string statementId, JsonElement root, DelegationContext? delegation, CancellationToken ct)
    {
        EnsureSucceeded(root);
        var columns = ReadColumns(root);
        var rows = new List<string?[]>();
        long dataBytes = 0;
        JsonElement? chunk = root.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object ? result : null;
        JsonDocument? chunkDoc = null;
        var lastIndex = 0;
        var chunkCount = 0;
        try
        {
            while (chunk is { } current)
            {
                if (current.TryGetProperty("external_links", out var links) && links.ValueKind != JsonValueKind.Null)
                {
                    throw Protocol("External links are not supported.");
                }

                AppendRows(current, rows, ref dataBytes, db.ByteLimit);

                if (ReadNextChunkIndex(current, statementId) is not { } index)
                {
                    break;
                }

                if (index <= lastIndex || ++chunkCount > MaxChunks)
                {
                    throw Protocol("The chunk sequence is invalid.");
                }

                lastIndex = index;
                var nextDoc = await SendAsync(db, token, HttpMethod.Get, $"/api/2.0/sql/statements/{statementId}/result/chunks/{index.ToString(CultureInfo.InvariantCulture)}", null, delegation, ct).ConfigureAwait(false);
                chunkDoc?.Dispose();
                chunkDoc = nextDoc;
                chunk = chunkDoc.RootElement;
            }
        }
        finally
        {
            chunkDoc?.Dispose();
        }

        if (ReadAnnouncedRowCount(root) is { } total && rows.Count < total)
        {
            throw Protocol("The result ended before the announced number of rows.");
        }

        return new DatabricksStatementResult(statementId, columns, rows);
    }

    /// <summary>The row total announced by the manifest, or null when the manifest does not carry one.</summary>
    private static long? ReadAnnouncedRowCount(JsonElement root) =>
        root.TryGetProperty("manifest", out var manifest) && manifest.ValueKind == JsonValueKind.Object &&
        manifest.TryGetProperty("total_row_count", out var el) && el.ValueKind != JsonValueKind.Null
            ? ReadOptionalCount(manifest, "total_row_count")
            : null;

    /// <summary>
    /// The index of the chunk that follows <paramref name="owner"/> (a result or an external link), or null at the end. Both announced
    /// forms are read: the relative link (with or without the <c>row_offset</c> query) and <c>next_chunk_index</c>; when both are present
    /// they must name the same chunk. The request path is always rebuilt from the index, never taken from the link.
    /// </summary>
    private static int? ReadNextChunkIndex(JsonElement owner, string statementId)
    {
        int? fromLink = owner.TryGetProperty("next_chunk_internal_link", out var link) && link.ValueKind != JsonValueKind.Null
            ? ParseChunkLink(link, statementId)
            : null;
        int? fromIndex = null;
        if (owner.TryGetProperty("next_chunk_index", out var indexEl) && indexEl.ValueKind != JsonValueKind.Null)
        {
            fromIndex = indexEl.TryGetInt32(out var n) && n >= 0 ? n : throw Protocol("The next chunk index is invalid.");
        }

        if (fromLink is { } l && fromIndex is { } i && l != i)
        {
            throw Protocol("The next chunk link and index disagree.");
        }

        return fromLink ?? fromIndex;
    }

    private static int ParseChunkLink(JsonElement link, string statementId)
    {
        // Only a relative link into this statement's own chunk path is followed; the request path is rebuilt from the index. The
        // documented link may carry one "?row_offset=<digits>" query, which is checked and ignored.
        var prefix = $"/api/2.0/sql/statements/{statementId}/result/chunks/";
        if (link.ValueKind != JsonValueKind.String || link.GetString() is not { } text ||
            !text.StartsWith(prefix, StringComparison.Ordinal))
        {
            throw Protocol("The next chunk link is not an allowed relative link.");
        }

        var rest = text.AsSpan(prefix.Length);
        var query = rest.IndexOf('?');
        var digits = query < 0 ? rest : rest[..query];
        if (digits.Length is 0 or > 6 || digits.ContainsAnyExcept("0123456789") ||
            (query >= 0 && !IsRowOffsetQuery(rest[(query + 1)..])))
        {
            throw Protocol("The next chunk link is not an allowed relative link.");
        }

        return int.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static bool IsRowOffsetQuery(ReadOnlySpan<char> query)
    {
        const string name = "row_offset=";
        return query.StartsWith(name, StringComparison.Ordinal) &&
               query.Length - name.Length is > 0 and <= 19 &&
               !query[name.Length..].ContainsAnyExcept("0123456789");
    }

    private static ImmutableArray<DatabricksColumn> ReadColumns(JsonElement root)
    {
        if (!root.TryGetProperty("manifest", out var manifest) || manifest.ValueKind != JsonValueKind.Object)
        {
            return ImmutableArray<DatabricksColumn>.Empty;
        }

        if (manifest.TryGetProperty("truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True)
        {
            throw new DatabricksResultTooLargeException();
        }

        var builder = ImmutableArray.CreateBuilder<DatabricksColumn>();
        if (manifest.TryGetProperty("schema", out var schema) && schema.TryGetProperty("columns", out var cols) && cols.ValueKind == JsonValueKind.Array)
        {
            foreach (var col in cols.EnumerateArray())
            {
                var name = col.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString()! : string.Empty;
                var type = col.TryGetProperty("type_name", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString()! : "STRING";
                int? precision = col.TryGetProperty("type_precision", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var pv) ? pv : null;
                int? scale = col.TryGetProperty("type_scale", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt32(out var sv) ? sv : null;
                builder.Add(new DatabricksColumn(name, type, precision, scale));
            }
        }

        return builder.ToImmutable();
    }

    private static void AppendRows(JsonElement chunk, List<string?[]> rows, ref long dataBytes, long byteLimit)
    {
        if (!chunk.TryGetProperty("data_array", out var data) || data.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (var row in data.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Array)
            {
                throw Protocol("A result row is not an array.");
            }

            var cells = new string?[row.GetArrayLength()];
            var i = 0;
            foreach (var cell in row.EnumerateArray())
            {
                var text = cell.ValueKind switch
                {
                    JsonValueKind.Null => null,
                    JsonValueKind.String => cell.GetString(),
                    _ => cell.GetRawText()
                };
                dataBytes += text is null ? 0 : Encoding.UTF8.GetByteCount(text);
                if (dataBytes > byteLimit)
                {
                    throw new DatabricksResultTooLargeException();
                }

                cells[i++] = text;
            }

            rows.Add(cells);
        }
    }

    private static DatabricksProviderException Config(string message) => new(DatabricksErrorCodes.Configuration, message);

    private static DatabricksProviderException Invalid(string message) => new(DatabricksErrorCodes.InvalidRequest, message);

    private static DatabricksProviderException Protocol(string message) => new(DatabricksErrorCodes.ProtocolViolation, message);
}
