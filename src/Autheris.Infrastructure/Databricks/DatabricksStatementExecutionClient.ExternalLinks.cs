namespace Autheris.Infrastructure.Databricks;

using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Autheris.Domain.Options;

/// <summary>
/// Opt-in <c>EXTERNAL_LINKS</c> / <c>ARROW_STREAM</c> result transfer (#2006). The statement runs exactly like an INLINE one; the
/// succeeded response is turned into a <see cref="DatabricksResultStream"/> after the manifest totals were checked against the
/// budgets, so an oversized result fails before any chunk is downloaded. Follow-up chunks are requested only through the validated
/// relative chunk link (the URL is rebuilt from the configured host and the index), never through a server-supplied URL.
/// </summary>
public sealed partial class DatabricksStatementExecutionClient
{
    /// <summary>Runs the statement with <c>EXTERNAL_LINKS</c> and returns the stream of its Arrow record batches.</summary>
    internal Task<DatabricksResultStream> ExecuteStreamingAsync(DatabricksStatementRequest request, CancellationToken ct) =>
        RunStatementAsync(request, externalLinks: true, OpenStreamAsync, ct);

    private void EnsureExternalLinksConfigured(DatabricksDataSourceOptions db)
    {
        if (externalLinkFetcher is null)
        {
            throw Config("External result links are configured but the download client is not registered.");
        }

        if (db.ExternalLinkAllowedHosts is not { Count: > 0 })
        {
            throw Config("External result links require at least one allowed storage host.");
        }
    }

    private async Task<DatabricksResultStream> OpenStreamAsync(StatementContext context, JsonElement root, CancellationToken ct)
    {
        EnsureSucceeded(root);
        var db = context.Db;
        ImmutableArray<DatabricksColumn> columns;
        List<DatabricksExternalLink> firstLinks;
        try
        {
            columns = ReadColumns(root);
            CheckManifest(root, db);
            firstLinks = root.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object
                ? ReadExternalLinks(result, context.StatementId)
                : [];
            EnsureLinksForAnnouncedRows(root, firstLinks);
        }
        catch (DatabricksProviderException)
        {
            // A result that cannot be streamed within the budgets ends the statement on Databricks as well.
            await TryCancelAsync(db, context.Token, context.StatementId, context.Delegation).ConfigureAwait(false);
            throw;
        }

        var settings = new DatabricksStreamSettings(
            db.ExternalLinkAllowedHosts,
            db.MaxStreamedBytes,
            db.MaxStreamedRows,
            MaxChunks,
            TimeSpan.FromSeconds(context.CommandTimeoutSeconds),
            _time,
            db.ExternalLinkPrefetchChunks,
            inFlightBudget,
            ReadAnnouncedRowCount(root));
        return new DatabricksResultStream(
            context.StatementId,
            columns,
            firstLinks,
            settings,
            externalLinkFetcher!,
            (index, ct) => FetchChunkLinksAsync(context, index, ct),
            () => TryCancelAsync(db, context.Token, context.StatementId, context.Delegation));
    }

    private async Task<IReadOnlyList<DatabricksExternalLink>> FetchChunkLinksAsync(StatementContext context, int index, CancellationToken ct)
    {
        using var doc = await SendAsync(
            context.Db,
            context.Token,
            HttpMethod.Get,
            $"/api/2.0/sql/statements/{context.StatementId}/result/chunks/{index.ToString(CultureInfo.InvariantCulture)}",
            null,
            context.Delegation,
            ct).ConfigureAwait(false);
        return ReadExternalLinks(doc.RootElement, context.StatementId);
    }

    /// <summary>A statement that announces rows but returned no link at all has lost its result.</summary>
    private static void EnsureLinksForAnnouncedRows(JsonElement root, List<DatabricksExternalLink> firstLinks)
    {
        if (firstLinks.Count == 0 && ReadAnnouncedRowCount(root) > 0)
        {
            throw Protocol("The result ended before the announced number of rows.");
        }
    }

    /// <summary>The announced totals must fit the budgets before the first chunk is requested.</summary>
    private static void CheckManifest(JsonElement root, DatabricksDataSourceOptions db)
    {
        if (!root.TryGetProperty("manifest", out var manifest) || manifest.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        if (manifest.TryGetProperty("format", out var format) && format.ValueKind != JsonValueKind.Null &&
            !(format.ValueKind == JsonValueKind.String && format.ValueEquals("ARROW_STREAM")))
        {
            throw Protocol("The result format is not ARROW_STREAM.");
        }

        if (ReadOptionalCount(manifest, "total_byte_count") > db.MaxStreamedBytes ||
            ReadOptionalCount(manifest, "total_row_count") > db.MaxStreamedRows)
        {
            throw new DatabricksResultTooLargeException();
        }
    }

    private static List<DatabricksExternalLink> ReadExternalLinks(JsonElement container, string statementId)
    {
        if (container.ValueKind != JsonValueKind.Object)
        {
            throw Protocol("A result chunk is not an object.");
        }

        if (container.TryGetProperty("data_array", out var data) && data.ValueKind != JsonValueKind.Null)
        {
            throw Protocol("Inline rows are not expected with external links.");
        }

        if (!container.TryGetProperty("external_links", out var links) || links.ValueKind == JsonValueKind.Null)
        {
            return [];
        }

        if (links.ValueKind != JsonValueKind.Array)
        {
            throw Protocol("The external links are not an array.");
        }

        var result = new List<DatabricksExternalLink>(links.GetArrayLength());
        foreach (var link in links.EnumerateArray())
        {
            result.Add(ReadExternalLink(link, statementId));
        }

        return result;
    }

    private static DatabricksExternalLink ReadExternalLink(JsonElement link, string statementId)
    {
        if (link.ValueKind != JsonValueKind.Object ||
            !link.TryGetProperty("chunk_index", out var chunkEl) || !chunkEl.TryGetInt32(out var chunkIndex) || chunkIndex < 0 ||
            !link.TryGetProperty("external_link", out var urlEl) || urlEl.ValueKind != JsonValueKind.String ||
            !Uri.TryCreate(urlEl.GetString(), UriKind.Absolute, out var url) ||
            !link.TryGetProperty("expiration", out var expiryEl) || expiryEl.ValueKind != JsonValueKind.String ||
            !DateTimeOffset.TryParse(expiryEl.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiration))
        {
            throw Protocol("An external link is malformed.");
        }

        var next = ReadNextChunkIndex(link, statementId);

        return new DatabricksExternalLink(
            chunkIndex,
            ReadOptionalCount(link, "row_count"),
            ReadOptionalCount(link, "byte_count"),
            url,
            expiration,
            ReadLinkHeaders(link),
            next);
    }

    private static List<KeyValuePair<string, string>> ReadLinkHeaders(JsonElement link)
    {
        if (!link.TryGetProperty("http_headers", out var headers) || headers.ValueKind == JsonValueKind.Null)
        {
            return [];
        }

        if (headers.ValueKind != JsonValueKind.Object)
        {
            throw Protocol("An external link is malformed.");
        }

        var result = new List<KeyValuePair<string, string>>();
        foreach (var header in headers.EnumerateObject())
        {
            if (header.Value.ValueKind != JsonValueKind.String)
            {
                throw Protocol("An external link is malformed.");
            }

            result.Add(new KeyValuePair<string, string>(header.Name, header.Value.GetString()!));
        }

        return result;
    }

    /// <summary>A non-negative count, 0 when absent; anything else is a protocol violation.</summary>
    private static long ReadOptionalCount(JsonElement owner, string name)
    {
        if (!owner.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null)
        {
            return 0;
        }

        return el.TryGetInt64(out var value) && value >= 0 ? value : throw Protocol($"The result field {name} is invalid.");
    }
}
