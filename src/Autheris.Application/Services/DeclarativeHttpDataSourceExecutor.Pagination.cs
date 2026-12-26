namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class DeclarativeHttpDataSourceExecutor
{
    private static bool IsConfiguredPaginationParameter(HttpEndpointDescriptor descriptor, string normalizedName)
    {
        if (descriptor.Pagination is not { Strategy: not HttpPaginationStrategy.None } pagination)
        {
            return false;
        }

        var effectivePageParam = pagination.Strategy switch
        {
            HttpPaginationStrategy.OffsetLimit => pagination.PageParamName ?? "offset",
            HttpPaginationStrategy.PageNumber => pagination.PageParamName ?? "page",
            HttpPaginationStrategy.Cursor => pagination.PageParamName ?? "cursor",
            _ => pagination.PageParamName
        };

        if (!string.IsNullOrWhiteSpace(effectivePageParam) &&
            string.Equals(NormalizeParameterName(effectivePageParam), normalizedName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var effectiveSizeParam = pagination.Strategy switch
        {
            HttpPaginationStrategy.OffsetLimit => pagination.SizeParamName ?? "limit",
            HttpPaginationStrategy.PageNumber => pagination.SizeParamName ?? "size",
            _ => pagination.SizeParamName
        };

        return !string.IsNullOrWhiteSpace(effectiveSizeParam) &&
               string.Equals(NormalizeParameterName(effectiveSizeParam), normalizedName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The time limit a page has of its own; null when none was declared (<see cref="HttpEndpointDescriptor.Timeout"/>).</summary>
    internal static TimeSpan? DeclaredPageTimeout(HttpEndpointDescriptor descriptor) =>
        descriptor.Timeout > TimeSpan.Zero && descriptor.Timeout != HttpEndpointDescriptor.DefaultTimeout ? descriptor.Timeout : null;

    /// <summary>True when a later page ends the data (<see cref="HttpPageRows.Judge"/>); an answer that is something else fails.</summary>
    private bool EndsTheData(JsonElement root, HttpEndpointDescriptor descriptor, DataSourceExecutionContext context, int page, bool pagesAreLists)
    {
        var verdict = HttpPageRows.Judge(root, descriptor, pagesAreLists);
        if (verdict != HttpPageVerdict.OtherAnswer)
        {
            return verdict == HttpPageVerdict.End;
        }

        _logger.LogWarning("Page {Page} of table '{Table}' has no rows and is not a plain end of the data.", page + 1, context.Metadata.Identifier);
        throw new Autheris.Domain.Exceptions.HttpUpstreamException(HttpStatusCode.BadGateway);
    }

    /// <summary>
    /// True for 404 on a page after a full one: a source that counts pages can say so that the page does not exist. The first page, and a page that a
    /// link or cursor named, have to exist.
    /// </summary>
    private bool IsPastTheLastPage(HttpResponseMessage response, int page, bool countsPages, DataSourceExecutionContext context)
    {
        if (response.StatusCode != HttpStatusCode.NotFound || page == 0 || !countsPages)
        {
            return false;
        }

        _logger.LogDebug("Page {Page} of table '{Table}' does not exist (404); the data ends with the page before.", page + 1, context.Metadata.Identifier);
        return true;
    }

    /// <summary>
    /// Asks the source for the page after <c>maxPages</c> full ones. No rows, the last page again or 404 mean that the table is complete. Rows, and
    /// every other failure of this request, mean that it may not be: the caller then reports the page limit, which is what the operator can change.
    /// </summary>
    private async Task<bool> HasRowsAfterTheLimitAsync(
        HttpClient client,
        HttpEndpointDescriptor descriptor,
        HttpPaginationConfig config,
        DataSourceExecutionContext context,
        int pageIndex,
        bool pagesAreLists,
        string? lastFingerprint,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (DeclaredPageTimeout(descriptor) is { } limit)
        {
            timeoutCts.CancelAfter(limit);
        }

        try
        {
            var url = BuildPageUrl(descriptor, config, context, pageIndex, currentCursor: null);
            await ValidateDestinationUrl(url, timeoutCts.Token);
            using var response = await SendWithAuthAndRetryAsync(client, () => new HttpRequestMessage(new HttpMethod(descriptor.Method ?? "GET"), url), descriptor, context, timeoutCts.Token);
            if (IsPastTheLastPage(response, config.MaxPages, countsPages: true, context))
            {
                return false;
            }

            ThrowIfUpstreamFailed(response);
            await using var stream = await response.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var jsonDoc = await JsonDocument.ParseAsync(stream, cancellationToken: timeoutCts.Token);
            if (EndsTheData(jsonDoc.RootElement, descriptor, context, config.MaxPages, pagesAreLists))
            {
                return false;
            }

            var rows = ExtractRowsFromJson(jsonDoc.RootElement, descriptor.JsonRootPath);
            return rows.Count > 0
                && !string.Equals(HttpRowFingerprint.Compute(rows[0], context.Metadata.PrimaryKeyColumns, descriptor.PrimaryKeyField), lastFingerprint, StringComparison.Ordinal);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested
            && ex is HttpRequestException or OperationCanceledException or JsonException or IOException
                or Autheris.Domain.Exceptions.GatewaySecurityException { ErrorCode: ResponseSizeLimitingHandler.ErrorCode })
        {
            _logger.LogWarning(ex, "The page after the page limit of table '{Table}' could not be read.", context.Metadata.Identifier);
            return true;
        }
    }
}
