namespace Autheris.Domain.Exceptions;

using Autheris.Domain.Common;

/// <summary>
/// Stable error codes for declarative HTTP endpoint operation argument validation.
/// </summary>
public static class HttpEndpointErrorCodes
{
    public const string RequiredArgumentMissing = "HTTP_REQUIRED_ARGUMENT_MISSING";
    public const string PageLimitExceeded = "HTTP_PAGE_LIMIT_EXCEEDED";
    public const string StagingLimitExceeded = "HTTP_STAGING_LIMIT_EXCEEDED";
}

/// <summary>
/// Raised fail-closed when a read of a declarative HTTP table omits a required path or query argument
/// or would otherwise leave an unexpanded template placeholder in the request URL.
/// </summary>
public sealed class HttpRequiredArgumentMissingException : GatewayInvalidQueryException
{
    public HttpRequiredArgumentMissingException(string message)
        : base(message, HttpEndpointErrorCodes.RequiredArgumentMissing)
    {
    }

    public HttpRequiredArgumentMissingException(string message, Exception innerException)
        : base(message, HttpEndpointErrorCodes.RequiredArgumentMissing, innerException)
    {
    }
}

/// <summary>
/// A paged read of an HTTP table ended at a limit of its <c>pagination</c> settings while the source still had rows. The read fails, because a
/// prefix of the table would answer counts, joins and filters wrongly. The text is built from the table and its settings only, so every channel shows it.
/// </summary>
public sealed class HttpTableLimitExceededException : GatewayInvalidQueryException
{
    private HttpTableLimitExceededException(string code, string hint) : base(TitleOf(code) + " " + hint, code) => Hint = hint;

    /// <summary>What to change; names the table and the settings.</summary>
    public string Hint { get; }

    /// <summary>The fixed first sentence of a code.</summary>
    public static string TitleOf(string code) => code == HttpEndpointErrorCodes.PageLimitExceeded
        ? "An HTTP table has more rows than its pagination settings read."
        : "An HTTP table is larger than its pagination settings allow to read.";

    /// <summary>More pages than <c>maxPages</c>.</summary>
    public static HttpTableLimitExceededException Pages(TableIdentifier table, int maxPages, int defaultPageSize) =>
        new(HttpEndpointErrorCodes.PageLimitExceeded, Raise("maxPages", table, FormattableString.Invariant($"maxPages {maxPages}, defaultPageSize {defaultPageSize}")));

    /// <summary>More rows than <c>maxStagedRows</c>.</summary>
    public static HttpTableLimitExceededException Rows(TableIdentifier table, int maxStagedRows) =>
        new(HttpEndpointErrorCodes.StagingLimitExceeded, Raise("maxStagedRows", table, FormattableString.Invariant($"maxStagedRows {maxStagedRows}")));

    /// <summary>More bytes than <c>maxStagedBytes</c>.</summary>
    public static HttpTableLimitExceededException Bytes(TableIdentifier table, long maxStagedBytes) =>
        new(HttpEndpointErrorCodes.StagingLimitExceeded, Raise("maxStagedBytes", table, FormattableString.Invariant($"maxStagedBytes {maxStagedBytes}")));

    private static string Raise(string setting, TableIdentifier table, string values) =>
        $"Raise {setting} in the pagination settings of the table '{table}' ({values}).";
}

/// <summary>
/// The upstream of a declarative HTTP table answered with a non-success status. Carries only the numeric status (stable code
/// <see cref="Code"/>); the upstream body, headers, URL and argument values are never part of the message.
/// Derives from <see cref="System.Net.Http.HttpRequestException"/> so handlers that react to the status (for example a 404 of a path lookup) keep working.
/// </summary>
public sealed class HttpUpstreamException : System.Net.Http.HttpRequestException
{
    public const string Code = "HTTP_UPSTREAM_ERROR";

    public HttpUpstreamException(System.Net.HttpStatusCode statusCode)
        : base(FixedMessage((int)statusCode), inner: null, statusCode: statusCode)
    {
    }

    /// <summary>The numeric upstream status.</summary>
    public int UpstreamStatus => (int)(StatusCode ?? 0);

    /// <summary>The one message of the code: the numeric status only.</summary>
    public static string FixedMessage(int upstreamStatus) =>
        $"The upstream HTTP API answered with status {upstreamStatus.ToString(System.Globalization.CultureInfo.InvariantCulture)}.";
}
