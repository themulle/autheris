namespace Autheris.Application.OData;

using System.Collections.Generic;

/// <summary>
/// The error codes of the OData surface (the <c>error.code</c> member of an OData error body). They are UPPER_SNAKE like the codes of the
/// other channels; <see cref="Equivalents"/> names the code of the same meaning on REST, GraphQL and MCP where it differs. Messages are
/// fixed: no table, column, native type or exception text reaches an OData client.
/// </summary>
public static class ODataErrorCodes
{
    public const string InvalidQueryOption = "INVALID_QUERY_OPTION";
    public const string TooManyRequests = "TOO_MANY_REQUESTS";
    public const string NotImplemented = "NOT_IMPLEMENTED";
    public const string UnsupportedColumnType = "UNSUPPORTED_COLUMN_TYPE";
    public const string ResponseTooLarge = "RESPONSE_TOO_LARGE";
    public const string ClientClosedRequest = "CLIENT_CLOSED_REQUEST";
    public const string ExecutionTimeout = "GATEWAY_TIMEOUT";
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";
    public const string MethodNotAllowed = "METHOD_NOT_ALLOWED";
    public const string ResourceNotFound = "RESOURCE_NOT_FOUND";
    public const string AccessDenied = "ACCESS_DENIED";
    public const string NotAcceptable = "NOT_ACCEPTABLE";

    /// <summary>The one answer for an entity set that is hidden from the caller or does not exist, in every environment.</summary>
    public const string AccessDeniedMessage = "Access denied.";

    /// <summary>A query option or a value the executor rejected; names no property, column or table.</summary>
    public const string InvalidQueryMessage = "A query option is invalid or references a property that does not exist or is not accessible.";

    public const string TooManyRequestsMessage = "Too many concurrent reads. Retry later.";

    public const string NotImplementedMessage = "The requested query option or data source capability is not supported by this service.";

    /// <summary>A selected column has a type the OData surface cannot serialize; neither the column nor its native type is named.</summary>
    public const string UnsupportedColumnTypeMessage = "A selected column has a data type that is not supported over OData. Exclude it with $select.";

    public const string UnauthorizedMessage = "Authentication is required.";

    /// <summary>The code with the same meaning on REST, GraphQL and MCP where it differs from the OData code, for the error-code registry.</summary>
    public static IReadOnlyDictionary<string, string> Equivalents { get; } = new Dictionary<string, string>(System.StringComparer.Ordinal)
    {
        [UnsupportedColumnType] = "NOT_IMPLEMENTED"
    };

    /// <summary>
    /// The fixed message of a code for a failure raised by the executor. Option-validation answers of the same code may instead
    /// name the client's own query option (never a column, table or native type the client did not send).
    /// </summary>
    public static string? FixedMessage(string code) => code switch
    {
        InvalidQueryOption => InvalidQueryMessage,
        TooManyRequests => TooManyRequestsMessage,
        NotImplemented => NotImplementedMessage,
        UnsupportedColumnType => UnsupportedColumnTypeMessage,
        ResponseTooLarge => "The response exceeds the size limit. Narrow it with $select or a smaller $top.",
        ClientClosedRequest => "The client closed the request.",
        ExecutionTimeout => "The query exceeded the execution time limit. Narrow the query or check database locks.",
        ServiceUnavailable => "The data source is temporarily unavailable. Retry later.",
        MethodNotAllowed => "OData $batch requests are not permitted. The gateway OData surface is strictly read-only.",
        ResourceNotFound => "The requested entity set was not found.",
        AccessDenied => AccessDeniedMessage,
        NotAcceptable => "The requested format is not supported. Use application/json or application/vnd.apache.parquet.",
        _ => null
    };
}
