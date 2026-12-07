namespace Autheris.Application.OData;

using System.Collections.Generic;

/// <summary>
/// The error codes of the OData surface (the <c>error.code</c> member of an OData error body). The PascalCase codes are the
/// documented OData wire contract (<c>docs/openapi/odata-v4-openapi.yaml</c>) and stay as they are; <see cref="Equivalents"/>
/// names the code with the same meaning on the other channels. Messages are fixed: no table, column, native type or exception
/// text reaches an OData client.
/// </summary>
public static class ODataErrorCodes
{
    public const string InvalidQueryOption = "InvalidQueryOption";
    public const string TooManyRequests = "TooManyRequests";
    public const string NotImplemented = "NotImplemented";
    public const string UnsupportedColumnType = "UnsupportedColumnType";
    public const string ResponseTooLarge = "ResponseTooLarge";
    public const string ClientClosedRequest = "ClientClosedRequest";
    public const string ExecutionTimeout = "ExecutionTimeout";
    public const string ServiceUnavailable = "ServiceUnavailable";
    public const string MethodNotAllowed = "MethodNotAllowed";
    public const string NotFound = "NotFound";
    public const string ResourceNotFound = "ResourceNotFound";

    /// <summary>A query option or a value the executor rejected; names no property, column or table.</summary>
    public const string InvalidQueryMessage = "A query option is invalid or references a property that does not exist or is not accessible.";

    public const string TooManyRequestsMessage = "Too many concurrent reads. Retry later.";

    public const string NotImplementedMessage = "The requested query option or data source capability is not supported by this service.";

    /// <summary>A selected column has a type the OData surface cannot serialize; neither the column nor its native type is named.</summary>
    public const string UnsupportedColumnTypeMessage = "A selected column has a data type that is not supported over OData. Exclude it with $select.";

    public const string UnauthorizedMessage = "Authentication is required.";

    /// <summary>The code with the same meaning on REST, GraphQL and MCP, for the error-code registry.</summary>
    public static IReadOnlyDictionary<string, string> Equivalents { get; } = new Dictionary<string, string>(System.StringComparer.Ordinal)
    {
        [InvalidQueryOption] = "INVALID_QUERY_OPTION",
        [TooManyRequests] = "TOO_MANY_REQUESTS",
        [NotImplemented] = "NOT_IMPLEMENTED",
        [UnsupportedColumnType] = "NOT_IMPLEMENTED",
        [ResponseTooLarge] = "RESPONSE_TOO_LARGE",
        [ExecutionTimeout] = "GATEWAY_TIMEOUT",
        [ServiceUnavailable] = "SERVICE_UNAVAILABLE",
        [NotFound] = "RESOURCE_NOT_FOUND",
        [ResourceNotFound] = "RESOURCE_NOT_FOUND"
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
        NotFound or ResourceNotFound => "The requested entity set was not found.",
        _ => null
    };
}
