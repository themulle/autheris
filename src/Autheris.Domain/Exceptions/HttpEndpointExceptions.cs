namespace Autheris.Domain.Exceptions;

/// <summary>
/// Stable error codes for declarative HTTP endpoint operation argument validation.
/// </summary>
public static class HttpEndpointErrorCodes
{
    public const string RequiredArgumentMissing = "HTTP_REQUIRED_ARGUMENT_MISSING";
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
