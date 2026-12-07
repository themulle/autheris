namespace Autheris.Application.Common.Errors;

using System;
using System.Collections.Generic;

/// <summary>The client channels on which a registered error code can be returned.</summary>
[Flags]
public enum ErrorChannels
{
    None = 0,

    /// <summary>REST problem bodies (<c>application/problem+json</c> <c>code</c>).</summary>
    Rest = 1,

    /// <summary>GraphQL <c>errors[].extensions.code</c>.</summary>
    GraphQl = 2,

    /// <summary>MCP tool error envelopes.</summary>
    Mcp = 4,

    /// <summary>The governed SQL codes shared by WebSQL, REST data, MCP <c>query_sql</c> and the Trino protocol.</summary>
    Sql = 8,

    /// <summary>OData error bodies (<c>error.code</c>).</summary>
    OData = 16,

    /// <summary>Trino client protocol <c>error.errorName</c> and warning names.</summary>
    Trino = 32
}

/// <summary>
/// One registered error code: the code as emitted, the channels that emit it, its fixed client message (null when the text depends
/// on the client's own input) and, for a channel-specific spelling, the code with the same meaning on the other channels.
/// </summary>
public sealed record RegisteredErrorCode(string Code, ErrorChannels Channels, string? FixedMessage, string? Equivalent);

/// <summary>
/// The single registry of every error code a client channel can return. It backs MCP <c>lookup_error_code</c> and
/// <c>GET /api/v1/docs/errors/{code}</c>; an architecture test keeps it complete. It holds compile-time constants only.
/// </summary>
public interface IErrorCodeRegistry
{
    /// <summary>The registered code (case-insensitive match), or null.</summary>
    RegisteredErrorCode? Find(string? code);

    /// <summary>Every registered code.</summary>
    IReadOnlyCollection<RegisteredErrorCode> All { get; }
}
