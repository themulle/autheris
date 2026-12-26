namespace Autheris.Api.Errors;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Errors;
using Autheris.Application.Mcp.Services;
using Autheris.Application.OData;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The one registry of the error codes every client channel returns: REST (<see cref="ApiErrorCodes"/> and the code sets it
/// registers), governed SQL (<see cref="GovernedSqlErrorCodes"/>), GraphQL (the codes and fixed texts of
/// <see cref="ErrorSanitizingFilter"/>), MCP (<see cref="McpErrorCodes"/>), OData (<see cref="ODataErrorCodes"/>) and the Trino
/// client protocol (<see cref="TrinoErrorNames"/>). Built once from compile-time constants; lookups are case-insensitive.
/// </summary>
public sealed class ErrorCodeRegistry : IErrorCodeRegistry
{
    /// <summary>The Trino client protocol error and warning names the gateway answers (standard Trino names plus the row-limit warning).</summary>
    public static IReadOnlyList<string> TrinoErrorNames { get; } =
    [
        "SYNTAX_ERROR",
        "PERMISSION_DENIED",
        "NOT_SUPPORTED",
        "USER_CANCELED",
        "EXCEEDED_TIME_LIMIT",
        "QUERY_QUEUE_FULL",
        "GENERIC_INTERNAL_ERROR",
        "AUTHERIS_ROW_LIMIT",
        "AUTHERIS_STALE_DATA",
        "NOT_FOUND",
        "SCHEMA_NOT_FOUND",
        "TABLE_NOT_FOUND",
        "MISSING_CATALOG_NAME",
        "MISSING_SCHEMA_NAME",
        "TYPE_MISMATCH",
        "INVALID_LITERAL",
        "AMBIGUOUS_NAME",
        "INVALID_ARGUMENTS",
        "TOO_MANY_ARGUMENTS",
        "INVALID_PARAMETER_USAGE",
        "STACK_OVERFLOW"
    ];

    private static readonly Dictionary<string, string> TrinoEquivalents = new(StringComparer.Ordinal)
    {
        ["SYNTAX_ERROR"] = GovernedSqlErrorCodes.SyntaxError,
        ["PERMISSION_DENIED"] = GovernedSqlErrorCodes.PolicyDenied,
        ["EXCEEDED_TIME_LIMIT"] = ApiErrorCodes.GatewayTimeout,
        ["QUERY_QUEUE_FULL"] = ApiErrorCodes.TooManyRequests,
        ["NOT_SUPPORTED"] = ApiErrorCodes.NotImplemented,
        ["GENERIC_INTERNAL_ERROR"] = ApiErrorCodes.InternalError
    };

    private static readonly Dictionary<string, string> TrinoMessages = new(StringComparer.Ordinal)
    {
        ["USER_CANCELED"] = "The query was canceled.",
        ["AUTHERIS_ROW_LIMIT"] = "The result was truncated at the gateway row limit.",
        ["AUTHERIS_STALE_DATA"] = "A data product could not be refreshed; its rows are older than its load mode allows."
    };

    public static ErrorCodeRegistry Instance { get; } = new();

    private readonly FrozenDictionary<string, RegisteredErrorCode> _entries;

    private ErrorCodeRegistry()
    {
        var builder = new Dictionary<string, Builder>(StringComparer.OrdinalIgnoreCase);

        foreach (var code in GovernedSqlCodes())
        {
            Add(builder, code, ErrorChannels.Sql, GovernedSqlErrorCodes.FixedMessage(code));
        }

        foreach (var code in ApiErrorCodes.RegisteredCodes)
        {
            Add(builder, code, ErrorChannels.Rest, null);
        }

        foreach (var code in ErrorSanitizingFilter.ClientCodes)
        {
            Add(builder, code, ErrorChannels.GraphQl, ErrorSanitizingFilter.FixedClientMessage(code));
        }

        foreach (var code in McpErrorCodes.All)
        {
            Add(builder, code, ErrorChannels.Mcp, McpErrorCodes.FixedMessage(code));
        }

        foreach (var code in StringConstants(typeof(ODataErrorCodes)))
        {
            Add(builder, code, ErrorChannels.OData, ODataErrorCodes.FixedMessage(code), ODataErrorCodes.Equivalents.GetValueOrDefault(code));
        }

        foreach (var code in TrinoErrorNames)
        {
            Add(builder, code, ErrorChannels.Trino, TrinoMessages.GetValueOrDefault(code), TrinoEquivalents.GetValueOrDefault(code));
        }

        // Codes written by dedicated writers outside the code classes above.
        Add(builder, Autheris.Application.Sql.Materialization.WebSqlMaterializationExpiredException.ErrorCode, ErrorChannels.Rest,
            "The materialized result handle expired, was evicted or was invalidated.");
        Add(builder, Autheris.Application.Runtime.Jobs.Services.AsyncJobResultUnavailableException.Code, ErrorChannels.Rest,
            "The job result is not available on this node.");
        Add(builder, Autheris.Application.Sql.Services.WebSqlStatementClusterStore.ResultNodeLocalCode, ErrorChannels.Rest | ErrorChannels.Trino,
            Autheris.Application.Sql.Services.WebSqlStatementClusterStore.ResultNodeLocalMessage);
        Add(builder, Autheris.Application.Sql.Services.WebSqlStatementManager.ResultReleasedCode, ErrorChannels.Rest | ErrorChannels.Trino,
            Autheris.Application.Sql.Services.WebSqlStatementManager.ResultReleasedMessage);
        Add(builder, Autheris.Application.Analytics.Semantic.SemanticWebSqlParser.TimeGrainNotAllowedCode, ErrorChannels.Sql,
            "The requested time grain is not allowed for the selected metrics or time dimension.");

        _entries = builder.Values
            .Select(b => new RegisteredErrorCode(b.Code, b.Channels, b.FixedMessage, b.Equivalent))
            .ToFrozenDictionary(e => e.Code, StringComparer.OrdinalIgnoreCase);
    }

    public IReadOnlyCollection<RegisteredErrorCode> All => _entries.Values;

    public RegisteredErrorCode? Find(string? code) =>
        string.IsNullOrWhiteSpace(code) ? null : _entries.GetValueOrDefault(code.Trim());

    /// <summary>Whether <paramref name="code"/> is registered (case-insensitive).</summary>
    public bool Contains(string? code) => Find(code) is not null;

    private static void Add(Dictionary<string, Builder> builder, string code, ErrorChannels channel, string? fixedMessage, string? equivalent = null)
    {
        if (!builder.TryGetValue(code, out var entry))
        {
            entry = new Builder(code);
            builder[code] = entry;
        }

        entry.Channels |= channel;
        entry.FixedMessage ??= fixedMessage;
        if (equivalent is not null && !string.Equals(equivalent, code, StringComparison.OrdinalIgnoreCase))
        {
            entry.Equivalent ??= equivalent;
        }
    }

    private static IEnumerable<string> GovernedSqlCodes() => StringConstants(typeof(GovernedSqlErrorCodes));

    // Codes only: the message constants of a code class (names ending in "Message") are not codes.
    private static IEnumerable<string> StringConstants(Type type) =>
        type.GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string) && !f.Name.EndsWith("Message", StringComparison.Ordinal))
            .Select(f => (string)f.GetRawConstantValue()!);

    private sealed class Builder(string code)
    {
        public string Code { get; } = code;
        public ErrorChannels Channels { get; set; }
        public string? FixedMessage { get; set; }
        public string? Equivalent { get; set; }
    }
}
