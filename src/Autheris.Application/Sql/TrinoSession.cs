namespace Autheris.Application.Sql;

using System;
using Autheris.Application.Sql.Errors;

/// <summary>The session a Trino client declares with its request headers. It selects defaults and labels, never rights.</summary>
/// <param name="Catalog">Default catalog of unqualified names.</param>
/// <param name="Schema">Default schema of unqualified names.</param>
/// <param name="User">The authenticated caller as <c>current_user</c> reports it.</param>
/// <param name="Source">The client name (<c>X-Trino-Source</c>), recorded in the audit.</param>
public sealed record TrinoSession(string? Catalog = null, string? Schema = null, string? User = null, string? Source = null)
{
    /// <summary>Longest client name kept for the audit.</summary>
    public const int MaxSourceLength = 128;

    public static readonly TrinoSession Empty = new();

    /// <summary>The value of <c>version()</c>: the gateway version, not a Trino version.</summary>
    public static readonly string GatewayVersion = typeof(TrinoSession).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>True when the client asks for the output columns of the statement (<c>DESCRIBE OUTPUT</c>) instead of its rows.</summary>
    public bool DescribeOutput { get; init; }
}

/// <summary>A metadata statement outside the supported shapes. The message is fixed text, so the client may see it.</summary>
public sealed class TrinoMetadataNotSupportedException(string message) : NotSupportedException(message);

/// <summary>A failure of a Trino statement that carries the Trino error name; the message holds only names the client sent.</summary>
public sealed class TrinoStatementException : Exception
{
    public TrinoStatementException(string errorName, string message)
        : base(message) => ErrorName = errorName;

    public string ErrorName { get; }

    public SqlFailureKind Kind => ErrorName == "NOT_SUPPORTED" ? SqlFailureKind.NotSupported : SqlFailureKind.InvalidQuery;

    internal static TrinoStatementException NotSupported(string what) => new("NOT_SUPPORTED", $"{what} is not supported by this gateway.");

    /// <summary>One answer for a table that does not exist, is hidden or has no readable column.</summary>
    internal static TrinoStatementException TableNotFound(string name) =>
        new("TABLE_NOT_FOUND", $"Table '{name}' does not exist or is not accessible.");

    /// <summary>One answer for a schema that does not exist or is hidden.</summary>
    internal static TrinoStatementException SchemaNotFound(string name) =>
        new("SCHEMA_NOT_FOUND", $"Schema '{name}' does not exist or is not accessible.");
}
