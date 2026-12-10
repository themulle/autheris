namespace Autheris.Domain.Exceptions;

/// <summary>
/// A stored enum column holds a value outside its persisted vocabulary (unknown, differently cased or numeric). The read fails
/// closed instead of mapping the row to a default. The message names the column only and never contains the stored value; there
/// is no inner exception, so the value cannot leak through <see cref="Exception.ToString"/> or logs.
/// </summary>
public sealed class StoredValueIntegrityException : GatewaySecurityException
{
    public const string Code = "STORED_VALUE_INVALID";

    public StoredValueIntegrityException(string column)
        : base($"A stored value of {column} is not part of its vocabulary; the operation was refused.", Code)
    {
        Column = column;
    }

    /// <summary>The <c>TABLE.column</c> whose stored value was refused (schema metadata, never row data).</summary>
    public string Column { get; }
}
