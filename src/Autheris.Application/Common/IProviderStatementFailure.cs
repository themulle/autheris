namespace Autheris.Application.Common;

/// <summary>
/// A provider failure of an executed statement that comes from a provider facade which is not an ADO.NET provider (for example the
/// Databricks REST facade). It is sanitized exactly like a <see cref="System.Data.Common.DbException"/>: the caller only ever sees a stable
/// code and message, never the provider text or <see cref="ErrorClass"/>.
/// </summary>
public interface IProviderStatementFailure
{
    /// <summary>The provider's validated error class token (server-side logging and classification only), or null.</summary>
    string? ErrorClass { get; }
}
