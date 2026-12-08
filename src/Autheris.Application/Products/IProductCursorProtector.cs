namespace Autheris.Application.Products;

/// <summary>
/// Encrypts and authenticates the continuation cursor of a product listing, so a caller can neither read the scan position it
/// carries nor forge one. Implementations must never fall back to an unprotected form.
/// </summary>
public interface IProductCursorProtector
{
    string Protect(string payload);

    /// <summary>Returns false for a tampered, foreign or otherwise unreadable cursor.</summary>
    bool TryUnprotect(string cursor, out string payload);
}
