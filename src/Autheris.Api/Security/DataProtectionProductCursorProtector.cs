using Autheris.Application.Products;
using Microsoft.AspNetCore.DataProtection;

namespace Autheris.Api.Security;

/// <summary>
/// ASP.NET Data Protection based protector for product listing cursors: the payload is encrypted and authenticated, and any cursor that
/// cannot be unprotected is refused. There is no unprotected fallback.
/// </summary>
public sealed class DataProtectionProductCursorProtector : IProductCursorProtector
{
    private readonly IDataProtector _protector;

    public DataProtectionProductCursorProtector(IDataProtectionProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        _protector = provider.CreateProtector("Autheris.Products.DiscoveryCursor.v1");
    }

    public string Protect(string payload)
    {
        ArgumentException.ThrowIfNullOrEmpty(payload);
        return Autheris.Application.Security.GatewayMintedValues.Mark(_protector.Protect(payload));
    }

    public bool TryUnprotect(string cursor, out string payload)
    {
        payload = string.Empty;
        if (string.IsNullOrEmpty(cursor) || cursor.Length > MaxCursorLength)
        {
            return false;
        }

        try
        {
            payload = _protector.Unprotect(cursor);
            return true;
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or FormatException or ArgumentException
                                       or InvalidOperationException)
        {
            // every refusal looks the same to the caller: a cursor that cannot be opened is simply not a valid cursor
            return false;
        }
    }

    private const int MaxCursorLength = 1024;
}
