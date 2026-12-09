namespace Autheris.Application.Common.Paging;

using System;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Resolves the shared cursor signing key (<c>Gateway:RestApi:BulkStream:SigningKey</c>). Development without a configured
/// key gets an instance-local ephemeral key; every other environment fails on a missing, placeholder or short key.
/// Consumers derive their own purpose subkey so cursors of different kinds never verify each other.
/// </summary>
public static class CursorSigningKeyResolver
{
    /// <summary>Resolves the configured key from the gateway options.</summary>
    public static byte[] Resolve(GatewayOptions? options, IHostEnvironment? environment, ILogger? logger = null) =>
        Resolve(options?.RestApi?.BulkStream?.SigningKey, environment, logger);

    /// <summary>Resolves the key from its raw configured value.</summary>
    public static byte[] Resolve(string? rawKey, IHostEnvironment? environment, ILogger? logger = null)
    {
        if (environment?.IsDevelopment() == true)
        {
            if (string.IsNullOrWhiteSpace(rawKey))
            {
                logger?.LogWarning(
                    "Gateway:RestApi:BulkStream:SigningKey is not configured; using an instance-local ephemeral key in Development. " +
                    "Cursors are only valid for this instance until restart.");
                return RandomNumberGenerator.GetBytes(SecretKeyRequirements.MinimumKeyBytes);
            }

            return Encoding.UTF8.GetBytes(rawKey.Trim());
        }

        if (!SecretKeyRequirements.TryValidateCursorSigningKey(rawKey, out var validatedKey, out var errorMessage))
        {
            throw new InvalidOperationException(errorMessage);
        }

        return validatedKey;
    }

    /// <summary>Derives a 32-byte purpose subkey; the purpose string is the HKDF info.</summary>
    public static byte[] DeriveSubKey(byte[] key, string purpose)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, info: Encoding.UTF8.GetBytes(purpose));
    }
}
