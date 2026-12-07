namespace Autheris.Application.Common.Paging;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Signed, context-bound list cursor <c>l1.&lt;base64url(kid|iat|position)&gt;.&lt;base64url(mac)&gt;</c>.
/// The HMAC-SHA256 covers the version, the payload and the length-delimited binding (tenant, caller, route, filter hash).
/// The signature is verified in constant time before any payload field is parsed. The payload is readable, so it only
/// ever carries a position and nothing confidential.
/// </summary>
public sealed class ListCursorCodec : IListCursorCodec
{
    public const int MaxCursorLength = 1024;
    private const string Version = "l1";
    private const string KeyPurpose = "autheris:list-cursor:v1";
    private const string KeyIdPurpose = "autheris:list-cursor:kid:v1";
    private const int MacLength = 32;
    private static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);
    private static readonly TimeSpan MaxFutureSkew = TimeSpan.FromMinutes(5);

    private readonly byte[] _key;
    private readonly string _keyId;
    private readonly TimeProvider _clock;
    private readonly ILogger<ListCursorCodec>? _logger;

    [ActivatorUtilitiesConstructor]
    public ListCursorCodec(
        IOptions<GatewayOptions> gatewayOptions,
        IHostEnvironment? environment = null,
        TimeProvider? clock = null,
        ILogger<ListCursorCodec>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(gatewayOptions);
        _clock = clock ?? TimeProvider.System;
        _logger = logger;
        var master = CursorSigningKeyResolver.Resolve(gatewayOptions.Value, environment, logger);
        _key = CursorSigningKeyResolver.DeriveSubKey(master, KeyPurpose);
        _keyId = DeriveKeyId(_key);
    }

    public string Encode(string position, ListCursorBinding binding)
    {
        ArgumentException.ThrowIfNullOrEmpty(position);
        ArgumentNullException.ThrowIfNull(binding);
        if (!IsBound(binding))
        {
            throw new ArgumentException("A list cursor needs a tenant, a caller and a route.", nameof(binding));
        }

        var iat = _clock.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var payload = Base64UrlEncode(Encoding.UTF8.GetBytes($"{_keyId}|{iat}|{position}"));
        var mac = Base64UrlEncode(ComputeMac(payload, binding));
        return $"{Version}.{payload}.{mac}";
    }

    public bool TryDecode(string? cursor, ListCursorBinding binding, out string position) =>
        TryDecode(cursor, binding, out position, out _);

    /// <summary>Same as <see cref="TryDecode(string?, ListCursorBinding, out string)"/> and also reports the failure category.</summary>
    public bool TryDecode(string? cursor, ListCursorBinding binding, out string position, out ListCursorFailure failure)
    {
        ArgumentNullException.ThrowIfNull(binding);
        position = string.Empty;
        failure = Verify(cursor, binding, out var verified);
        if (failure != ListCursorFailure.None)
        {
            _logger?.LogDebug("List cursor rejected ({Failure}).", failure);
            return false;
        }

        position = verified;
        return true;
    }

    private ListCursorFailure Verify(string? cursor, ListCursorBinding binding, out string position)
    {
        position = string.Empty;
        if (string.IsNullOrEmpty(cursor))
        {
            return ListCursorFailure.Empty;
        }

        // Length first, before any split, decode or allocation proportional to the input.
        if (cursor.Length > MaxCursorLength)
        {
            return ListCursorFailure.TooLong;
        }

        if (!IsBound(binding))
        {
            return ListCursorFailure.Format;
        }

        var span = cursor.AsSpan();
        var firstDot = span.IndexOf('.');
        if (firstDot < 0)
        {
            return ListCursorFailure.Format;
        }

        var secondDot = span[(firstDot + 1)..].IndexOf('.');
        if (secondDot < 0 || !span[..firstDot].SequenceEqual(Version))
        {
            return ListCursorFailure.Format;
        }

        secondDot += firstDot + 1;
        var payload = cursor[(firstDot + 1)..secondDot];
        var providedMac = TryBase64UrlDecode(cursor[(secondDot + 1)..]);
        if (providedMac is not { Length: MacLength })
        {
            return ListCursorFailure.Format;
        }

        // The signature is verified before anything of the payload is decoded or parsed.
        var expectedMac = ComputeMac(payload, binding);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, providedMac))
        {
            return ListCursorFailure.MacMismatch;
        }

        var payloadBytes = TryBase64UrlDecode(payload);
        if (payloadBytes is null)
        {
            return ListCursorFailure.Format;
        }

        var text = Encoding.UTF8.GetString(payloadBytes);
        var firstBar = text.IndexOf('|', StringComparison.Ordinal);
        var secondBar = firstBar < 0 ? -1 : text.IndexOf('|', firstBar + 1, StringComparison.Ordinal);
        if (secondBar < 0)
        {
            return ListCursorFailure.Format;
        }

        var kid = text[..firstBar];
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(kid), Encoding.UTF8.GetBytes(_keyId)))
        {
            return ListCursorFailure.UnknownKey;
        }

        if (!long.TryParse(text.AsSpan(firstBar + 1, secondBar - firstBar - 1), NumberStyles.None, CultureInfo.InvariantCulture, out var iat))
        {
            return ListCursorFailure.Format;
        }

        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        if (now - iat > (long)MaxAge.TotalSeconds)
        {
            return ListCursorFailure.Expired;
        }

        if (iat - now > (long)MaxFutureSkew.TotalSeconds)
        {
            return ListCursorFailure.FutureDated;
        }

        var inner = text[(secondBar + 1)..];
        if (inner.Length == 0)
        {
            return ListCursorFailure.Format;
        }

        position = inner;
        return ListCursorFailure.None;
    }

    private static bool IsBound(ListCursorBinding binding) =>
        !string.IsNullOrWhiteSpace(binding.TenantId) &&
        !string.IsNullOrWhiteSpace(binding.CallerId) &&
        !string.IsNullOrWhiteSpace(binding.RouteId);

    private byte[] ComputeMac(string payload, ListCursorBinding binding)
    {
        var sb = new StringBuilder(Version);
        AppendField(sb, payload);
        AppendField(sb, binding.TenantId);
        AppendField(sb, binding.CallerId);
        AppendField(sb, binding.RouteId);
        AppendField(sb, binding.FilterHash);
        return HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(sb.ToString()));
    }

    private static void AppendField(StringBuilder sb, string? value)
    {
        value ??= string.Empty;
        sb.Append('|').Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
    }

    private static string DeriveKeyId(byte[] key) =>
        Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(KeyIdPurpose)).AsSpan(0, 4)).ToLowerInvariant();

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? TryBase64UrlDecode(string value)
    {
        if (value.Length == 0)
        {
            return null;
        }

        var b64 = value.Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        try
        {
            return Convert.FromBase64String(b64);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
