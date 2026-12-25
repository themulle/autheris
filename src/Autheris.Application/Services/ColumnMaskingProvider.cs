using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Governance;

namespace Autheris.Application.Services;

public sealed partial class ColumnMaskingProvider : IColumnMaskingProvider
{
    public string? DefaultHmacKeyId => _options.HmacKeyId;

    private readonly DataMaskingOptions _options;
    private readonly byte[] _hmacKey;

    public ColumnMaskingProvider(
        IOptions<GatewayOptions>? options = null,
        IKeyVaultSecretProvider? secretProvider = null,
        IHostEnvironment? environment = null)
    {
        _options = options?.Value?.DataMasking ?? new DataMaskingOptions();

        if (secretProvider != null && !string.IsNullOrWhiteSpace(_options.HmacSecretKeyVaultRef))
        {
            _hmacKey = secretProvider.GetSecretBytes(_options.HmacSecretKeyVaultRef);
        }
        else if (environment != null && !environment.IsDevelopment())
        {
            throw new InvalidOperationException("Security error: In non-development environments the HMAC key must be resolved through an IKeyVaultSecretProvider.");
        }
        else
        {
            var keySecret = string.IsNullOrEmpty(_options.HmacSecretKeyVaultRef)
                ? "dev-only-hmac-salt-secure-fallback"
                : _options.HmacSecretKeyVaultRef;
            _hmacKey = Encoding.UTF8.GetBytes(keySecret);
        }

        if (_hmacKey == null || _hmacKey.Length == 0)
        {
            throw new InvalidOperationException("HMAC key cannot be empty.");
        }

        // DEP-6 / POL-14: Enforce minimum key length of 32 bytes outside Development
        if (environment != null && !environment.IsDevelopment() && _hmacKey.Length < 32)
        {
            throw new InvalidOperationException(
                $"Security error: The HMAC key must be at least 32 bytes long outside the development environment (current length: {_hmacKey.Length}).");
        }
    }

    public object? MaskValue(string columnName, object? rawValue, MaskingRule rule)
    {
        if (rawValue == null || rawValue is DBNull)
        {
            return null;
        }

        var ruleType = rule.RuleType?.Trim().ToUpperInvariant() is { Length: > 0 } t ? t : "REDACT";

        // Prevent Type Confusion & Hash Collisions on raw binary byte
        if (rawValue is byte[] rawBytes)
        {
            switch (ruleType)
            {
                case "NULLIFY":
                    return null;

                case "HMAC":
                case "HMAC_SHA256":
                    return ComputeHmacSha256(rawBytes, rule.HmacKeyId ?? _options.HmacKeyId);

                default:
                    // REDACT and every string pattern (email, iban, phone, tokenize, regex) do not apply to raw byte[]:
                    // the redact constant of the shared mask spec (fail-closed).
                    return EvaluateSpec(rule, columnName, rawValue, string.Empty);
            }
        }

        // 04 / SQL2-12: culture-invariant canonical text (UTC timestamps), shared with the GraphQL tree path
        string textValue = MaskingInputCanonicalizer.ToCanonicalString(rawValue);

        switch (ruleType)
        {
            case "NULLIFY":
                return null;

            case "GEO_JITTER":
                return MaskGeoJitter(rawValue, rule, columnName);

            case "HMAC":
            case "HMAC_SHA256":
                return ComputeHmacSha256(textValue, rule.HmacKeyId ?? _options.HmacKeyId);

            case "PARTIAL_MASK":
            case "MASK_EMAIL":
            case "MASK_IBAN":
            case "MASK_PHONE":
            case "TOKENIZE":
            case "TOKENIZATION":
            case "REGEX":
            case "REDACT":
            default:
                // One definition with the SQL path (SqlDataMaskingProvider.BuildUnkeyedMaskSpec + MaskSpecEvaluator)
                // so in-memory masking never reveals more than the SQL path for any rule type.
                return EvaluateSpec(rule, columnName, rawValue, textValue);
        }
    }

    // The in-memory side of ARC-C-12: the spec comes from the same builder as the SQL path (a dialect with full mask support, so a partial mask is
    // the variable-length one), only its evaluation is local.
    private static object? EvaluateSpec(MaskingRule rule, string columnName, object? value, string canonicalText)
    {
        var column = string.IsNullOrWhiteSpace(columnName) ? "column" : columnName;
        var spec = Autheris.Application.Sql.Masking.SqlDataMaskingProvider.BuildUnkeyedMaskSpec(rule, column, DatabaseDialect.PostgreSql);
        if (spec.Kind == TrinoSqlEngine.Governance.MaskKind.GeoJitter)
        {
            // A numeric jitter does not apply to this value (for example raw bytes): redact instead (fail-closed).
            spec = Autheris.Application.Sql.Masking.SqlDataMaskingProvider.BuildUnkeyedMaskSpec(rule with { RuleType = "REDACT" }, column, DatabaseDialect.PostgreSql);
        }

        return Autheris.Application.Sql.Masking.MaskSpecEvaluator.Evaluate(spec, value, canonicalText);
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte[]> _derivedKeys = new(StringComparer.Ordinal);

    private byte[] GetOrDeriveKey(string? hmacKeyId)
    {
        if (string.IsNullOrEmpty(hmacKeyId))
        {
            return _hmacKey;
        }

        return _derivedKeys.GetOrAdd(hmacKeyId, static (id, masterKey) =>
        {
            byte[] idBytes = Encoding.UTF8.GetBytes(id);
            return HMACSHA256.HashData(masterKey, idBytes);
        }, _hmacKey);
    }

    private string ComputeHmacSha256(byte[] inputBytes, string? hmacKeyId)
    {
        var keyToUse = GetOrDeriveKey(hmacKeyId);
        Span<byte> hashBytes = stackalloc byte[32];
        HMACSHA256.HashData(keyToUse, inputBytes, hashBytes);
        return Convert.ToHexString(hashBytes);
    }

    private string ComputeHmacSha256(string input, string? hmacKeyId)
    {
        var keyToUse = GetOrDeriveKey(hmacKeyId);
        int maxByteCount = Encoding.UTF8.GetMaxByteCount(input.Length);
        byte[]? rented = null;
        Span<byte> sourceBytes = maxByteCount <= 512
            ? stackalloc byte[512]
            : (rented = System.Buffers.ArrayPool<byte>.Shared.Rent(maxByteCount));

        try
        {
            int written = Encoding.UTF8.GetBytes(input, sourceBytes);
            Span<byte> hashBytes = stackalloc byte[32];
            HMACSHA256.HashData(keyToUse, sourceBytes[..written], hashBytes);
            return Convert.ToHexString(hashBytes);
        }
        finally
        {
            if (rented != null)
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private object? MaskGeoJitter(object? value, MaskingRule rule, string columnName = "")
    {
        // Rounding to decimals changes no whole number: such a value is redacted, as in SQL.
        if (value is null or DBNull or sbyte or byte or short or ushort or int or uint or long or ulong) return null;

        double d;
        if (value is double dbl)
        {
            d = dbl;
        }
        else if (value is float flt)
        {
            d = flt;
        }
        else if (value is decimal dec)
        {
            d = (double)dec;
        }
        else if (!double.TryParse(value.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out d))
        {
            // SR-M-20: fail closed - never return the raw value for non-numeric input.
            return null;
        }

        // Null-Island protection: missing GPS fix (0.0, 0.0) must remain 0.0
        if (Math.Abs(d) < 1e-9)
        {
            return 0.0;
        }

        var mode = (rule.Mode ?? "round").Trim().ToLowerInvariant();
        if (mode == "noise")
        {
            var keyToUse = GetOrDeriveKey(rule.HmacKeyId ?? _options.HmacKeyId);
            var seed = $"{columnName}:{rule.PatternOrFormat ?? ""}:{MaskingInputCanonicalizer.ToCanonicalString(value)}";
            Span<byte> hashBytes = stackalloc byte[32];
            HMACSHA256.HashData(keyToUse, Encoding.UTF8.GetBytes(seed), hashBytes);

            uint h0_3 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hashBytes[0..4]);
            uint h4_7 = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hashBytes[4..8]);

            double theta = ((h0_3 % 36000) / 36000.0) * 2.0 * Math.PI;
            double radiusMeters = rule.RadiusMeters ?? 500.0;
            double r = Math.Sqrt((h4_7 % 10000) / 10000.0) * radiusMeters;

            bool isLon = columnName.Contains("lon", StringComparison.OrdinalIgnoreCase);
            double delta;
            if (isLon)
            {
                delta = (r * Math.Sin(theta)) / 111139.0;
            }
            else
            {
                delta = (r * Math.Cos(theta)) / 111139.0;
            }

            d += delta;

            if (isLon)
            {
                d = Math.Clamp(d, -180.0, 180.0);
            }
            else
            {
                d = Math.Clamp(d, -90.0, 90.0);
            }

            int dec = (rule.Decimals != 2 && rule.Decimals.HasValue) ? Math.Clamp(rule.Decimals.Value, 0, 6) : 6;
            return Math.Round(d, dec, MidpointRounding.AwayFromZero);
        }
        else
        {
            var decimals = Math.Clamp(rule.Decimals ?? 2, 0, 6);
            return Math.Round(d, decimals, MidpointRounding.AwayFromZero);
        }
    }

    public static object? MaskValue(object? value, MaskingRule rule, string? dataType = null)
    {
        if (value is null or DBNull) return null;

        if (!rule.IsHmac &&
            SqlDataMaskingProvider.BuildUnkeyedMaskSpec(rule, "column", DatabaseDialect.PostgreSql).Kind == MaskKind.Redact)
        {
            if (value is int or long or short or sbyte or byte or uint or ulong or ushort or decimal or double or float)
                return null;
            if (value is DateTime or DateTimeOffset or DateOnly or TimeOnly)
                return null;
            if (value is bool)
                return null;
            if (!string.IsNullOrWhiteSpace(dataType) && IsNumericOrTemporalType(dataType))
                return null;
        }

        var effectiveRule = string.IsNullOrWhiteSpace(rule.HmacKeyId)
            ? rule with { HmacKeyId = $"default|tenant" }
            : rule;

        var provider = new ColumnMaskingProvider();
        return provider.MaskValue("column", value, effectiveRule);
    }

    private static bool IsNumericOrTemporalType(string? dataType) =>
        MaskFunctionCatalog.ClassifyColumnType(dataType) is ClassificationColumnFamily.Numeric
            or ClassificationColumnFamily.DateOrTimestamp
            or ClassificationColumnFamily.Boolean
        || string.Equals(MaskFunctionCatalog.NormalizeCatalogType(dataType ?? string.Empty), "time", StringComparison.Ordinal)
        || string.Equals(MaskFunctionCatalog.NormalizeCatalogType(dataType ?? string.Empty), "uniqueidentifier", StringComparison.Ordinal)
        || string.Equals(MaskFunctionCatalog.NormalizeCatalogType(dataType ?? string.Empty), "uuid", StringComparison.Ordinal);

    /// <summary>
    /// Evaluates a classification <see cref="MaskSpec"/> in memory using identical null handling, rounding, bucketing,
    /// truncation, email extraction, partial reveal, and HKDF-derived HMAC/tokenization semantics as the SQL dialect emitters.
    /// </summary>
    public object? EvaluateClassificationMask(
        MaskSpec spec,
        object? rawValue,
        string? keyRef = null,
        byte[]? masterSecretKey = null)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (rawValue is null or DBNull)
        {
            return null;
        }

        string canonical = rawValue is byte[] rawBytes
            ? Convert.ToHexStringLower(rawBytes)
            : MaskingInputCanonicalizer.ToCanonicalString(rawValue);

        switch (spec.Kind)
        {
            case MaskKind.GeoJitter:
            {
                double val = Convert.ToDouble(rawValue, CultureInfo.InvariantCulture);
                if (val == 0.0)
                {
                    return val;
                }

                int decimals = Math.Clamp(spec.Arguments.Decimals ?? 2, 0, 6);
                return Math.Round(val, decimals, MidpointRounding.AwayFromZero);
            }

            case MaskKind.Hmac:
            case MaskKind.Tokenize:
            {
                string effectiveHexKey = ResolveHmacHexKey(spec, keyRef, masterSecretKey);
                byte[] hmacBytes = HMACSHA256.HashData(
                    Encoding.UTF8.GetBytes(effectiveHexKey),
                    Encoding.UTF8.GetBytes(canonical));
                string digest = Convert.ToHexStringLower(hmacBytes);
                if (spec.Kind == MaskKind.Hmac)
                {
                    return digest;
                }

                string domain = "DEFAULT";
                if (spec.Arguments.TokenDomain is { } domParam &&
                    spec.Parameters.TryGetValue(domParam.Name, out var boundDom) &&
                    boundDom.Value is string domStr &&
                    !string.IsNullOrWhiteSpace(domStr))
                {
                    domain = domStr;
                }

                return $"TOK_{domain}_{digest[..8]}";
            }

            default:
                return MaskSpecEvaluator.Evaluate(spec, rawValue, canonical);
        }
    }

    private string ResolveHmacHexKey(MaskSpec spec, string? keyRef, byte[]? masterSecretKey)
    {
        if (spec.Arguments.HmacKey is { } keyParam &&
            spec.Parameters.TryGetValue(keyParam.Name, out var bound) &&
            bound.Value is string boundHex &&
            !string.IsNullOrEmpty(boundHex))
        {
            return boundHex;
        }

        byte[] master = masterSecretKey is { Length: > 0 } ? masterSecretKey : _hmacKey;
        string effectiveKeyRef = !string.IsNullOrWhiteSpace(keyRef) ? keyRef : (_options.HmacKeyId ?? "default");
        return SqlDataMaskingProvider.DeriveHexKey(master, effectiveKeyRef);
    }
}
