using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Configuration;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Unit.Masking;

public class ColumnMaskingTests
{
    private readonly ColumnMaskingProvider _provider = new();

    [Fact]
    public void MaskValue_WhenNull_ReturnsNull()
    {
        var rule = new MaskingRule { RuleType = "REDACT" };
        var result = _provider.MaskValue("any", null, rule);
        result.ShouldBeNull();
    }

    [Fact]
    public void MaskValue_RedactRule_ReturnsRedactedString()
    {
        var rule = new MaskingRule { RuleType = "REDACT", Replacement = "[CONFIDENTIAL]" };
        var result = _provider.MaskValue("secret_notes", "SuperSecretData", rule);
        result.ShouldBe("[CONFIDENTIAL]");
    }

    [Fact]
    public void MaskValue_NullifyRule_ReturnsNull()
    {
        var rule = new MaskingRule { RuleType = "NULLIFY" };
        var result = _provider.MaskValue("salary", 150000m, rule);
        result.ShouldBeNull();
    }

    [Fact]
    public void MaskValue_HmacSha256Rule_ReturnsDeterministic64CharHex()
    {
        var rule = new MaskingRule { RuleType = "HMAC" };
        var result1 = _provider.MaskValue("social_security_number", "123-45-6789", rule)?.ToString();
        var result2 = _provider.MaskValue("social_security_number", "123-45-6789", rule)?.ToString();
        var result3 = _provider.MaskValue("social_security_number", "987-65-4321", rule)?.ToString();

        result1.ShouldNotBeNull();
        result1.Length.ShouldBe(64); // 256 bits = 32 bytes = 64 hex characters
        result1.ShouldBe(result2); // Deterministic
        result1.ShouldNotBe(result3); // Different inputs yield different outputs
    }

    [Fact]
    public void MaskValue_RegexEmailFormat_MasksProperly()
    {
        var rule = new MaskingRule { RuleType = "REGEX" };
        var result = _provider.MaskValue("email_address", "john.doe@company.org", rule)?.ToString();

        // SQL parity: REGEX uses the shared constant redaction and reveals nothing.
        result.ShouldNotBeNull();
        result.ShouldBe("***");
        result.ShouldNotContain("john.doe");
    }

    [Fact]
    public void MaskValue_RegexIbanFormat_MasksProperly()
    {
        var rule = new MaskingRule { RuleType = "REGEX" };
        var result = _provider.MaskValue("iban", "DE89370400440532013000", rule)?.ToString();

        result.ShouldNotBeNull();
        result.ShouldBe("***");
        result.ShouldNotContain("DE89");
        result.ShouldNotContain("3000");
    }

    [Theory]
    [InlineData("123456", "***")]
    [InlineData("12345678", "***")]
    [InlineData("+491701234567", "***")]
    [InlineData("123", "***")]
    public void MaskValue_PhoneFormat_MasksProperlyWithoutExposingAllDigits(string rawPhone, string expectedMasked)
    {
        var rule = new MaskingRule { RuleType = "REGEX" };
        var result = _provider.MaskValue("phone_number", rawPhone, rule)?.ToString();

        result.ShouldBe(expectedMasked);
    }

    [Fact]
    public void ColumnMaskingProvider_ResolvesKeyFromKeyVaultSecretProvider()
    {
        // Finding A: Hmac key must be resolved from IKeyVaultSecretProvider, not used as raw UTF8
        var expectedBytes = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10 };
        var secretProvider = new TrackingSecretProvider("https://my-vault.vault.azure.net/secrets/hmac-key", expectedBytes);

        var options = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
        {
            DataMasking = new Autheris.Domain.Options.DataMaskingOptions
            {
                HmacSecretKeyVaultRef = "https://my-vault.vault.azure.net/secrets/hmac-key"
            }
        });

        var provider = new ColumnMaskingProvider(options, secretProvider);

        var rule = new MaskingRule { RuleType = "HMAC" };
        var masked = provider.MaskValue("ssn", "123-45-6789", rule)?.ToString();

        masked.ShouldNotBeNull();
        masked.Length.ShouldBe(64);
        secretProvider.CallCount.ShouldBe(1);
    }

    [Fact]
    public void ColumnMaskingProvider_NonDevelopmentWithDefaultFallback_ThrowsInvalidOperationException()
    {
        // Finding A / 23: When not in Development and key cannot be resolved or is fallback, must fail-fast
        var env = new StubHostEnvironment("Staging"); // Non-Development!

        var options = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
        {
            DataMasking = new Autheris.Domain.Options.DataMaskingOptions
            {
                HmacSecretKeyVaultRef = "dev-only-hmac-salt-secure-fallback"
            }
        });

        Should.Throw<InvalidOperationException>(() =>
        {
            _ = new ColumnMaskingProvider(options, secretProvider: null, environment: env);
        });
    }

    [Fact]
    public void MaskValue_InvalidRegexPattern_ReturnsRedactedWithoutThrowing()
    {
        var rule = new MaskingRule
        {
            RuleType = "REGEX",
            PatternOrFormat = "[a-z", // Invalid unclosed character class
            Replacement = "X"
        };

        var result = _provider.MaskValue("custom_code", "abc123xyz", rule);
        result.ShouldBe("X");

        var defaultRule = new MaskingRule { RuleType = "REGEX", PatternOrFormat = "[a-z" };
        _provider.MaskValue("custom_code", "abc123xyz", defaultRule).ShouldBe("***");
    }

    [Fact]
    public void DefaultEnvironmentSecretProvider_WhenSecretRefIsKeyVaultUri_ResolvesSecretFromSecretName()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["hmac-key"] = "SuperSecretHmacKeyValue123!AtLeast32Bytes"
            })
            .Build();

        var env = new StubHostEnvironment("Production");

        var secretProvider = new Autheris.Infrastructure.Security.DefaultEnvironmentSecretProvider(config, env);

        var secretBytes = secretProvider.GetSecretBytes("https://my-vault.vault.azure.net/secrets/hmac-key/v1");
        System.Text.Encoding.UTF8.GetString(secretBytes).ShouldBe("SuperSecretHmacKeyValue123!AtLeast32Bytes");
    }

    [Theory]
    [InlineData("john.doe@company.org", "***@***")]
    [InlineData("alice@corp.internal.com", "***@***")]
    [InlineData("bob@localhost", "***@***")]
    [InlineData("c@short.com", "***@***")]
    [InlineData("@nodomain.com", "***@***")]
    [InlineData("no_at_sign", "***@***")]
    [InlineData("user@.com", "***@***")]
    public void MaskValue_MaskEmail_ProducesExpectedResults(string rawEmail, string expected)
    {
        var rule = new MaskingRule { RuleType = "MASK_EMAIL" };
        var result = _provider.MaskValue("email", rawEmail, rule)?.ToString();
        result.ShouldBe(expected);
    }

    [Theory]
    [InlineData("DE89370400440532013000", "****")]
    [InlineData("DE89 3704 0044 0532 0130 00", "****")]
    [InlineData("GB29 XAAA 0101 2345 6789 01", "****")]
    [InlineData("SHORT", "****")]
    [InlineData("1234567", "****")]
    [InlineData("12345678", "****")]
    public void MaskValue_MaskIban_ProducesExpectedResults(string rawIban, string expected)
    {
        var rule = new MaskingRule { RuleType = "MASK_IBAN" };
        var result = _provider.MaskValue("iban", rawIban, rule)?.ToString();
        result.ShouldBe(expected);
    }

    [Fact]
    public void MaskValue_BinaryByteArray_HmacSha256Rule_ComputesHashOnRawBytes_NotTypeName()
    {
        var rule = new MaskingRule { RuleType = "HMAC" };
        var bytesA = new byte[] { 0x01, 0x02, 0x03, 0x04 };
        var bytesB = new byte[] { 0x05, 0x06, 0x07, 0x08 };

        var hashA = _provider.MaskValue("binary_col", bytesA, rule)?.ToString();
        var hashB = _provider.MaskValue("binary_col", bytesB, rule)?.ToString();
        var hashSystemByte = _provider.MaskValue("text_col", "System.Byte[]", rule)?.ToString();

        hashA.ShouldNotBeNull();
        hashB.ShouldNotBeNull();
        hashA.Length.ShouldBe(64);
        hashB.Length.ShouldBe(64);

        // SEC-SPEC-02: Different binary payloads must NOT collide on "System.Byte[]"
        hashA.ShouldNotBe(hashB);
        hashA.ShouldNotBe(hashSystemByte);
        hashB.ShouldNotBe(hashSystemByte);
    }

    [Fact]
    public void MaskValue_BinaryByteArray_RedactAndNullify_HandlesCleanly()
    {
        var redactRule = new MaskingRule { RuleType = "REDACT", Replacement = "[REDACTED_BLOB]" };
        var nullifyRule = new MaskingRule { RuleType = "NULLIFY" };
        var bytes = new byte[] { 0xAA, 0xBB, 0xCC };

        _provider.MaskValue("bin", bytes, redactRule).ShouldBe("[REDACTED_BLOB]");
        _provider.MaskValue("bin", bytes, nullifyRule).ShouldBeNull();
    }

    [Fact]
    public void MaskValue_Timestamps_CultureInvariantUtc_ProducesConsistentHmac()
    {
        var rule = new MaskingRule { RuleType = "HMAC" };
        var dtUtc = new DateTime(2026, 9, 30, 15, 30, 0, DateTimeKind.Utc);
        var dtUnspec = new DateTime(2026, 9, 30, 15, 30, 0, DateTimeKind.Unspecified);
        var dto = new DateTimeOffset(2026, 9, 30, 17, 30, 0, TimeSpan.FromHours(2)); // Same instant in UTC

        var hashUtc = _provider.MaskValue("ts", dtUtc, rule)?.ToString();
        var hashUnspec = _provider.MaskValue("ts", dtUnspec, rule)?.ToString();
        var hashDto = _provider.MaskValue("ts", dto, rule)?.ToString();

        hashUtc.ShouldNotBeNull();
        hashUtc.Length.ShouldBe(64);
        hashUtc.ShouldBe(hashUnspec);
        hashUtc.ShouldBe(hashDto);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MaskValue_AllRuleTypes_NeverRevealMoreThanSqlPath()
    {
        var unkeyedRules = new MaskingRule[]
        {
            new() { RuleType = "NULLIFY" },
            new() { RuleType = "REDACT" },
            new() { RuleType = "REDACT", Replacement = "[HIDDEN]" },
            new() { RuleType = "PARTIAL_MASK", KeepPrefix = 2, KeepSuffix = 2, MaskChar = '#' },
            new() { RuleType = "PARTIAL_MASK", KeepPrefix = 2, KeepSuffix = 2, FixedLength = true },
            new() { RuleType = "MASK_EMAIL" },
            new() { RuleType = "MASK_IBAN" },
            new() { RuleType = "MASK_PHONE" },
            new() { RuleType = "TOKENIZE", TokenDomain = "CUST" },
            new() { RuleType = "TOKENIZATION", TokenDomain = "CUST" },
            new() { RuleType = "REGEX" },
            new() { RuleType = "REGEX", PatternOrFormat = @"^\d{3}-(\d{4})$", Replacement = "***-$1" },
            new() { RuleType = "UNKNOWN_CUSTOM" }
        };

        object?[] sampleValues =
        [
            "john.doe@company.org",
            "+491701234567",
            "DE89370400440532013000",
            "123-4567",
            "ab",
            string.Empty,
            42,
            new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc),
            true
        ];

        var renderer = new MaskSpecRenderer();

        foreach (var rule in unkeyedRules)
        {
            foreach (var rawValue in sampleValues)
            {
                var canonical = MaskingInputCanonicalizer.ToCanonicalString(rawValue);
                var inMemory = _provider.MaskValue("phone_number", rawValue, rule);

                foreach (var dialect in new[] { DatabaseDialect.PostgreSql, DatabaseDialect.SqlServer, DatabaseDialect.Oracle, DatabaseDialect.Databricks })
                {
                    var spec = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(rule, "phone_number", dialect);
                    var sqlExpected = MaskSpecEvaluator.Evaluate(spec, rawValue, canonical);
                    inMemory.ShouldBe(sqlExpected, $"Rule {rule.RuleType} on '{rawValue}' diverged from SQL spec on {dialect}.");

                    var dataType = rawValue switch
                    {
                        int => dialect == DatabaseDialect.SqlServer ? "int" : "integer",
                        DateTime => dialect == DatabaseDialect.SqlServer ? "datetime2" : "timestamp",
                        bool => dialect switch
                        {
                            DatabaseDialect.SqlServer => "bit",
                            DatabaseDialect.Oracle => "number(1)",
                            _ => "boolean"
                        },
                        _ => dialect == DatabaseDialect.Oracle ? "varchar2(50)" : "varchar(50)"
                    };

                    if (spec.Kind != MaskKind.GeoJitter)
                    {
                        var rendered = renderer.Render(spec, "phone_number", dataType, SqlDialectMapper.ToTargetDialect(dialect));
                        rendered.Sql.ShouldNotBeNullOrWhiteSpace();
                    }
                }
            }

            // Raw byte[] must fail closed identically to SQL spec evaluation
            var bytes = new byte[] { 0x10, 0x20, 0x30 };
            var byteSpec = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(rule, "bin_col", DatabaseDialect.PostgreSql);
            _provider.MaskValue("bin_col", bytes, rule).ShouldBe(MaskSpecEvaluator.Evaluate(byteSpec, bytes, string.Empty));
        }

        // GEO_JITTER round mode matches SQL Decimals precision and fails closed on non-numeric strings
        var geoRule = new MaskingRule { RuleType = "GEO_JITTER", Mode = "round", Decimals = 2 };
        var geoSpec = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(geoRule, "lat", DatabaseDialect.PostgreSql);
        Convert.ToDouble(_provider.MaskValue("lat", 48.298197d, geoRule)!).ShouldBe(48.30d);
        geoSpec.Kind.ShouldBe(MaskKind.GeoJitter);
        geoSpec.Arguments.Decimals.ShouldBe(2);
        _provider.MaskValue("lat", "not-a-coord", geoRule).ShouldBeNull();

        // HMAC / HMAC_SHA256 produce opaque 64-char hex digests that never expose clear text
        foreach (var hmacRuleType in new[] { "HMAC", "HMAC_SHA256" })
        {
            var masked = _provider.MaskValue("ssn", "123-45-6789", new MaskingRule { RuleType = hmacRuleType })?.ToString();
            masked.ShouldNotBeNull();
            masked.Length.ShouldBe(64);
            masked.ShouldNotContain("123-45-6789");
        }
    }

    private sealed class TrackingSecretProvider(string expectedRef, byte[] secret)
        : Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider
    {
        public int CallCount { get; private set; }

        public byte[] GetSecretBytes(string secretRef)
        {
            if (!string.Equals(secretRef, expectedRef, StringComparison.Ordinal))
            {
                throw new KeyNotFoundException(secretRef);
            }

            CallCount++;
            return secret;
        }
    }

    private sealed class StubHostEnvironment(string environmentName) : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = environmentName;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } =
            new Microsoft.Extensions.FileProviders.NullFileProvider();
    }
}


