namespace Autheris.Modules.Dbt;

using System;
using System.Globalization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

/// <summary>
/// Configuration options for the dbt integration module (<c>Gateway:Dbt</c>).
/// </summary>
public sealed class DbtModuleOptions
{
    public const string SectionName = "Gateway:Dbt";
    public const long DefaultMaxManifestBytes = 100L * 1024 * 1024;
    public const long MaxAllowedManifestBytes = 1024L * 1024 * 1024;
    public const int DefaultMaxRelationsPerManifest = 10_000;
    public const int MaxAllowedRelationsPerManifest = 1_000_000;
    public const int DefaultMaxPendingDependsOn = 500_000;
    public const int MaxAllowedPendingDependsOn = 50_000_000;

    /// <summary>
    /// Maximum allowed payload size in bytes for dbt manifest and governance requests
    /// (enforced on both raw wire bytes and decompressed bytes).
    /// </summary>
    public long MaxManifestBytes { get; set; } = DefaultMaxManifestBytes;

    /// <summary>
    /// Maximum number of relation definitions retained per dbt manifest during ingestion.
    /// </summary>
    public int MaxRelationsPerManifest { get; set; } = DefaultMaxRelationsPerManifest;

    /// <summary>
    /// Maximum total <c>depends_on</c> node identifiers held by pending relations per dbt manifest.
    /// </summary>
    public int MaxPendingDependsOn { get; set; } = DefaultMaxPendingDependsOn;

    internal static DbtModuleOptions BindAndValidate(IConfiguration? configuration)
    {
        if (configuration is null)
        {
            return new DbtModuleOptions();
        }

        return new DbtModuleOptions
        {
            MaxManifestBytes = ParseBoundedLong(
                configuration,
                nameof(MaxManifestBytes),
                DefaultMaxManifestBytes,
                MaxAllowedManifestBytes,
                "bytes"),
            MaxRelationsPerManifest = ParseBoundedInt(
                configuration,
                nameof(MaxRelationsPerManifest),
                DefaultMaxRelationsPerManifest,
                MaxAllowedRelationsPerManifest),
            MaxPendingDependsOn = ParseBoundedInt(
                configuration,
                nameof(MaxPendingDependsOn),
                DefaultMaxPendingDependsOn,
                MaxAllowedPendingDependsOn)
        };
    }

    internal static long ValidateLimit(long value) =>
        ValidateLongRange(value, nameof(MaxManifestBytes), MaxAllowedManifestBytes, "bytes");

    internal static int ValidateRelationsLimit(int value) =>
        ValidateIntRange(value, nameof(MaxRelationsPerManifest), MaxAllowedRelationsPerManifest);

    internal static int ValidatePendingDependsOnLimit(int value) =>
        ValidateIntRange(value, nameof(MaxPendingDependsOn), MaxAllowedPendingDependsOn);

    private static string? ReadRawValue(IConfiguration configuration, string key)
    {
        if (configuration is IConfigurationSection directSection &&
            string.Equals(directSection.Path, SectionName, StringComparison.OrdinalIgnoreCase))
        {
            return directSection[key];
        }

        var section = configuration.GetSection(SectionName);
        return section[key] ?? configuration[key];
    }

    private static long ParseBoundedLong(
        IConfiguration configuration,
        string key,
        long defaultValue,
        long maxAllowed,
        string unitSuffix)
    {
        var rawValue = ReadRawValue(configuration, key);
        if (rawValue is null)
        {
            return defaultValue;
        }

        if (string.IsNullOrWhiteSpace(rawValue) ||
            !long.TryParse(rawValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} must be an integer between 1 and {maxAllowed} {unitSuffix}.");
        }

        return ValidateLongRange(parsed, key, maxAllowed, unitSuffix);
    }

    private static int ParseBoundedInt(
        IConfiguration configuration,
        string key,
        int defaultValue,
        int maxAllowed)
    {
        var rawValue = ReadRawValue(configuration, key);
        if (rawValue is null)
        {
            return defaultValue;
        }

        if (string.IsNullOrWhiteSpace(rawValue) ||
            !int.TryParse(rawValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} must be an integer between 1 and {maxAllowed}.");
        }

        return ValidateIntRange(parsed, key, maxAllowed);
    }

    private static long ValidateLongRange(long value, string key, long maxAllowed, string unitSuffix)
    {
        if (value <= 0 || value > maxAllowed)
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} must be between 1 and {maxAllowed} {unitSuffix} (got {value}).");
        }

        return value;
    }

    private static int ValidateIntRange(int value, string key, int maxAllowed)
    {
        if (value <= 0 || value > maxAllowed)
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} must be between 1 and {maxAllowed} (got {value}).");
        }

        return value;
    }
}

internal sealed class DbtModuleOptionsValidator : IValidateOptions<DbtModuleOptions>
{
    public ValidateOptionsResult Validate(string? name, DbtModuleOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.MaxManifestBytes <= 0 || options.MaxManifestBytes > DbtModuleOptions.MaxAllowedManifestBytes)
        {
            return ValidateOptionsResult.Fail(
                $"{DbtModuleOptions.SectionName}:{nameof(DbtModuleOptions.MaxManifestBytes)} must be between 1 and {DbtModuleOptions.MaxAllowedManifestBytes} bytes.");
        }

        if (options.MaxRelationsPerManifest <= 0 || options.MaxRelationsPerManifest > DbtModuleOptions.MaxAllowedRelationsPerManifest)
        {
            return ValidateOptionsResult.Fail(
                $"{DbtModuleOptions.SectionName}:{nameof(DbtModuleOptions.MaxRelationsPerManifest)} must be between 1 and {DbtModuleOptions.MaxAllowedRelationsPerManifest}.");
        }

        if (options.MaxPendingDependsOn <= 0 || options.MaxPendingDependsOn > DbtModuleOptions.MaxAllowedPendingDependsOn)
        {
            return ValidateOptionsResult.Fail(
                $"{DbtModuleOptions.SectionName}:{nameof(DbtModuleOptions.MaxPendingDependsOn)} must be between 1 and {DbtModuleOptions.MaxAllowedPendingDependsOn}.");
        }

        return ValidateOptionsResult.Success;
    }
}
