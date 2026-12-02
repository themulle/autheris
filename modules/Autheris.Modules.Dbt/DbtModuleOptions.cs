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

    /// <summary>
    /// Maximum allowed payload size in bytes for dbt manifest and governance requests
    /// (enforced on both raw wire bytes and decompressed bytes).
    /// </summary>
    public long MaxManifestBytes { get; set; } = DefaultMaxManifestBytes;

    internal static DbtModuleOptions BindAndValidate(IConfiguration? configuration)
    {
        if (configuration is null)
        {
            return new DbtModuleOptions();
        }

        string? rawValue;
        if (configuration is IConfigurationSection directSection &&
            string.Equals(directSection.Path, SectionName, StringComparison.OrdinalIgnoreCase))
        {
            rawValue = directSection[nameof(MaxManifestBytes)];
        }
        else
        {
            var section = configuration.GetSection(SectionName);
            rawValue = section[nameof(MaxManifestBytes)] ?? configuration[nameof(MaxManifestBytes)];
        }

        if (rawValue is null)
        {
            return new DbtModuleOptions();
        }

        if (string.IsNullOrWhiteSpace(rawValue) ||
            !long.TryParse(rawValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
        {
            throw new InvalidOperationException(
                $"{SectionName}:{nameof(MaxManifestBytes)} must be an integer between 1 and {MaxAllowedManifestBytes} bytes.");
        }

        ValidateLimit(parsed);
        return new DbtModuleOptions { MaxManifestBytes = parsed };
    }

    internal static long ValidateLimit(long value)
    {
        if (value <= 0 || value > MaxAllowedManifestBytes)
        {
            throw new InvalidOperationException(
                $"{SectionName}:{nameof(MaxManifestBytes)} must be between 1 and {MaxAllowedManifestBytes} bytes (got {value}).");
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

        return ValidateOptionsResult.Success;
    }
}
