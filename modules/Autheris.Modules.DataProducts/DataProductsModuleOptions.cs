namespace Autheris.Modules.DataProducts;

using System;
using System.Collections.Generic;
using System.Globalization;
using Microsoft.Extensions.Options;

/// <summary>
/// Configuration of the data products module (<c>Gateway:DataProducts</c>). Every value is bounded; the validator refuses
/// anything outside the bounds so a mistyped value never widens what the module accepts.
/// </summary>
public sealed class DataProductsModuleOptions
{
    /// <summary>Configuration section claimed by the data products module.</summary>
    public const string SectionName = "Gateway:DataProducts";

    public const int DefaultMaxDocumentBytes = 8 * 1024 * 1024;
    public const int MaxAllowedDocumentBytes = 32 * 1024 * 1024;
    public const int DefaultMaxDocumentsPerRequest = 50;
    public const int MaxAllowedDocumentsPerRequest = 50;
    public const int DefaultProposalLifetimeDays = 14;
    public const int MaxAllowedProposalLifetimeDays = 365;
    public const int MaxEnvironmentLength = 64;
    public const int MaxInformationalCustomProperties = 200;
    public const int MaxCustomPropertyKeyLength = 128;

    /// <summary>
    /// Environment name that selects the matching <c>servers[]</c> entry of a document. Empty means that no document can be
    /// matched, so imports are refused until it is set.
    /// </summary>
    public string Environment { get; set; } = string.Empty;

    /// <summary>Largest accepted document in bytes (1 to 32 MiB).</summary>
    public int MaxDocumentBytes { get; set; } = DefaultMaxDocumentBytes;

    /// <summary>Largest number of documents in one request (1 to 50).</summary>
    public int MaxDocumentsPerRequest { get; set; } = DefaultMaxDocumentsPerRequest;

    /// <summary>
    /// Exact custom property keys of other organisations that are stored and never interpreted. Keys that start with the
    /// reserved <c>autheris_</c> prefix cannot be listed here.
    /// </summary>
    public List<string> InformationalCustomProperties { get; set; } = [];

    /// <summary>Days after which an open proposal expires (1 to 365).</summary>
    public int ProposalLifetimeDays { get; set; } = DefaultProposalLifetimeDays;

    /// <summary>Returns a summary without configured values beyond counts and numbers.</summary>
    public override string ToString() =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"DataProductsModuleOptions {{ HasEnvironment = {!string.IsNullOrEmpty(Environment)}, MaxDocumentBytes = {MaxDocumentBytes}, MaxDocumentsPerRequest = {MaxDocumentsPerRequest}, InformationalCustomProperties = {InformationalCustomProperties.Count}, ProposalLifetimeDays = {ProposalLifetimeDays} }}");
}

internal sealed class DataProductsModuleOptionsValidator : IValidateOptions<DataProductsModuleOptions>
{
    private const string ReservedPrefix = "autheris_";

    public ValidateOptionsResult Validate(string? name, DataProductsModuleOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        const string section = DataProductsModuleOptions.SectionName;

        if (options.MaxDocumentBytes < 1 || options.MaxDocumentBytes > DataProductsModuleOptions.MaxAllowedDocumentBytes)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.MaxDocumentBytes)} must be between 1 and {DataProductsModuleOptions.MaxAllowedDocumentBytes} bytes.");
        }

        if (options.MaxDocumentsPerRequest < 1 || options.MaxDocumentsPerRequest > DataProductsModuleOptions.MaxAllowedDocumentsPerRequest)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.MaxDocumentsPerRequest)} must be between 1 and {DataProductsModuleOptions.MaxAllowedDocumentsPerRequest}.");
        }

        if (options.ProposalLifetimeDays < 1 || options.ProposalLifetimeDays > DataProductsModuleOptions.MaxAllowedProposalLifetimeDays)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.ProposalLifetimeDays)} must be between 1 and {DataProductsModuleOptions.MaxAllowedProposalLifetimeDays}.");
        }

        if (options.Environment is null || options.Environment.Length > DataProductsModuleOptions.MaxEnvironmentLength || !IsName(options.Environment, allowEmpty: true))
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.Environment)} must be empty or at most {DataProductsModuleOptions.MaxEnvironmentLength} characters of letters, digits, '.', '_' and '-'.");
        }

        return ValidateKeys(options.InformationalCustomProperties);
    }

    private static ValidateOptionsResult ValidateKeys(List<string>? keys)
    {
        const string key = DataProductsModuleOptions.SectionName + ":" + nameof(DataProductsModuleOptions.InformationalCustomProperties);
        if (keys is null)
        {
            return ValidateOptionsResult.Fail($"{key} must not be null.");
        }

        if (keys.Count > DataProductsModuleOptions.MaxInformationalCustomProperties)
        {
            return ValidateOptionsResult.Fail($"{key} must not list more than {DataProductsModuleOptions.MaxInformationalCustomProperties} keys.");
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < keys.Count; i++)
        {
            var value = keys[i];
            if (value is null || value.Length > DataProductsModuleOptions.MaxCustomPropertyKeyLength || !IsName(value, allowEmpty: false) || !char.IsAsciiLetter(value[0]))
            {
                return ValidateOptionsResult.Fail(
                    $"{key}[{i}] must start with a letter and consist of at most {DataProductsModuleOptions.MaxCustomPropertyKeyLength} letters, digits, '.', '_' and '-'.");
            }

            if (value.StartsWith(ReservedPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return ValidateOptionsResult.Fail($"{key}[{i}] uses the reserved prefix '{ReservedPrefix}'.");
            }

            if (!seen.Add(value))
            {
                return ValidateOptionsResult.Fail($"{key}[{i}] repeats an earlier key.");
            }
        }

        return ValidateOptionsResult.Success;
    }

    private static bool IsName(string value, bool allowEmpty)
    {
        if (value.Length == 0)
        {
            return allowEmpty;
        }

        foreach (var c in value)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }
}
