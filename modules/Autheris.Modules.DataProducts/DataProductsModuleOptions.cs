namespace Autheris.Modules.DataProducts;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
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
    public const int DefaultMaxTablesPerDocument = 2000;
    public const int MaxAllowedTablesPerDocument = 10_000;
    public const int DefaultMaxYamlNodesPerDocument = 400_000;
    public const int MaxAllowedYamlNodesPerDocument = 1_600_000;
    public const long DefaultMaxRequestBytes = 64L * 1024 * 1024;
    public const long MaxAllowedRequestBytes = 256L * 1024 * 1024;
    public const int DefaultProposalLifetimeDays = 14;
    public const int MaxAllowedProposalLifetimeDays = 365;
    public const int MaxEnvironmentLength = 64;
    public const int MaxInformationalCustomProperties = 200;
    public const int MaxCustomPropertyKeyLength = 128;
    public const int MaxServerDataSources = 200;
    public const int MaxServerDataSourceLength = 256;

    /// <summary>
    /// Environment name that selects the matching <c>servers[]</c> entry of a document. Empty means that no document can be
    /// matched, so imports are refused until it is set.
    /// </summary>
    public string Environment { get; set; } = string.Empty;

    /// <summary>
    /// Data source of a contract server: the key is the <c>id</c>, the <c>server</c> name or the <c>database</c> (or <c>catalog</c>) of the matching
    /// <c>servers[]</c> entry, the value the name of a data source. Needed when a schema and table name exists in several data sources.
    /// </summary>
    public Dictionary<string, string> ServerDataSources { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Largest accepted document in bytes (1 to 32 MiB).</summary>
    public int MaxDocumentBytes { get; set; } = DefaultMaxDocumentBytes;

    /// <summary>Largest number of documents in one request (1 to 50).</summary>
    public int MaxDocumentsPerRequest { get; set; } = DefaultMaxDocumentsPerRequest;

    /// <summary>Largest number of tables (schema objects) in one contract (1 to 10,000).</summary>
    public int MaxTablesPerDocument { get; set; } = DefaultMaxTablesPerDocument;

    /// <summary>
    /// Largest number of YAML mappings and sequences in one document (1 to 1,600,000). The default is above what a contract of 8 MiB needs when it
    /// describes every column; it bounds memory and time for documents that consist of structure only.
    /// </summary>
    public int MaxYamlNodesPerDocument { get; set; } = DefaultMaxYamlNodesPerDocument;

    /// <summary>Largest accepted import request in bytes (1 byte to 256 MiB, at least <see cref="MaxDocumentBytes"/>).</summary>
    public long MaxRequestBytes { get; set; } = DefaultMaxRequestBytes;

    /// <summary>
    /// Custom property keys of other organisations that are accepted and never interpreted: an exact key, or a prefix that ends with a
    /// separator and <c>*</c> (for example <c>acme_*</c>). Keys that start with the reserved <c>autheris_</c> prefix cannot be listed here.
    /// </summary>
    public List<string> InformationalCustomProperties { get; set; } = [];

    /// <summary>Days after which an open proposal expires (1 to 365).</summary>
    public int ProposalLifetimeDays { get; set; } = DefaultProposalLifetimeDays;

    /// <summary>Returns a summary without configured values beyond counts and numbers.</summary>
    public override string ToString() =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"DataProductsModuleOptions {{ HasEnvironment = {!string.IsNullOrEmpty(Environment)}, ServerDataSources = {ServerDataSources.Count}, MaxDocumentBytes = {MaxDocumentBytes}, MaxDocumentsPerRequest = {MaxDocumentsPerRequest}, MaxTablesPerDocument = {MaxTablesPerDocument}, MaxYamlNodesPerDocument = {MaxYamlNodesPerDocument}, MaxRequestBytes = {MaxRequestBytes}, InformationalCustomProperties = {InformationalCustomProperties.Count}, ProposalLifetimeDays = {ProposalLifetimeDays} }}");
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

        if (options.MaxTablesPerDocument < 1 || options.MaxTablesPerDocument > DataProductsModuleOptions.MaxAllowedTablesPerDocument)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.MaxTablesPerDocument)} must be between 1 and {DataProductsModuleOptions.MaxAllowedTablesPerDocument}.");
        }

        if (options.MaxYamlNodesPerDocument < 1 || options.MaxYamlNodesPerDocument > DataProductsModuleOptions.MaxAllowedYamlNodesPerDocument)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.MaxYamlNodesPerDocument)} must be between 1 and {DataProductsModuleOptions.MaxAllowedYamlNodesPerDocument}.");
        }

        if (options.MaxRequestBytes < options.MaxDocumentBytes || options.MaxRequestBytes > DataProductsModuleOptions.MaxAllowedRequestBytes)
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.MaxRequestBytes)} must be between {nameof(DataProductsModuleOptions.MaxDocumentBytes)} and {DataProductsModuleOptions.MaxAllowedRequestBytes} bytes.");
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

        if (options.ServerDataSources is not { Count: <= DataProductsModuleOptions.MaxServerDataSources }
            || options.ServerDataSources.Any(e => !IsMappingText(e.Key) || !IsMappingText(e.Value)))
        {
            return ValidateOptionsResult.Fail(
                $"{section}:{nameof(DataProductsModuleOptions.ServerDataSources)} must map at most {DataProductsModuleOptions.MaxServerDataSources} server names to data source names of 1 to {DataProductsModuleOptions.MaxServerDataSourceLength} characters.");
        }

        return ValidateKeys(options.InformationalCustomProperties);
    }

    private static bool IsMappingText(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= DataProductsModuleOptions.MaxServerDataSourceLength && !value.Any(char.IsControl);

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
            var isPrefix = value is not null && value.EndsWith('*');
            var name = isPrefix ? value![..^1] : value;
            if (name is null || name.Length > DataProductsModuleOptions.MaxCustomPropertyKeyLength || !IsName(name, allowEmpty: false) || !char.IsAsciiLetter(name[0])
                || (isPrefix && name[^1] is not ('_' or '-' or '.')))
            {
                return ValidateOptionsResult.Fail(
                    $"{key}[{i}] must start with a letter and consist of at most {DataProductsModuleOptions.MaxCustomPropertyKeyLength} letters, digits, '.', '_' and '-'; a prefix ends with '.', '_' or '-' followed by '*'.");
            }

            if (value!.StartsWith(ReservedPrefix, StringComparison.OrdinalIgnoreCase))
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
