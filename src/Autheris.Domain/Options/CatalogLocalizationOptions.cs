namespace Autheris.Domain.Options;

using System.Collections.Generic;

/// <summary>Catalog metadata localization settings (<c>Gateway:Catalog</c>).</summary>
public sealed class CatalogLocalizationOptions
{
    public const string SectionName = "Gateway:Catalog";

    /// <summary>Default fallback language code used when a localized catalog description is unavailable.</summary>
    public string DefaultLanguage { get; set; } = "en";

    /// <summary>List of supported ISO language codes for catalog metadata localization.</summary>
    /// When not configured, en and de apply; a configured list replaces that default entirely (the configuration binder appends to pre-filled lists).
    public IReadOnlyList<string>? SupportedLanguages { get; set; }

    private static readonly string[] DefaultSupportedLanguages = ["en", "de"];

    /// <summary>Configured <see cref="SupportedLanguages"/> or the default (en, de).</summary>
    public IReadOnlyList<string> GetEffectiveSupportedLanguages() => SupportedLanguages ?? DefaultSupportedLanguages;
}
