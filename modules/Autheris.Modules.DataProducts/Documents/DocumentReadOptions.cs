namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;

/// <summary>What a reader needs from its caller: the parser limits and the exact foreign custom property keys that may be stored.</summary>
public sealed class DocumentReadOptions
{
    /// <summary>Limits of the YAML reader; the defaults of <see cref="StrictYamlLimits"/> apply when not set.</summary>
    public StrictYamlLimits Limits { get; init; } = new();

    /// <summary>Exact keys of custom properties from other organisations that are stored and never interpreted.</summary>
    public IReadOnlyCollection<string> InformationalCustomProperties { get; init; } = [];

    /// <summary>Builds the options from the module configuration.</summary>
    public static DocumentReadOptions From(DataProductsModuleOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new DocumentReadOptions
        {
            Limits = new StrictYamlLimits { MaxDocumentBytes = options.MaxDocumentBytes },
            InformationalCustomProperties = options.InformationalCustomProperties.ToArray(),
        };
    }
}
