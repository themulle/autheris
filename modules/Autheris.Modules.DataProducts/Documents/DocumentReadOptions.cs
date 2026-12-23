namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;

/// <summary>What a reader needs from its caller: the parser limits and the foreign custom property keys that are accepted.</summary>
public sealed class DocumentReadOptions
{
    /// <summary>Limits of the YAML reader; the defaults of <see cref="StrictYamlLimits"/> apply when not set.</summary>
    public StrictYamlLimits Limits { get; init; } = new();

    /// <summary>Largest number of schema objects (tables) of one contract. It is separate from the node limit of the YAML reader.</summary>
    public int MaxTables { get; init; } = DataProductsModuleOptions.DefaultMaxTablesPerDocument;

    /// <summary>Keys of custom properties from other organisations that are accepted and never interpreted: exact, or a prefix that ends with <c>*</c>.</summary>
    public IReadOnlyCollection<string> InformationalCustomProperties { get; init; } = [];

    /// <summary>Builds the options from the module configuration.</summary>
    public static DocumentReadOptions From(DataProductsModuleOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new DocumentReadOptions
        {
            Limits = new StrictYamlLimits
            {
                MaxDocumentBytes = options.MaxDocumentBytes,
                MaxObjects = options.MaxYamlNodesPerDocument,

                // The tables are items of one sequence: the YAML reader must let the list through that the table limit then judges.
                MaxPropertiesPerObject = DataProductsModuleOptions.MaxAllowedTablesPerDocument,
            },
            MaxTables = options.MaxTablesPerDocument,
            InformationalCustomProperties = options.InformationalCustomProperties.ToArray(),
        };
    }
}
