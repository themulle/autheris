namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Autheris.Application.Common.Yaml;
using Autheris.Modules.DataProducts.Documents;

/// <summary>Access to the vendored Bitol schemas and examples (see Fixtures/NOTICE.md).</summary>
internal static class FixtureFiles
{
    public static string Root => Path.Combine(AppContext.BaseDirectory, "Fixtures");

    public static string Read(string relative) => File.ReadAllText(Path.Combine(Root, relative));

    public static IEnumerable<string> Examples(string standard) =>
        Directory.EnumerateFiles(Path.Combine(Root, standard, "examples"), "*.yaml", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(Root, f).Replace('\\', '/'))
            .OrderBy(f => f, StringComparer.Ordinal);

    public static IEnumerable<object[]> ExampleCases(string standard) => Examples(standard).Select(f => new object[] { f });

    /// <summary>Every <c>customProperties[].property</c> key that the document uses, so that a test can list the foreign keys.</summary>
    public static IReadOnlyCollection<string> CustomPropertyKeys(string yaml)
    {
        var keys = new SortedSet<string>(StringComparer.Ordinal);
        Walk(StrictYamlReader.Read(yaml, new StrictYamlLimits { MaxObjects = 100_000, MaxPropertiesPerObject = 100_000, MaxEvents = 10_000_000 }), keys);
        return keys;
    }

    public static DocumentReadOptions Options(params string[] informational) => new()
    {
        Limits = new StrictYamlLimits { MaxObjects = 100_000, MaxPropertiesPerObject = 100_000, MaxEvents = 10_000_000 },
        InformationalCustomProperties = informational,
    };

    private static void Walk(YamlNode node, SortedSet<string> keys)
    {
        switch (node)
        {
            case YamlMapping mapping:
                foreach (var entry in mapping.Entries)
                {
                    if (entry.Key == "customProperties" && entry.Value is YamlSequence list)
                    {
                        foreach (var item in list.Elements.OfType<YamlMapping>())
                        {
                            if (item.TryGetValue("property", out var p) && p is YamlScalar s)
                            {
                                keys.Add(s.Value);
                            }
                        }
                    }

                    Walk(entry.Value, keys);
                }

                break;
            case YamlSequence sequence:
                foreach (var item in sequence.Elements)
                {
                    Walk(item, keys);
                }

                break;
        }
    }
}
