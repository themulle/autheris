using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace Autheris.Tests.Unit.Catalog;

internal static class HiddenCatalogNames
{
    /// <summary>
    /// Hidden table names found as exact JSON string values, property names or dot-separated segments of them (case-sensitive).
    /// A substring check of the raw body collides with the random base64url sealed cursor, which contains "h_" now and then.
    /// </summary>
    public static List<string> In(JsonElement root, int hidden)
    {
        var names = Enumerable.Range(0, hidden).Select(i => $"h_{i:00}").ToHashSet(StringComparer.Ordinal);
        var found = new List<string>();
        Walk(root);
        return found;

        void Check(string? text)
        {
            if (text is null)
            {
                return;
            }

            found.AddRange(text.Split('.').Where(names.Contains));
        }

        void Walk(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    foreach (var property in element.EnumerateObject())
                    {
                        Check(property.Name);
                        Walk(property.Value);
                    }

                    break;
                case JsonValueKind.Array:
                    foreach (var item in element.EnumerateArray())
                    {
                        Walk(item);
                    }

                    break;
                case JsonValueKind.String:
                    Check(element.GetString());
                    break;
            }
        }
    }
}
