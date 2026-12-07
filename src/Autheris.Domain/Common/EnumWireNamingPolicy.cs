using System;
using System.Text.Json;

namespace Autheris.Domain.Common;

/// <summary>
/// UPPER_SNAKE naming for enum wire values. Product names and acronyms are collapsed to one word first, so
/// <c>GraphQL</c> becomes <c>GRAPHQL</c> (not <c>GRAPH_QL</c>) and <c>ODataIn</c> becomes <c>ODATA_IN</c>.
/// The one place where the wire spelling is decided: the HTTP JSON converter and <see cref="EnumWireFormat"/> both use it.
/// </summary>
public sealed class EnumWireNamingPolicy : JsonNamingPolicy
{
    private static readonly (string From, string To)[] Collapses =
    [
        ("GraphQL", "Graphql"),
        ("OData", "Odata"),
        ("PostgreSql", "Postgresql"),
        ("OAuth", "Oauth"),
        ("WebSql", "Websql"),
        ("M2M", "M2m")
    ];

    public static EnumWireNamingPolicy Instance { get; } = new();

    public override string ConvertName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (var (from, to) in Collapses)
        {
            name = name.Replace(from, to, StringComparison.Ordinal);
        }

        return SnakeCaseUpper.ConvertName(name);
    }
}
