namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;

/// <summary>
/// Reads one mapping field by field. A field that was never asked for is unknown and rejects the document when the object is finished,
/// so a reader accepts exactly the fields its code names.
/// </summary>
internal sealed class ObjectReader
{
    private readonly ReadContext _context;
    private readonly YamlMapping _map;
    private readonly HashSet<string> _consumed = new(StringComparer.Ordinal);

    private ObjectReader(ReadContext context, YamlMapping map, string path)
    {
        _context = context;
        _map = map;
        Path = path;
    }

    /// <summary>The mapping being read, for error positions.</summary>
    public YamlNode Source => _map;

    public string Path { get; }

    public ReadContext Context => _context;

    public static ObjectReader Open(ReadContext context, YamlNode node, string path) =>
        node is YamlMapping map ? new ObjectReader(context, map, path) : throw ReadContext.Reject(DocumentRejection.NotAMapping, path, node);

    public string ChildPath(string name) => Path + "." + name;

    /// <summary>True when the mapping holds the key (null or not), without consuming it.</summary>
    public bool Has(string name, bool latestOnly = false) => (!latestOnly || _context.IsLatest) && _map.TryGetValue(name, out _);

    /// <summary>Returns the node of a field, or null when it is absent or an explicit null. The field counts as known.</summary>
    public YamlNode? Node(string name, bool latestOnly = false)
    {
        if (latestOnly && !_context.IsLatest)
        {
            return null;
        }

        _consumed.Add(name);
        if (!_map.TryGetValue(name, out var node) || (node is YamlScalar { IsNull: true }))
        {
            return null;
        }

        return node;
    }

    public string? String(string name, bool latestOnly = false)
    {
        var node = Node(name, latestOnly);
        if (node is null)
        {
            return null;
        }

        return node is YamlScalar scalar ? scalar.Value : throw ReadContext.Reject(DocumentRejection.WrongType, ChildPath(name), node);
    }

    public string RequiredString(string name, bool latestOnly = false)
    {
        var value = String(name, latestOnly);
        return string.IsNullOrWhiteSpace(value) ? throw ReadContext.Reject(DocumentRejection.MissingField, ChildPath(name)) : value;
    }

    public bool? Bool(string name, bool latestOnly = false)
    {
        var node = Node(name, latestOnly);
        if (node is null)
        {
            return null;
        }

        return node is YamlScalar scalar && scalar.TryGetBoolean(out var value) ? value : throw ReadContext.Reject(DocumentRejection.WrongType, ChildPath(name), node);
    }

    public long? Integer(string name, bool latestOnly = false)
    {
        var node = Node(name, latestOnly);
        if (node is null)
        {
            return null;
        }

        return node is YamlScalar scalar && scalar.TryGetInt64(out var value) ? value : throw ReadContext.Reject(DocumentRejection.WrongType, ChildPath(name), node);
    }

    public decimal? Number(string name, bool latestOnly = false)
    {
        var node = Node(name, latestOnly);
        if (node is null)
        {
            return null;
        }

        return node is YamlScalar scalar && scalar.TryGetDecimal(out var value) ? value : throw ReadContext.Reject(DocumentRejection.WrongType, ChildPath(name), node);
    }

    /// <summary>Reads a sequence field; every item is read with <paramref name="read"/>, which receives the item and its path.</summary>
    public IReadOnlyList<T> List<T>(string name, Func<YamlNode, string, T> read, bool latestOnly = false)
    {
        var node = Node(name, latestOnly);
        if (node is null)
        {
            return [];
        }

        if (node is not YamlSequence sequence)
        {
            throw ReadContext.Reject(DocumentRejection.WrongType, ChildPath(name), node);
        }

        var items = new List<T>(sequence.Elements.Count);
        for (var i = 0; i < sequence.Elements.Count; i++)
        {
            items.Add(read(sequence.Elements[i], $"{ChildPath(name)}[{i}]"));
        }

        return items;
    }

    public IReadOnlyList<string> Strings(string name, bool latestOnly = false) =>
        List(name, (n, p) => n is YamlScalar { IsNull: false } s ? s.Value : throw ReadContext.Reject(DocumentRejection.WrongType, p, n), latestOnly);

    /// <summary>Reads a nested object field with <paramref name="read"/>; null when the field is absent.</summary>
    public T? Object<T>(string name, Func<ObjectReader, T> read, bool latestOnly = false)
        where T : class
    {
        var node = Node(name, latestOnly);
        return node is null ? null : read(Open(_context, node, ChildPath(name)));
    }

    /// <summary>Fails when the mapping holds a field that was never asked for.</summary>
    public void Finish()
    {
        foreach (var entry in _map.Entries)
        {
            if (!_consumed.Contains(entry.Key))
            {
                throw ReadContext.Reject(DocumentRejection.UnknownField, Path, entry.Value);
            }
        }
    }
}
