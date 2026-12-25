namespace Autheris.Application.Common.Yaml;

using System;
using System.Collections.Generic;
using System.Globalization;

/// <summary>A node of a document read by <see cref="StrictYamlReader"/>. Nodes are immutable once returned.</summary>
public abstract class YamlNode
{
    protected YamlNode(int line, int column)
    {
        Line = line;
        Column = column;
    }

    /// <summary>One-based line where the node starts.</summary>
    public int Line { get; }

    /// <summary>One-based column where the node starts.</summary>
    public int Column { get; }
}

/// <summary>A scalar. Typed access is explicit and strict; quoted scalars are always text.</summary>
public sealed class YamlScalar : YamlNode
{
    public YamlScalar(string value, bool isPlain, int line, int column)
        : base(line, column)
    {
        Value = value;
        IsPlain = isPlain;
    }

    /// <summary>The text of the scalar.</summary>
    public string Value { get; }

    /// <summary>True when the scalar is not quoted and not a block scalar.</summary>
    public bool IsPlain { get; }

    /// <summary>True for an empty or <c>null</c>/<c>~</c> plain scalar.</summary>
    public bool IsNull => IsPlain && (Value.Length == 0 || Value is "~" or "null" or "Null" or "NULL");

    /// <summary>Reads <c>true</c> or <c>false</c> (any case of the YAML 1.2 core schema) from a plain scalar. Other words such as <c>yes</c> are text.</summary>
    public bool TryGetBoolean(out bool value)
    {
        value = false;
        if (!IsPlain)
        {
            return false;
        }

        if (Value is "true" or "True" or "TRUE")
        {
            value = true;
            return true;
        }

        return Value is "false" or "False" or "FALSE";
    }

    /// <summary>Reads a decimal integer (optional sign, digits only) from a plain scalar.</summary>
    public bool TryGetInt64(out long value)
    {
        value = 0;
        if (!IsPlain || Value.Length == 0 || Value.Length > 19)
        {
            return false;
        }

        var start = Value[0] is '-' or '+' ? 1 : 0;
        if (start == Value.Length)
        {
            return false;
        }

        for (var i = start; i < Value.Length; i++)
        {
            if (!char.IsAsciiDigit(Value[i]))
            {
                return false;
            }
        }

        return long.TryParse(Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
    }

    /// <summary>Reads a finite decimal number (optional sign, fraction and exponent) from a plain scalar.</summary>
    public bool TryGetDecimal(out decimal value)
    {
        value = 0;
        if (!IsPlain || Value.Length == 0 || Value.Length > 40)
        {
            return false;
        }

        return decimal.TryParse(
            Value,
            NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent,
            CultureInfo.InvariantCulture,
            out value);
    }

    public override string ToString() => nameof(YamlScalar);
}

/// <summary>A mapping with unique scalar keys in document order.</summary>
public sealed class YamlMapping : YamlNode
{
    private readonly Dictionary<string, int> _index;

    public YamlMapping(IReadOnlyList<KeyValuePair<string, YamlNode>> entries, int line, int column)
        : base(line, column)
    {
        Entries = entries;
        _index = new Dictionary<string, int>(entries.Count, StringComparer.Ordinal);
        for (var i = 0; i < entries.Count; i++)
        {
            _index[entries[i].Key] = i;
        }
    }

    /// <summary>The entries in document order.</summary>
    public IReadOnlyList<KeyValuePair<string, YamlNode>> Entries { get; }

    /// <summary>Looks a key up by exact, case-sensitive match.</summary>
    public bool TryGetValue(string key, out YamlNode node)
    {
        if (_index.TryGetValue(key, out var i))
        {
            node = Entries[i].Value;
            return true;
        }

        node = null!;
        return false;
    }

    public override string ToString() => nameof(YamlMapping);
}

/// <summary>A sequence in document order.</summary>
public sealed class YamlSequence : YamlNode
{
    public YamlSequence(IReadOnlyList<YamlNode> items, int line, int column)
        : base(line, column)
    {
        Elements = items;
    }

    /// <summary>The items in document order.</summary>
    public IReadOnlyList<YamlNode> Elements { get; }

    public override string ToString() => nameof(YamlSequence);
}
