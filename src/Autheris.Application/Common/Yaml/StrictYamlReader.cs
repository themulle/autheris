namespace Autheris.Application.Common.Yaml;

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

/// <summary>
/// Reads one untrusted YAML document into an immutable node tree. The document is scanned event by event and nothing is built that the
/// limits do not allow, so memory stays bounded by <see cref="StrictYamlLimits"/>.
/// </summary>
/// <remarks>
/// Refused: anchors, aliases, tags, directives, a second document, duplicate keys, merge keys, keys that are not scalars, control
/// characters, unpaired surrogates and every document beyond a limit. No type is ever instantiated from the text. A refusal is a
/// <see cref="StrictYamlException"/> that carries a reason code and a position and never any part of the document. The reader is a pure
/// function of its input and its limits.
/// </remarks>
public static class StrictYamlReader
{
    private const string MergeKey = "<<";

    /// <summary>Reads a document from UTF-8 bytes. A byte order mark is skipped; invalid UTF-8 is refused.</summary>
    public static YamlNode Read(ReadOnlySpan<byte> utf8, StrictYamlLimits limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        limits.Validate();
        if (utf8.Length > limits.MaxDocumentBytes)
        {
            throw new StrictYamlException(StrictYamlError.DocumentTooLarge);
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(utf8);
        }
        catch (DecoderFallbackException)
        {
            throw new StrictYamlException(StrictYamlError.InvalidEncoding);
        }

        return Parse(SkipByteOrderMark(text), limits);
    }

    /// <summary>Reads a document from text. The size limit applies to the UTF-8 form of the text.</summary>
    public static YamlNode Read(string content, StrictYamlLimits limits)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(limits);
        limits.Validate();
        if (content.Length > limits.MaxDocumentBytes)
        {
            throw new StrictYamlException(StrictYamlError.DocumentTooLarge);
        }

        content = SkipByteOrderMark(content);
        CheckCharacters(content);
        if (Encoding.UTF8.GetByteCount(content) > limits.MaxDocumentBytes)
        {
            throw new StrictYamlException(StrictYamlError.DocumentTooLarge);
        }

        return Parse(content, limits);
    }

    private static string SkipByteOrderMark(string text) => text.Length > 0 && text[0] == (char)0xFEFF ? text[1..] : text;

    private static YamlNode Parse(string text, StrictYamlLimits limits)
    {
        CheckCharacters(text);
        return Guarded(() => Build(text, limits));
    }

    /// <summary>
    /// Runs the parse so that no exception type of the parser library (or of a failure inside it) can reach the caller with part of the
    /// document: a <see cref="StrictYamlException"/> passes unchanged, a YAML error keeps its position, and every other failure except
    /// running out of memory becomes <see cref="StrictYamlError.Syntax"/>.
    /// </summary>
    internal static YamlNode Guarded(Func<YamlNode> build)
    {
        try
        {
            return build();
        }
        catch (StrictYamlException)
        {
            throw;
        }
        catch (YamlException ex)
        {
            throw new StrictYamlException(StrictYamlError.Syntax, Line(ex.Start), Column(ex.Start));
        }
#pragma warning disable CA1031 // Any failure of the parser becomes a text-free syntax error; only running out of memory is left alone.
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new StrictYamlException(StrictYamlError.Syntax);
        }
#pragma warning restore CA1031
    }

    private static void CheckCharacters(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    i++;
                    continue;
                }

                throw new StrictYamlException(StrictYamlError.InvalidCharacter);
            }

            var allowedControl = c is '\t' or '\n' or '\r';
            if (char.IsLowSurrogate(c) ||
                (c < 0x20 && !allowedControl) ||
                (c >= 0x7F && c <= 0x9F) ||
                c is (char)0x2028 or (char)0x2029 or (char)0xFEFF or (char)0xFFFE or (char)0xFFFF)
            {
                throw new StrictYamlException(StrictYamlError.InvalidCharacter);
            }
        }
    }

    private static YamlNode Build(string text, StrictYamlLimits limits)
    {
        var parser = new Parser(new StringReader(text));
        var stack = new Stack<Frame>();
        YamlNode? root = null;
        var documents = 0;
        var events = 0;
        var objects = 0;

        while (parser.MoveNext())
        {
            if (++events > limits.MaxEvents)
            {
                throw new StrictYamlException(StrictYamlError.TooManyEvents);
            }

            var current = parser.Current!;
            var line = Line(current.Start);
            var column = Column(current.Start);
            switch (current)
            {
                case DocumentStart start:
                    if (++documents > 1)
                    {
                        throw new StrictYamlException(StrictYamlError.MultipleDocuments, line, column);
                    }

                    if (start.Version is not null || HasCustomTagDirective(start))
                    {
                        throw new StrictYamlException(StrictYamlError.Directive, line, column);
                    }

                    break;
                case AnchorAlias:
                    throw new StrictYamlException(StrictYamlError.Alias, line, column);
                case Scalar scalar:
                    CheckNode(scalar, line, column);
                    if (scalar.Value.Length > limits.MaxScalarLength)
                    {
                        throw new StrictYamlException(StrictYamlError.ScalarTooLong, line, column);
                    }

                    var plain = scalar.Style == ScalarStyle.Plain;
                    if (stack.Count > 0 && stack.Peek().ExpectsKey)
                    {
                        stack.Peek().AddKey(scalar.Value, plain, limits, line, column);
                    }
                    else
                    {
                        Attach(stack, ref root, new YamlScalar(scalar.Value, plain, line, column), limits, line, column);
                    }

                    break;
                case MappingStart or SequenceStart:
                    CheckNode((NodeEvent)current, line, column);
                    if (stack.Count > 0 && stack.Peek().ExpectsKey)
                    {
                        throw new StrictYamlException(StrictYamlError.ComplexKey, line, column);
                    }

                    if (++objects > limits.MaxObjects)
                    {
                        throw new StrictYamlException(StrictYamlError.TooManyObjects, line, column);
                    }

                    if (stack.Count + 1 > limits.MaxDepth)
                    {
                        throw new StrictYamlException(StrictYamlError.DepthExceeded, line, column);
                    }

                    stack.Push(new Frame(current is MappingStart, line, column));
                    break;
                case MappingEnd or SequenceEnd:
                    var frame = stack.Pop();
                    Attach(stack, ref root, frame.ToNode(), limits, frame.Line, frame.Column);
                    break;
            }
        }

        return root ?? throw new StrictYamlException(StrictYamlError.Empty);
    }

    /// <summary>The parser reports the two default tag handles on every document; anything else came from a <c>%TAG</c> directive.</summary>
    private static bool HasCustomTagDirective(DocumentStart start)
    {
        if (start.Tags is null)
        {
            return false;
        }

        foreach (var directive in start.Tags)
        {
            var isDefault = (directive.Handle == "!" && directive.Prefix == "!") ||
                            (directive.Handle == "!!" && directive.Prefix == "tag:yaml.org,2002:");
            if (!isDefault)
            {
                return true;
            }
        }

        return false;
    }

    private static void CheckNode(NodeEvent node, int line, int column)
    {
        if (!node.Anchor.IsEmpty)
        {
            throw new StrictYamlException(StrictYamlError.Anchor, line, column);
        }

        if (!node.Tag.IsEmpty)
        {
            throw new StrictYamlException(StrictYamlError.Tag, line, column);
        }
    }

    private static void Attach(Stack<Frame> stack, ref YamlNode? root, YamlNode node, StrictYamlLimits limits, int line, int column)
    {
        if (stack.Count == 0)
        {
            root = node;
            return;
        }

        stack.Peek().AddValue(node, limits, line, column);
    }

    private static int Line(Mark mark) => (int)Math.Clamp((long)mark.Line, 0, int.MaxValue);

    private static int Column(Mark mark) => (int)Math.Clamp((long)mark.Column, 0, int.MaxValue);

    private sealed class Frame(bool isMapping, int line, int column)
    {
        private readonly List<KeyValuePair<string, YamlNode>> _entries = [];
        private readonly List<YamlNode> _items = [];
        private HashSet<string>? _keys;
        private string? _pendingKey;

        public int Line { get; } = line;

        public int Column { get; } = column;

        public bool ExpectsKey => isMapping && _pendingKey is null;

        public void AddKey(string key, bool plain, StrictYamlLimits limits, int line, int column)
        {
            if (_entries.Count + 1 > limits.MaxPropertiesPerObject)
            {
                throw new StrictYamlException(StrictYamlError.TooManyProperties, line, column);
            }

            if (plain && string.Equals(key, MergeKey, StringComparison.Ordinal))
            {
                throw new StrictYamlException(StrictYamlError.MergeKey, line, column);
            }

            _keys ??= new HashSet<string>(StringComparer.Ordinal);
            if (!_keys.Add(key))
            {
                throw new StrictYamlException(StrictYamlError.DuplicateKey, line, column);
            }

            _pendingKey = key;
        }

        public void AddValue(YamlNode node, StrictYamlLimits limits, int line, int column)
        {
            if (isMapping)
            {
                _entries.Add(new KeyValuePair<string, YamlNode>(_pendingKey!, node));
                _pendingKey = null;
                return;
            }

            if (_items.Count + 1 > limits.MaxPropertiesPerObject)
            {
                throw new StrictYamlException(StrictYamlError.TooManyProperties, line, column);
            }

            _items.Add(node);
        }

        public YamlNode ToNode() =>
            isMapping ? new YamlMapping(_entries, Line, Column) : new YamlSequence(_items, Line, Column);
    }
}
