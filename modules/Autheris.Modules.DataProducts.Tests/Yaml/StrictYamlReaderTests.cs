namespace Autheris.Modules.DataProducts.Tests.Yaml;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Autheris.Application.Common.Yaml;
using Shouldly;

public sealed class StrictYamlReaderTests
{
    private const string Marker = "SECRETMARKER";

    private static readonly StrictYamlLimits Default = new();

    public static IEnumerable<object[]> RefusedDocuments()
    {
        yield return Case(StrictYamlError.Anchor, $"a: &x {Marker}\n");
        yield return Case(StrictYamlError.Anchor, $"&x\na: {Marker}\n");
        yield return Case(StrictYamlError.Alias, $"a: *{Marker}\n");
        yield return Case(StrictYamlError.Anchor, $"a: &a [*a, *a]\nb: *a\n");
        yield return Case(StrictYamlError.Tag, $"a: !!str {Marker}\n");
        yield return Case(StrictYamlError.Tag, $"a: !<tag:example.org,2000:t> {Marker}\n");
        yield return Case(StrictYamlError.Tag, $"a: !!python/object:{Marker} {{}}\n");
        yield return Case(StrictYamlError.Tag, $"!!map\na: {Marker}\n");
        yield return Case(StrictYamlError.Tag, $"a: !!seq [{Marker}]\n");
        yield return Case(StrictYamlError.Directive, $"%YAML 1.2\n---\na: {Marker}\n");
        yield return Case(StrictYamlError.Directive, $"%TAG !e! tag:example.org,2000:\n---\na: {Marker}\n");
        yield return Case(StrictYamlError.MultipleDocuments, $"a: {Marker}\n---\nb: 2\n");
        yield return Case(StrictYamlError.MultipleDocuments, $"---\na: 1\n...\n---\nb: {Marker}\n");
        yield return Case(StrictYamlError.MultipleDocuments, $"a: {Marker}\n---\n");
        yield return Case(StrictYamlError.DuplicateKey, $"a: 1\na: {Marker}\n");
        yield return Case(StrictYamlError.DuplicateKey, $"a:\n  b: 1\n  b: {Marker}\n");
        yield return Case(StrictYamlError.DuplicateKey, $"a: 1\n\"a\": {Marker}\n");
        yield return Case(StrictYamlError.DuplicateKey, $"{{a: 1, a: {Marker}}}\n");
        yield return Case(StrictYamlError.DuplicateKey, $"- {{k: 1}}\n- {{x: 1, x: {Marker}}}\n");
        yield return Case(StrictYamlError.MergeKey, $"<<: {{a: {Marker}}}\n");
        yield return Case(StrictYamlError.MergeKey, $"a:\n  <<: {{b: {Marker}}}\n");
        yield return Case(StrictYamlError.ComplexKey, $"? [{Marker}]\n: b\n");
        yield return Case(StrictYamlError.ComplexKey, $"? {{a: {Marker}}}\n: b\n");
        yield return Case(StrictYamlError.Syntax, $"a: [1, {Marker}\n");
        yield return Case(StrictYamlError.Syntax, $"a: \"{Marker}\n");
        yield return Case(StrictYamlError.Syntax, $"a:\n\t b: {Marker}\n");
        yield return Case(StrictYamlError.Syntax, $"a: {Marker}\n  b: 2\n");
        yield return Case(StrictYamlError.Syntax, $"{{a: {Marker}\n");
        yield return Case(StrictYamlError.Empty, string.Empty);
        yield return Case(StrictYamlError.Empty, "   \n\n");
        yield return Case(StrictYamlError.Empty, $"# {Marker}\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\u0000\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\u0001\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\u007F\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\u0085\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\u2028b\n");
        yield return Case(StrictYamlError.InvalidCharacter, $"a: {Marker}\uFEFF\n");
    }

    private static object[] Case(StrictYamlError error, string text) => [error, text];

    [Theory]
    [MemberData(nameof(RefusedDocuments))]
    [Trait("Category", "Security")]
    public void Refused_documents_give_the_reason_and_never_echo_content(StrictYamlError expected, string text)
    {
        var ex = Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(text, Default));

        ex.Error.ShouldBe(expected);
        ex.Message.ShouldNotContain(Marker);
        ex.Message.ShouldNotContain("SECRET");
        ex.ToString().ShouldNotContain(Marker);
        ex.InnerException.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Unpaired_surrogates_are_refused()
    {
        // Built from numbers: a theory data row would be rewritten by the test framework.
        foreach (var lone in new[] { (char)0xD800, (char)0xDC00 })
        {
            var text = $"a: x{lone}\n";

            Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(text, Default)).Error.ShouldBe(StrictYamlError.InvalidCharacter);
        }

        var pair = $"a: x{(char)0xD83D}{(char)0xDE00}\n";
        Should.NotThrow(() => StrictYamlReader.Read(pair, Default));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Refusal_carries_a_position()
    {
        var ex = Should.Throw<StrictYamlException>(() => StrictYamlReader.Read("a: 1\nb: &x 2\n", Default));

        ex.Error.ShouldBe(StrictYamlError.Anchor);
        ex.Line.ShouldBe(2);
        ex.Column.ShouldBeGreaterThan(0);
        ex.Message.ShouldBe($"YAML document refused: Anchor at line {ex.Line}, column {ex.Column}.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Alias_expansion_bomb_is_refused_without_expanding()
    {
        var sb = new StringBuilder("a: &a [x, x, x, x, x, x, x, x, x]\n");
        for (var i = 1; i < 10; i++)
        {
            var prev = (char)('a' + i - 1);
            var cur = (char)('a' + i);
            sb.Append(cur).Append(": &").Append(cur).Append(" [");
            sb.Append(string.Join(", ", Enumerable.Repeat("*" + prev, 9))).Append("]\n");
        }

        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(sb.ToString(), Default)).Error.ShouldBe(StrictYamlError.Anchor);
    }

    [Theory]
    [InlineData(24, true)]
    [InlineData(25, false)]
    [Trait("Category", "Security")]
    public void Flow_nesting_is_limited_to_the_depth(int depth, bool accepted)
    {
        var text = new string('[', depth) + new string(']', depth);

        Check(text, accepted, StrictYamlError.DepthExceeded);
    }

    [Theory]
    [InlineData(24, true)]
    [InlineData(25, false)]
    [Trait("Category", "Security")]
    public void Block_nesting_is_limited_to_the_depth(int depth, bool accepted)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < depth; i++)
        {
            sb.Append(' ', i * 2).Append('k').Append(i).Append(i == depth - 1 ? ": 1\n" : ":\n");
        }

        Check(sb.ToString(), accepted, StrictYamlError.DepthExceeded);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_million_opening_brackets_are_refused_quickly()
    {
        var text = new string('[', 1_000_000);

        var started = DateTime.UtcNow;
        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(text, Default)).Error.ShouldBe(StrictYamlError.DepthExceeded);
        (DateTime.UtcNow - started).ShouldBeLessThan(TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(1999, true)]
    [InlineData(2000, false)]
    [Trait("Category", "Security")]
    public void The_number_of_objects_is_limited(int emptyObjects, bool accepted)
    {
        // The root sequence counts as one object.
        var text = string.Concat(Enumerable.Repeat("- {}\n", emptyObjects));

        Check(text, accepted, StrictYamlError.TooManyObjects);
    }

    [Theory]
    [InlineData(2000, true)]
    [InlineData(2001, false)]
    [Trait("Category", "Security")]
    public void The_number_of_mapping_keys_is_limited(int keys, bool accepted)
    {
        var text = string.Concat(Enumerable.Range(0, keys).Select(i => $"k{i}: 1\n"));

        Check(text, accepted, StrictYamlError.TooManyProperties);
    }

    [Theory]
    [InlineData(2000, true)]
    [InlineData(2001, false)]
    [Trait("Category", "Security")]
    public void The_number_of_sequence_items_is_limited(int items, bool accepted)
    {
        var text = "a: [" + string.Join(",", Enumerable.Repeat("1", items)) + "]\n";

        Check(text, accepted, StrictYamlError.TooManyProperties);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_number_of_events_is_limited()
    {
        var limits = new StrictYamlLimits { MaxEvents = 20 };
        var text = string.Concat(Enumerable.Range(0, 30).Select(i => $"k{i}: 1\n"));

        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(text, limits)).Error.ShouldBe(StrictYamlError.TooManyEvents);
        Should.NotThrow(() => StrictYamlReader.Read("a: 1\n", limits));
    }

    [Theory]
    [InlineData(32768, true)]
    [InlineData(32769, false)]
    [Trait("Category", "Security")]
    public void Scalar_length_is_limited_for_values_and_keys(int length, bool accepted)
    {
        Check("a: '" + new string('x', length) + "'\n", accepted, StrictYamlError.ScalarTooLong);
        Check("? '" + new string('x', length) + "'\n: 1\n", accepted, StrictYamlError.ScalarTooLong);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Document_size_is_limited_in_bytes_not_characters()
    {
        var limits = new StrictYamlLimits { MaxDocumentBytes = 20 };

        Should.NotThrow(() => StrictYamlReader.Read("a: " + new string('x', 17), limits));
        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read("a: " + new string('x', 18), limits)).Error.ShouldBe(StrictYamlError.DocumentTooLarge);

        // 10 characters of 2 bytes each plus "a: " are 23 bytes.
        var wide = "a: " + new string('\u00E9', 10);
        wide.Length.ShouldBeLessThan(20);
        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(wide, limits)).Error.ShouldBe(StrictYamlError.DocumentTooLarge);
        Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(Encoding.UTF8.GetBytes(wide), limits)).Error.ShouldBe(StrictYamlError.DocumentTooLarge);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Invalid_utf8_is_refused()
    {
        byte[][] inputs =
        [
            [0x61, 0x3A, 0x20, 0xFF, 0x0A],
            [0x61, 0x3A, 0x20, 0xC0, 0xAF, 0x0A],
            [0x61, 0x3A, 0x20, 0xED, 0xA0, 0x80, 0x0A],
            [0x61, 0x3A, 0x20, 0xE2, 0x82],
        ];

        foreach (var bytes in inputs)
        {
            Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(bytes, Default)).Error.ShouldBe(StrictYamlError.InvalidEncoding);
        }
    }

    [Fact]
    public void A_byte_order_mark_is_skipped()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("a: 1\n")).ToArray();

        var root = StrictYamlReader.Read(bytes, Default).ShouldBeOfType<YamlMapping>();

        root.TryGetValue("a", out _).ShouldBeTrue();
        StrictYamlReader.Read("\uFEFFa: 1\n", Default).ShouldBeOfType<YamlMapping>();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Non_positive_limits_are_refused(int value)
    {
        foreach (var limits in new[]
        {
            new StrictYamlLimits { MaxDocumentBytes = value },
            new StrictYamlLimits { MaxDepth = value },
            new StrictYamlLimits { MaxObjects = value },
            new StrictYamlLimits { MaxPropertiesPerObject = value },
            new StrictYamlLimits { MaxEvents = value },
            new StrictYamlLimits { MaxScalarLength = value },
        })
        {
            Should.Throw<ArgumentOutOfRangeException>(() => StrictYamlReader.Read("a: 1\n", limits));
        }
    }

    [Fact]
    public void The_document_ceiling_cannot_be_raised()
    {
        var limits = new StrictYamlLimits { MaxDocumentBytes = StrictYamlLimits.AbsoluteMaxDocumentBytes + 1 };

        Should.Throw<ArgumentOutOfRangeException>(() => StrictYamlReader.Read("a: 1\n", limits));
        Should.NotThrow(() => new StrictYamlLimits { MaxDocumentBytes = StrictYamlLimits.AbsoluteMaxDocumentBytes }.Validate());
    }

    [Fact]
    public void Block_and_flow_structures_keep_document_order()
    {
        const string text = """
            zeta: 1
            alpha:
              - name: one
                tags: [b, a]
              - name: two
            mid: {x: 1, y: "2"}
            """;

        var root = StrictYamlReader.Read(text, Default).ShouldBeOfType<YamlMapping>();

        root.Entries.Select(e => e.Key).ShouldBe(["zeta", "alpha", "mid"]);
        var alpha = root.TryGetValue("alpha", out var node) ? node.ShouldBeOfType<YamlSequence>() : null!;
        alpha.Elements.Count.ShouldBe(2);
        var first = alpha.Elements[0].ShouldBeOfType<YamlMapping>();
        first.TryGetValue("tags", out var tags).ShouldBeTrue();
        tags.ShouldBeOfType<YamlSequence>().Elements.Select(i => ((YamlScalar)i).Value).ShouldBe(["b", "a"]);
        root.TryGetValue("missing", out _).ShouldBeFalse();
        root.TryGetValue("ZETA", out _).ShouldBeFalse();
        root.Line.ShouldBe(1);
    }

    [Fact]
    public void Reading_is_deterministic()
    {
        const string text = "b: [1, 2]\na: {c: d}\n";

        Dump(StrictYamlReader.Read(text, Default)).ShouldBe(Dump(StrictYamlReader.Read(text, Default)));
        Dump(StrictYamlReader.Read(text, Default)).ShouldBe("{b:[1,2],a:{c:d}}");
    }

    [Fact]
    public void Scalar_typing_is_strict()
    {
        var root = (YamlMapping)StrictYamlReader.Read(
            """
            t: true
            f: False
            quotedTrue: "true"
            yes: yes
            on: on
            int: -12
            plus: +7
            hex: 0x10
            octal: 0o7
            big: 99999999999999999999
            dec: 1.5e2
            inf: .inf
            nan: .nan
            tilde: ~
            nul: null
            empty:
            quotedNull: "null"
            text: hello
            """,
            Default);

        S(root, "t").TryGetBoolean(out var t).ShouldBeTrue();
        t.ShouldBeTrue();
        S(root, "f").TryGetBoolean(out var f).ShouldBeTrue();
        f.ShouldBeFalse();
        S(root, "quotedTrue").TryGetBoolean(out _).ShouldBeFalse();
        S(root, "yes").TryGetBoolean(out _).ShouldBeFalse();
        S(root, "on").TryGetBoolean(out _).ShouldBeFalse();
        S(root, "int").TryGetInt64(out var i).ShouldBeTrue();
        i.ShouldBe(-12);
        S(root, "plus").TryGetInt64(out var p).ShouldBeTrue();
        p.ShouldBe(7);
        S(root, "hex").TryGetInt64(out _).ShouldBeFalse();
        S(root, "octal").TryGetInt64(out _).ShouldBeFalse();
        S(root, "big").TryGetInt64(out _).ShouldBeFalse();
        S(root, "dec").TryGetDecimal(out var d).ShouldBeTrue();
        d.ShouldBe(150m);
        S(root, "inf").TryGetDecimal(out _).ShouldBeFalse();
        S(root, "nan").TryGetDecimal(out _).ShouldBeFalse();
        S(root, "tilde").IsNull.ShouldBeTrue();
        S(root, "nul").IsNull.ShouldBeTrue();
        S(root, "empty").IsNull.ShouldBeTrue();
        S(root, "quotedNull").IsNull.ShouldBeFalse();
        S(root, "text").IsNull.ShouldBeFalse();
        S(root, "quotedTrue").IsPlain.ShouldBeFalse();
    }

    [Fact]
    public void A_scalar_root_is_returned_for_the_caller_to_judge()
    {
        StrictYamlReader.Read("just text\n", Default).ShouldBeOfType<YamlScalar>().Value.ShouldBe("just text");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Seeded_mutations_only_ever_produce_a_document_or_a_refusal_with_a_code()
    {
        const string seed = """
            apiVersion: v3.2.0
            kind: DataContract
            id: 53581432-6c55-4ba2-a65f-72344a91553a
            schema:
              - name: tbl
                properties:
                  - name: id
                    logicalType: integer
                    tags: [a, b]
                    customProperties:
                      - property: x
                        value: {k: v}
            """;
        string[] fragments = ["&a ", "*a", "!!str ", "---\n", "...\n", "? ", "<<: ", "%YAML 1.2\n", "[", "]", "{", "}", ": ", "\t", "\u0000", "\"", "'", "|\n  ", "- "];
        var random = new Random(20260922);
        var accepted = 0;
        var refused = 0;

        for (var i = 0; i < 3000; i++)
        {
            var text = seed;
            for (var m = random.Next(1, 4); m > 0; m--)
            {
                var at = random.Next(0, text.Length + 1);
                text = random.Next(3) switch
                {
                    0 => text.Insert(at, fragments[random.Next(fragments.Length)]),
                    1 when text.Length > 1 => text.Remove(Math.Min(at, text.Length - 1), 1),
                    _ => text.Insert(at, ((char)random.Next(0x20, 0x7F)).ToString()),
                };
            }

            try
            {
                StrictYamlReader.Read(text, new StrictYamlLimits { MaxDepth = 8, MaxEvents = 1000 });
                accepted++;
            }
            catch (StrictYamlException ex)
            {
                ex.Message.ShouldNotContain("tbl");
                refused++;
            }
        }

        accepted.ShouldBeGreaterThan(0);
        refused.ShouldBeGreaterThan(0);
    }

    private static void Check(string text, bool accepted, StrictYamlError error)
    {
        if (accepted)
        {
            Should.NotThrow(() => StrictYamlReader.Read(text, Default));
        }
        else
        {
            Should.Throw<StrictYamlException>(() => StrictYamlReader.Read(text, Default)).Error.ShouldBe(error);
        }
    }

    private static YamlScalar S(YamlMapping map, string key) =>
        map.TryGetValue(key, out var node) ? (YamlScalar)node : throw new InvalidOperationException(key);

    private static string Dump(YamlNode node) => node switch
    {
        YamlScalar s => s.Value,
        YamlSequence q => "[" + string.Join(",", q.Elements.Select(Dump)) + "]",
        YamlMapping m => "{" + string.Join(",", m.Entries.Select(e => e.Key + ":" + Dump(e.Value))) + "}",
        _ => throw new InvalidOperationException(),
    };
}
