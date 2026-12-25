namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;

/// <summary>Readers for the building blocks that both standards share.</summary>
internal static class CommonReaders
{
    /// <summary>Reads a list of authoritative definitions (<c>id</c>, <c>url</c>, <c>type</c>, <c>description</c>).</summary>
    /// <param name="idLatestOnly">True when the <c>id</c> field exists only in the newest version of the standard.</param>
    public static IReadOnlyList<DocumentLink> Links(ObjectReader owner, string name, bool idLatestOnly)
    {
        var links = owner.List(name, (node, path) =>
        {
            var item = ObjectReader.Open(owner.Context, node, path);
            var id = item.String("id", idLatestOnly);
            var url = item.RequiredString("url");
            var type = item.RequiredString("type");
            var description = item.String("description");
            item.Finish();
            return new DocumentLink(id, type, LinkValidator.Check(url, item.ChildPath("url")), description);
        });
        if (links.Count > 0)
        {
            owner.Context.Note(DocumentFindingCode.LinkNotStored, owner.ChildPath(name));
        }

        return links;
    }

    /// <summary>Reads a list of support channels.</summary>
    /// <param name="product">True for the data product standard, which requires a <c>url</c> and allows tags and definitions.</param>
    public static IReadOnlyList<DocumentSupportChannel> Support(ObjectReader owner, string name, bool product, bool idLatestOnly)
    {
        return owner.List(name, (node, path) =>
        {
            var item = ObjectReader.Open(owner.Context, node, path);
            var id = item.String("id", idLatestOnly);
            var channel = item.RequiredString("channel");
            var url = product ? item.RequiredString("url") : item.String("url");
            var description = item.String("description");
            var tool = item.String("tool");
            var scope = item.String("scope");
            var invitation = item.String("invitationUrl");
            if (product)
            {
                _ = item.Strings("tags");
                _ = CustomPropertyReader.Read(item, CustomPropertyLevel.Other);
                _ = Links(item, "authoritativeDefinitions", idLatestOnly);
            }
            else
            {
                _ = CustomPropertyReader.Read(item, CustomPropertyLevel.Other);
            }

            item.Finish();
            return new DocumentSupportChannel(
                id,
                channel,
                url is null ? null : LinkValidator.Check(url, item.ChildPath("url"), allowMailto: true),
                description,
                tool,
                scope,
                invitation is null ? null : LinkValidator.Check(invitation, item.ChildPath("invitationUrl"), allowMailto: true));
        });
    }

    /// <summary>Reads a list of synonyms.</summary>
    public static IReadOnlyList<DocumentSynonym> Synonyms(ObjectReader owner, string name, bool latestOnly)
    {
        return owner.List(
            name,
            (node, path) =>
            {
                var item = ObjectReader.Open(owner.Context, node, path);
                _ = item.String("id");
                var text = item.RequiredString("synonym");
                var description = item.String("description");
                var locale = item.String("locale");
                _ = item.String("source");
                _ = item.String("status");
                _ = CustomPropertyReader.Read(item, CustomPropertyLevel.Other);
                item.Finish();
                return new DocumentSynonym(text, locale, description);
            },
            latestOnly);
    }

    /// <summary>Reads an AI context block: either a plain string (instructions only) or an object.</summary>
    public static DocumentContext? Context(ObjectReader owner, string name, bool allowShorthand, bool latestOnly, bool idLatestOnly)
    {
        var node = owner.Node(name, latestOnly);
        if (node is null)
        {
            return null;
        }

        var path = owner.ChildPath(name);
        if (node is YamlScalar scalar)
        {
            return allowShorthand ? new DocumentContext(scalar.Value, [], []) : throw ReadContext.Reject(DocumentRejection.WrongType, path, node);
        }

        var item = ObjectReader.Open(owner.Context, node, path);
        var instructions = item.String("instructions");
        var statements = item.List("verifiedStatements", (n, p) =>
        {
            var s = ObjectReader.Open(owner.Context, n, p);
            var id = s.String("id");
            var question = s.RequiredString("question");
            var answer = s.String("answer");
            _ = Links(s, "authoritativeDefinitions", idLatestOnly);
            _ = s.Strings("tags");
            _ = CustomPropertyReader.Read(s, CustomPropertyLevel.Other);
            s.Finish();
            return new DocumentVerifiedStatement(id, question, answer);
        });
        var constraints = item.List("constraints", (n, p) =>
        {
            var c = ObjectReader.Open(owner.Context, n, p);
            _ = c.String("id");
            var text = c.RequiredString("constraint");
            _ = Links(c, "authoritativeDefinitions", idLatestOnly);
            _ = c.Strings("tags");
            _ = CustomPropertyReader.Read(c, CustomPropertyLevel.Other);
            c.Finish();
            return text;
        });
        item.Finish();
        return new DocumentContext(instructions, statements, constraints);
    }

    /// <summary>Parses the <c>status</c> field.</summary>
    public static DocumentStatus? Status(ObjectReader owner, bool required)
    {
        var text = required ? owner.RequiredString("status") : owner.String("status");
        if (text is null)
        {
            return null;
        }

        return DocumentStatuses.TryParse(text, out var status) ? status : throw ReadContext.Reject(DocumentRejection.InvalidStatus, owner.ChildPath("status"));
    }

    /// <summary>Parses a timestamp field (<c>contractCreatedTs</c>, <c>productCreatedTs</c>).</summary>
    public static DateTimeOffset? Timestamp(ObjectReader owner, string name)
    {
        var text = owner.String(name);
        if (text is null)
        {
            return null;
        }

        return CustomPropertyReader.TryParseTimestamp(text, out var value) && text.Length > 10
            ? value
            : throw ReadContext.Reject(DocumentRejection.InvalidValue, owner.ChildPath(name));
    }

    /// <summary>Checks that a document id is usable as an identifier of the document: short, printable text without surrounding space.</summary>
    public static string DocumentId(ObjectReader owner, string name = "id")
    {
        var text = owner.RequiredString(name);
        if (text.Length > 256 || !string.Equals(text, text.Trim(), StringComparison.Ordinal) || HasControl(text))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, owner.ChildPath(name));
        }

        return text;
    }

    private static bool HasControl(string text)
    {
        foreach (var c in text)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }
}
