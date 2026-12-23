namespace Autheris.Modules.DataProducts.Glossaries;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Common.Yaml;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;

/// <summary>The result of reading a glossary: the document and what the reader noticed without acting on it.</summary>
public sealed record GlossaryReadResult(GlossaryDocument Glossary, IReadOnlyList<DocumentFinding> Findings);

/// <summary>
/// Reads a glossary document (<c>autheris.glossary/v1</c>) with the YAML reader and the limits of the contracts. It accepts exactly the defined fields and
/// refuses the whole document on the first violation. Labels and definitions are untrusted: control and invisible characters are removed and long texts are
/// cut. Its errors never repeat document content.
/// </summary>
public static class GlossaryReader
{
    public const string ApiVersion = "autheris.glossary/v1";
    public const string Kind = "Glossary";

    public static GlossaryReadResult Read(string content, DocumentReadOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        YamlNode root;
        try
        {
            root = StrictYamlReader.Read(content, options.Limits);
        }
        catch (StrictYamlException ex)
        {
            throw new DocumentRejectedException(DocumentRejection.InvalidYaml, "$", ex.Error, ex.Line, ex.Column);
        }

        var context = new ReadContext(options) { IsLatest = true };
        var f = ObjectReader.Open(context, root, "$");
        if (f.RequiredString("apiVersion") != ApiVersion)
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedApiVersion, f.ChildPath("apiVersion"));
        }

        if (f.RequiredString("kind") != Kind)
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedKind, f.ChildPath("kind"));
        }

        var id = Id(f, "id").ToLowerInvariant();
        var version = f.RequiredString("version");
        if (version.Length > GlossaryRules.MaxVersionLength || version.Any(char.IsControl))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("version"));
        }

        // An empty list removes every term, so the list itself must be there.
        var list = f.Node("concepts") ?? throw ReadContext.Reject(DocumentRejection.MissingField, f.ChildPath("concepts"));
        if (list is YamlSequence { Elements.Count: > GlossaryRules.MaxConcepts })
        {
            throw ReadContext.Reject(DocumentRejection.TooManyTerms, f.ChildPath("concepts"), list);
        }

        var concepts = f.List("concepts", (n, p) => ReadConcept(context, n, p));
        f.Finish();
        Check(context, concepts);
        return new GlossaryReadResult(new GlossaryDocument(id, version, concepts), context.Findings);
    }

    private static GlossaryConcept ReadConcept(ReadContext context, YamlNode node, string path)
    {
        var c = ObjectReader.Open(context, node, path);
        var id = Id(c, "id");
        var statusText = c.String("status") ?? "proposed";
        if (!Enum.TryParse<GlossaryTermStatus>(statusText, ignoreCase: true, out var status) || !string.Equals(status.ToString(), statusText, StringComparison.OrdinalIgnoreCase))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidStatus, c.ChildPath("status"), node, [.. Enum.GetValues<GlossaryTermStatus>().Select(GlossaryRules.ToWire)]);
        }

        var preferred = Texts(c, "prefLabel", GlossaryRules.CleanLabel);
        if (preferred.Count == 0)
        {
            throw ReadContext.Reject(DocumentRejection.MissingField, c.ChildPath("prefLabel"), node);
        }

        var concept = new GlossaryConcept(id, status, preferred)
        {
            Domain = GlossaryRules.CleanLabel(c.String("domain")),
            AltLabel = Labels(c, "altLabel"),
            HiddenLabel = Labels(c, "hiddenLabel"),
            Definition = Texts(c, "definition", GlossaryRules.CleanDefinition),
            Broader = c.Has("broader") && c.Node("broader") is not null ? Id(c, "broader") : null,
            Related = c.List("related", (n, p) => n is YamlScalar { IsNull: false } s && GlossaryRules.IsId(s.Value) ? s.Value : throw ReadContext.Reject(DocumentRejection.InvalidValue, p, n)),
        };
        if (concept.Related.Count > GlossaryRules.MaxRelated)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, c.ChildPath("related"), node);
        }

        c.Finish();
        return concept;
    }

    private static string Id(ObjectReader owner, string field)
    {
        var id = owner.RequiredString(field);
        return GlossaryRules.IsId(id) ? id : throw ReadContext.Reject(DocumentRejection.InvalidValue, owner.ChildPath(field), owner.Source);
    }

    private static List<string> Labels(ObjectReader owner, string field)
    {
        var raw = owner.Strings(field);
        return raw.Count <= GlossaryRules.MaxLabelsPerConcept
            ? [.. raw.Select(GlossaryRules.CleanLabel).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)]
            : throw ReadContext.Reject(DocumentRejection.InvalidValue, owner.ChildPath(field), owner.Source);
    }

    /// <summary>A mapping from language code to text.</summary>
    private static Dictionary<string, string> Texts(ObjectReader owner, string field, Func<string?, string?> clean)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var path = owner.ChildPath(field);
        if (owner.Node(field) is not { } node)
        {
            return result;
        }

        if (node is not YamlMapping map)
        {
            throw ReadContext.Reject(DocumentRejection.NotAMapping, path, node);
        }

        foreach (var entry in map.Entries)
        {
            if (entry.Value is not YamlScalar scalar)
            {
                throw ReadContext.Reject(DocumentRejection.WrongType, path, entry.Value);
            }

            if (!GlossaryRules.IsLanguage(entry.Key) || result.Count >= GlossaryRules.MaxLanguages || result.ContainsKey(entry.Key.ToLowerInvariant()))
            {
                throw ReadContext.Reject(DocumentRejection.InvalidValue, path, entry.Value);
            }

            if (!scalar.IsNull && clean(scalar.Value) is { } text)
            {
                result[entry.Key.ToLowerInvariant()] = text;
            }
        }

        return result;
    }

    private static void Check(ReadContext context, IReadOnlyList<GlossaryConcept> concepts)
    {
        var byId = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var preferred = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < concepts.Count; i++)
        {
            if (!byId.TryAdd(concepts[i].Id, i))
            {
                throw ReadContext.Reject(DocumentRejection.DuplicateTerm, Path(i));
            }

            if (concepts[i].PrefLabel.Any(l => !preferred.Add(l.Key + "\n" + l.Value)))
            {
                throw ReadContext.Reject(DocumentRejection.DuplicatePreferredLabel, Path(i) + ".prefLabel");
            }
        }

        // A term has at most one broader term, so every walk is a line: a term met again on the same walk closes a cycle.
        var walked = new int[concepts.Count];
        for (var start = 0; start < concepts.Count; start++)
        {
            for (int? at = start; at is { } i && walked[i] != start + 1; at = BroaderOf(i))
            {
                if (walked[i] != 0)
                {
                    break;
                }

                walked[i] = start + 1;
                if (BroaderOf(i) is { } next && walked[next] == start + 1)
                {
                    throw ReadContext.Reject(DocumentRejection.BroaderCycle, Path(i) + ".broader");
                }
            }

            var concept = concepts[start];
            if (concept.Broader is { } broader && !byId.ContainsKey(broader))
            {
                context.Note(DocumentFindingCode.UnknownTerm, Path(start) + ".broader");
            }

            if (concept.Related.Any(r => !byId.ContainsKey(r)))
            {
                context.Note(DocumentFindingCode.UnknownTerm, Path(start) + ".related");
            }
        }

        int? BroaderOf(int i) => concepts[i].Broader is { } id && byId.TryGetValue(id, out var index) ? index : null;
    }

    private static string Path(int index) => $"$.concepts[{index.ToString(CultureInfo.InvariantCulture)}]";
}
