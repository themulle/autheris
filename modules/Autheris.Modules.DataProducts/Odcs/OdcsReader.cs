namespace Autheris.Modules.DataProducts.Odcs;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Yaml;
using Autheris.Application.Governance.Contracts;
using Autheris.Modules.DataProducts.Documents;

/// <summary>
/// Reads ODCS data contracts (versions v3.2.0 and v3.1.0). The reader accepts exactly the fields the declared version defines, applies the
/// custom property allowlist and the classification vocabulary, and rejects the whole document on the first violation. It reads and
/// returns; it never writes, resolves or fetches anything, and its errors never repeat document content.
/// </summary>
public static partial class OdcsReader
{
    public const string Latest = "v3.2.0";
    public const string Previous = "v3.1.0";

    /// <summary>Reads a contract from UTF-8 bytes.</summary>
    public static OdcsReadResult Read(ReadOnlySpan<byte> utf8, DocumentReadOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        YamlNode root;
        try
        {
            root = StrictYamlReader.Read(utf8, options.Limits);
        }
        catch (StrictYamlException ex)
        {
            throw new DocumentRejectedException(DocumentRejection.InvalidYaml, "$", ex.Error, ex.Line, ex.Column);
        }

        return Interpret(root, options);
    }

    /// <summary>Reads a contract from text.</summary>
    public static OdcsReadResult Read(string content, DocumentReadOptions options)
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

        return Interpret(root, options);
    }

    private static OdcsReadResult Interpret(YamlNode root, DocumentReadOptions options)
    {
        var context = new ReadContext(options);
        var f = ObjectReader.Open(context, root, "$");

        var apiVersion = f.RequiredString("apiVersion");
        if (!string.Equals(apiVersion, Latest, StringComparison.Ordinal) && !string.Equals(apiVersion, Previous, StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedApiVersion, f.ChildPath("apiVersion"));
        }

        context.IsLatest = apiVersion == Latest;
        if (!string.Equals(f.RequiredString("kind"), "DataContract", StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedKind, f.ChildPath("kind"));
        }

        var id = CommonReaders.DocumentId(f);
        var version = Bounded(f, "version", DataContractKeys.MaxVersionLength);
        var name = f.String("name");
        var tenant = f.String("tenant");
        var tags = f.Strings("tags");
        var status = CommonReaders.Status(f, required: !context.IsLatest);
        var servers = f.List("servers", (n, p) => ReadServer(context, n, p));
        if (f.Has("dataProduct"))
        {
            _ = f.String("dataProduct");
            context.Note(DocumentFindingCode.IgnoredDeprecatedField, f.ChildPath("dataProduct"));
        }

        var description = f.Object("description", ReadDescription);
        var domain = f.String("domain");
        var contextBlock = CommonReaders.Context(f, "context", allowShorthand: true, latestOnly: true, idLatestOnly: false);
        if (f.Node("schema") is YamlSequence objects && objects.Elements.Count > context.MaxTables)
        {
            throw ReadContext.Reject(DocumentRejection.TooManyTables, f.ChildPath("schema"), objects);
        }

        var schema = f.List("schema", (n, p) => ReadSchemaObject(context, n, p));
        var support = CommonReaders.Support(f, "support", product: false, idLatestOnly: false);
        var price = f.Object("price", ReadPrice);
        ReadTeam(f);
        ReadRoles(f, "roles");
        if (f.Has("slaDefaultElement"))
        {
            _ = f.String("slaDefaultElement");
            context.Note(DocumentFindingCode.IgnoredDeprecatedField, f.ChildPath("slaDefaultElement"));
        }

        var sla = f.List("slaProperties", (n, p) => ReadSlaProperty(context, n, p));
        var definitions = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        var custom = CustomPropertyReader.Read(f, CustomPropertyLevel.Contract);
        var createdAt = CommonReaders.Timestamp(f, "contractCreatedTs");
        f.Finish();

        var contract = new OdcsContract
        {
            ApiVersion = apiVersion,
            Id = id,
            Version = version,
            Name = name,
            Tenant = tenant,
            Domain = domain,
            Status = status,
            Tags = tags,
            Description = description,
            Servers = servers,
            Schema = schema,
            Support = support,
            Price = price,
            SlaProperties = sla,
            AuthoritativeDefinitions = definitions,
            Context = contextBlock,
            CreatedAt = createdAt,
            Controls = custom.Controls,
            InformationalProperties = custom.Informational,
        };
        return new OdcsReadResult(contract, context.Findings);
    }

    /// <summary>Reads a required text that is persisted with a fixed width, so a longer one, or one with control characters, is refused here and not by the store.</summary>
    private static string Bounded(ObjectReader f, string name, int maxLength)
    {
        var text = f.RequiredString(name);
        return text.Length <= maxLength && !text.Any(char.IsControl) ? text : throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath(name));
    }

    private static string? PhysicalName(ObjectReader f, int maxLength) => f.Has("physicalName") && f.Node("physicalName") is not null ? Bounded(f, "physicalName", maxLength) : null;

    private static OdcsDescription ReadDescription(ObjectReader f)
    {
        var purpose = f.String("purpose");
        var usage = f.String("usage");
        var limitations = f.String("limitations");
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        f.Finish();
        return new OdcsDescription(purpose, usage, limitations);
    }

    private static OdcsPrice ReadPrice(ObjectReader f)
    {
        _ = StableId(f);
        var amount = f.Number("priceAmount");
        var currency = f.String("priceCurrency");
        var unit = f.String("priceUnit");
        f.Finish();
        return new OdcsPrice(amount, currency, unit);
    }

    private static OdcsSlaProperty ReadSlaProperty(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var id = StableId(f);
        var property = f.RequiredString("property");
        if (!f.Has("value"))
        {
            throw ReadContext.Reject(DocumentRejection.MissingField, f.ChildPath("value"), node);
        }

        var value = ScalarText(f, "value");
        var valueExt = ScalarText(f, "valueExt");
        var unit = f.String("unit");
        var element = f.String("element");
        var driver = f.String("driver");
        var description = f.String("description");
        _ = f.String("scheduler");
        _ = f.String("schedule");
        if (context.IsLatest)
        {
            _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
            _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        }

        f.Finish();
        return new OdcsSlaProperty(id, property, value ?? valueExt, unit, element, driver, description);
    }

    /// <summary>Reads a field that may hold any scalar (string, number, integer, boolean or null) and returns its text.</summary>
    private static string? ScalarText(ObjectReader f, string name)
    {
        var node = f.Node(name);
        return node switch
        {
            null => null,
            YamlScalar scalar => scalar.Value,
            _ => throw ReadContext.Reject(DocumentRejection.WrongType, f.ChildPath(name), node),
        };
    }

    /// <summary>Reads a stable id and refuses the characters the standard excludes.</summary>
    private static string? StableId(ObjectReader f)
    {
        var id = f.String("id");
        if (id is null)
        {
            return null;
        }

        if (id.Length == 0 || id.Length > 256 || id.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '.' or '#' or '/' or '\\' or '@' or '!' or '%' or '&' or '^'))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("id"));
        }

        return id;
    }

    private static void ReadTeam(ObjectReader f)
    {
        var node = f.Node("team");
        if (node is null)
        {
            return;
        }

        var path = f.ChildPath("team");
        if (node is YamlSequence members)
        {
            for (var i = 0; i < members.Elements.Count; i++)
            {
                ReadTeamMember(f.Context, members.Elements[i], $"{path}[{i}]");
            }
        }
        else
        {
            var team = ObjectReader.Open(f.Context, node, path);
            _ = StableId(team);
            _ = team.String("name");
            _ = team.String("description");
            _ = team.List("members", (n, p) =>
            {
                ReadTeamMember(f.Context, n, p);
                return 0;
            });
            _ = team.Strings("tags");
            _ = CustomPropertyReader.Read(team, CustomPropertyLevel.Other);
            _ = CommonReaders.Links(team, "authoritativeDefinitions", idLatestOnly: false);
            team.Finish();
        }

        f.Context.NoteOnce(DocumentFindingCode.IgnoredTeam, path);
    }

    private static void ReadTeamMember(ReadContext context, YamlNode node, string path)
    {
        var member = ObjectReader.Open(context, node, path);
        _ = StableId(member);
        _ = member.RequiredString("username");
        _ = member.String("name");
        _ = member.String("description");
        _ = member.String("role");
        _ = member.String("dateIn");
        _ = member.String("dateOut");
        _ = member.String("replacedByUsername");
        _ = member.Strings("tags");
        _ = CustomPropertyReader.Read(member, CustomPropertyLevel.Other);
        _ = CommonReaders.Links(member, "authoritativeDefinitions", idLatestOnly: false);
        member.Finish();
    }

    private static void ReadRoles(ObjectReader f, string name)
    {
        var roles = f.List(name, (node, path) =>
        {
            var role = ObjectReader.Open(f.Context, node, path);
            _ = StableId(role);
            _ = role.RequiredString("role");
            _ = role.String("description");
            _ = role.String("access");
            _ = role.String("firstLevelApprovers");
            _ = role.String("secondLevelApprovers");
            _ = CustomPropertyReader.Read(role, CustomPropertyLevel.Other);
            role.Finish();
            return 0;
        });
        if (f.Has(name) || roles.Count > 0)
        {
            f.Context.NoteOnce(DocumentFindingCode.IgnoredRoles, f.ChildPath(name));
        }
    }
}
