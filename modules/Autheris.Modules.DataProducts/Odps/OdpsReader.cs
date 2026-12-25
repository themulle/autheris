namespace Autheris.Modules.DataProducts.Odps;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;
using Autheris.Modules.DataProducts.Documents;

/// <summary>
/// Reads ODPS data product documents (versions v1.1.0 and v1.0.0). The standard has no field for an executable definition, so nothing read
/// here can create or change what a product loads. Fields of the newest version are refused in a document that declares the older one.
/// </summary>
public static class OdpsReader
{
    public const string Latest = "v1.1.0";
    public const string Previous = "v1.0.0";

    /// <summary>Reads a product from UTF-8 bytes.</summary>
    public static OdpsReadResult Read(ReadOnlySpan<byte> utf8, DocumentReadOptions options)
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

    /// <summary>Reads a product from text.</summary>
    public static OdpsReadResult Read(string content, DocumentReadOptions options)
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

    private static OdpsReadResult Interpret(YamlNode root, DocumentReadOptions options)
    {
        var context = new ReadContext(options) { CustomPropertyIdSinceLatest = true };
        var f = ObjectReader.Open(context, root, "$");

        var apiVersion = f.RequiredString("apiVersion");
        if (!string.Equals(apiVersion, Latest, StringComparison.Ordinal) && !string.Equals(apiVersion, Previous, StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedApiVersion, f.ChildPath("apiVersion"));
        }

        context.IsLatest = apiVersion == Latest;
        if (!string.Equals(f.RequiredString("kind"), "DataProduct", StringComparison.Ordinal))
        {
            throw ReadContext.Reject(DocumentRejection.UnsupportedKind, f.ChildPath("kind"));
        }

        var id = CommonReaders.DocumentId(f);
        var name = f.String("name");
        var deprecated = f.Bool("deprecated", latestOnly: true) ?? false;
        var synonyms = CommonReaders.Synonyms(f, "synonyms", latestOnly: true);
        var version = f.String("version");
        var status = CommonReaders.Status(f, required: !context.IsLatest);
        var domain = f.String("domain");
        var type = f.String("type", latestOnly: true);
        var contextBlock = CommonReaders.Context(f, "context", allowShorthand: false, latestOnly: true, idLatestOnly: true);
        var tenant = f.String("tenant");
        var definitions = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: true);
        var description = f.Object("description", ReadDescription);
        var custom = CustomPropertyReader.Read(f, CustomPropertyLevel.Product);
        var tags = f.Strings("tags");
        var inputs = f.List("inputPorts", (n, p) => ReadInputPort(context, n, p));
        var outputs = f.List("outputPorts", (n, p) => ReadOutputPort(context, n, p));
        ReadManagementPorts(f);
        var support = CommonReaders.Support(f, "support", product: true, idLatestOnly: true);
        ReadTeam(f);
        var createdAt = CommonReaders.Timestamp(f, "productCreatedTs");
        f.Finish();

        var product = new OdpsProduct
        {
            ApiVersion = apiVersion,
            Id = id,
            Name = name,
            Version = version,
            Status = status,
            Deprecated = deprecated,
            Domain = domain,
            Type = type,
            Tenant = tenant,
            Purpose = description?.Purpose,
            Usage = description?.Usage,
            Limitations = description?.Limitations,
            Tags = tags,
            Synonyms = synonyms,
            AuthoritativeDefinitions = definitions,
            InputPorts = inputs,
            OutputPorts = outputs,
            Support = support,
            Context = contextBlock,
            CreatedAt = createdAt,
            Controls = custom.Controls,
            InformationalProperties = custom.Informational,
        };
        return new OdpsReadResult(product, context.Findings);
    }

    private sealed record DescriptionBlock(string? Purpose, string? Usage, string? Limitations);

    private static DescriptionBlock ReadDescription(ObjectReader f)
    {
        var purpose = f.String("purpose");
        var limitations = f.String("limitations");
        var usage = f.String("usage");
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: true);
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        f.Finish();
        return new DescriptionBlock(purpose, usage, limitations);
    }

    private static OdpsInputPort ReadInputPort(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var deprecated = f.Bool("deprecated", latestOnly: true) ?? false;
        var id = f.String("id", latestOnly: true);
        var name = f.RequiredString("name");
        var version = context.IsLatest ? f.String("version") : f.RequiredString("version");
        var contractId = context.IsLatest ? f.String("contractId") : f.RequiredString("contractId");
        _ = f.Strings("tags");
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: true);
        f.Finish();
        return new OdpsInputPort(name, id, version, contractId, deprecated);
    }

    private static OdpsOutputPort ReadOutputPort(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var deprecated = f.Bool("deprecated", latestOnly: true) ?? false;
        var id = f.String("id", latestOnly: true);
        var name = f.RequiredString("name");
        var description = f.String("description");
        var type = f.String("type");
        var version = context.IsLatest ? f.String("version") : f.RequiredString("version");
        var contractId = f.String("contractId");
        ReadSbom(f);
        var inputContracts = f.List("inputContracts", (n, p) =>
        {
            var c = ObjectReader.Open(context, n, p);
            var contractIdValue = c.RequiredString("id");
            var contractVersion = c.RequiredString("version");
            c.Finish();
            return new OdpsInputContract(contractIdValue, contractVersion);
        });
        var synonyms = CommonReaders.Synonyms(f, "synonyms", latestOnly: true);
        var tags = f.Strings("tags");
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: true);
        var contextBlock = CommonReaders.Context(f, "context", allowShorthand: false, latestOnly: true, idLatestOnly: true);
        f.Finish();
        return new OdpsOutputPort
        {
            Name = name,
            Id = id,
            Version = version,
            ContractId = contractId,
            Type = type,
            Description = description,
            Deprecated = deprecated,
            InputContracts = inputContracts,
            Tags = tags,
            Synonyms = synonyms,
            Context = contextBlock,
        };
    }

    private static void ReadSbom(ObjectReader output)
    {
        var items = output.List("sbom", (node, path) =>
        {
            var f = ObjectReader.Open(output.Context, node, path);
            _ = f.String("id", latestOnly: true);
            _ = f.String("type");
            var url = output.Context.IsLatest ? f.String("url") : f.RequiredString("url");
            if (url is not null)
            {
                _ = LinkValidator.Check(url, f.ChildPath("url"));
            }

            if (output.Context.IsLatest)
            {
                _ = f.Strings("tags");
                _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
                _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: true);
            }

            f.Finish();
            return 0;
        });
        if (output.Has("sbom") || items.Count > 0)
        {
            output.Context.Note(DocumentFindingCode.IgnoredPortDetails, output.ChildPath("sbom"));
        }
    }

    private static void ReadManagementPorts(ObjectReader f)
    {
        var items = f.List("managementPorts", (node, path) =>
        {
            var port = ObjectReader.Open(f.Context, node, path);
            _ = port.Bool("deprecated", latestOnly: true);
            _ = port.String("id", latestOnly: true);
            _ = port.RequiredString("name");
            _ = port.RequiredString("content");
            _ = port.String("type");
            var url = port.String("url");
            if (url is not null)
            {
                _ = LinkValidator.Check(url, port.ChildPath("url"));
            }

            _ = port.String("channel");
            _ = port.String("description");
            _ = port.Strings("tags");
            _ = CustomPropertyReader.Read(port, CustomPropertyLevel.Other);
            _ = CommonReaders.Links(port, "authoritativeDefinitions", idLatestOnly: true);
            port.Finish();
            return 0;
        });
        if (f.Has("managementPorts") || items.Count > 0)
        {
            f.Context.Note(DocumentFindingCode.IgnoredPortDetails, f.ChildPath("managementPorts"));
        }
    }

    private static void ReadTeam(ObjectReader f)
    {
        var node = f.Node("team");
        if (node is null)
        {
            return;
        }

        var path = f.ChildPath("team");
        var team = ObjectReader.Open(f.Context, node, path);
        _ = team.String("name");
        _ = team.String("description");
        _ = team.List("members", (n, p) =>
        {
            var member = ObjectReader.Open(f.Context, n, p);
            _ = member.String("id", latestOnly: true);
            _ = member.RequiredString("username");
            _ = member.String("name");
            _ = member.String("description");
            _ = member.String("role");
            _ = member.String("dateIn");
            _ = member.String("dateOut");
            _ = member.String("replacedByUsername");
            _ = member.Strings("tags");
            _ = CustomPropertyReader.Read(member, CustomPropertyLevel.Other);
            _ = CommonReaders.Links(member, "authoritativeDefinitions", idLatestOnly: true);
            member.Finish();
            return 0;
        });
        _ = team.Strings("tags");
        _ = CustomPropertyReader.Read(team, CustomPropertyLevel.Other);
        _ = CommonReaders.Links(team, "authoritativeDefinitions", idLatestOnly: true);
        team.Finish();
        f.Context.NoteOnce(DocumentFindingCode.IgnoredTeam, path);
    }
}
