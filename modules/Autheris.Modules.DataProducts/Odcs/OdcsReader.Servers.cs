namespace Autheris.Modules.DataProducts.Odcs;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;
using Autheris.Modules.DataProducts.Documents;

public static partial class OdcsReader
{
    private static OdcsServer ReadServer(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var id = StableId(f);
        var name = f.RequiredString("server");
        var type = f.RequiredString("type");
        var types = context.IsLatest ? OdcsSchemaTables.ServerTypesV32 : OdcsSchemaTables.ServerTypesV31;
        if (Array.IndexOf(types, type) < 0)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("type"), node);
        }

        var description = f.String("description");
        var environment = f.String("environment");
        ReadRoles(f, "roles");
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);

        var fields = context.IsLatest ? OdcsSchemaTables.ServerFieldsV32 : OdcsSchemaTables.ServerFieldsV31;
        var settings = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (fields.TryGetValue(type, out var names))
        {
            foreach (var field in names)
            {
                var value = field == "port" ? ReadPort(f, context.IsLatest) : ScalarText(f, field);
                if (value is not null)
                {
                    settings[field] = value;
                }
            }
        }

        f.Finish();
        return new OdcsServer
        {
            Id = id,
            Name = name,
            Type = type,
            Environment = environment,
            Description = description,
            Settings = settings,
        };
    }

    /// <summary>A port is an integer; in the newest version it may also be text, for example a variable reference.</summary>
    private static string? ReadPort(ObjectReader f, bool latest)
    {
        var node = f.Node("port");
        return node switch
        {
            null => null,
            YamlScalar scalar when latest || scalar.TryGetInt64(out _) => scalar.Value,
            _ => throw ReadContext.Reject(DocumentRejection.WrongType, f.ChildPath("port"), node),
        };
    }
}
