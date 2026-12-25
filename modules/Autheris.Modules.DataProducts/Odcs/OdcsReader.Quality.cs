namespace Autheris.Modules.DataProducts.Odcs;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Yaml;
using Autheris.Modules.DataProducts.Documents;

public static partial class OdcsReader
{
    private static readonly string[] LibraryMetrics = ["nullValues", "missingValues", "invalidValues", "duplicateValues", "rowCount"];
    private static readonly string[] QualityTypes = ["text", "library", "sql", "custom"];

    private static OdcsQualityRule ReadQualityRule(ReadContext context, YamlNode node, string path)
    {
        var f = ObjectReader.Open(context, node, path);
        var id = StableId(f);
        _ = CommonReaders.Links(f, "authoritativeDefinitions", idLatestOnly: false);
        var businessImpact = f.String("businessImpact");
        _ = CustomPropertyReader.Read(f, CustomPropertyLevel.Other);
        var description = f.String("description");
        var dimension = f.String("dimension");
        if (dimension is not null && Array.IndexOf(OdcsSchemaTables.QualityDimensions, dimension) < 0)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("dimension"), node);
        }

        var method = f.String("method");
        var name = f.String("name");
        var schedule = f.String("schedule");
        var scheduler = f.String("scheduler");
        var severity = f.String("severity");
        var tags = f.Strings("tags");
        var type = f.String("type");
        if (type is not null && Array.IndexOf(QualityTypes, type) < 0)
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("type"), node);
        }

        var unit = f.String("unit");
        var metric = f.String("metric");
        var effective = type ?? (metric is not null ? "library" : "text");
        if (metric is not null && effective != "library")
        {
            throw ReadContext.Reject(DocumentRejection.UnknownField, f.Path, node);
        }

        string? rule = null;
        string? argumentText = null;
        string? query = null;
        string? engine = null;
        string? implementation = null;
        IReadOnlyList<OdcsQualityOperator> operators = [];
        switch (effective)
        {
            case "library":
                if (metric is null || Array.IndexOf(LibraryMetrics, metric) < 0)
                {
                    throw ReadContext.Reject(DocumentRejection.InvalidValue, f.ChildPath("metric"), node);
                }

                rule = f.String("rule");
                var arguments = f.Node("arguments");
                if (arguments is not null and not YamlMapping)
                {
                    throw ReadContext.Reject(DocumentRejection.WrongType, f.ChildPath("arguments"), arguments);
                }

                argumentText = arguments is null ? null : CustomPropertyReader.TextOf(arguments);
                operators = ReadOperators(f);
                break;
            case "sql":
                query = f.RequiredString("query");
                operators = ReadOperators(f);
                break;
            case "custom":
                engine = f.RequiredString("engine");
                implementation = ReadImplementation(f);
                break;
        }

        f.Finish();
        return new OdcsQualityRule
        {
            Id = id,
            Name = name,
            Description = description,
            Type = effective,
            Dimension = dimension,
            Severity = severity,
            Metric = effective == "library" ? metric : null,
            Rule = rule,
            Arguments = argumentText,
            Query = query,
            Engine = engine,
            Implementation = implementation,
            Unit = unit,
            Method = method,
            Schedule = schedule,
            Scheduler = scheduler,
            BusinessImpact = businessImpact,
            Tags = tags,
            Operators = operators,
        };
    }

    private static string ReadImplementation(ObjectReader f)
    {
        var node = f.Node("implementation") ?? throw ReadContext.Reject(DocumentRejection.MissingField, f.ChildPath("implementation"));
        return node switch
        {
            YamlScalar scalar => scalar.Value,
            _ => CustomPropertyReader.CanonicalText(node, f.ChildPath("implementation")),
        };
    }

    private static IReadOnlyList<OdcsQualityOperator> ReadOperators(ObjectReader f)
    {
        var result = new List<OdcsQualityOperator>();
        foreach (var name in OdcsSchemaTables.QualityOperators)
        {
            if (!f.Has(name))
            {
                continue;
            }

            var node = f.Node(name);
            var path = f.ChildPath(name);
            switch (name)
            {
                case "mustBe" or "mustNotBe":
                    result.Add(new OdcsQualityOperator(name, [ScalarOf(node, path)]));
                    break;
                case "mustBeBetween" or "mustNotBeBetween":
                    if (node is not YamlSequence { Elements.Count: 2 } pair || pair.Elements.Any(i => !IsNumber(i)))
                    {
                        throw ReadContext.Reject(DocumentRejection.WrongType, path, node);
                    }

                    result.Add(new OdcsQualityOperator(name, pair.Elements.Select(i => ((YamlScalar)i).Value).ToArray()));
                    break;
                default:
                    if (!IsNumber(node))
                    {
                        throw ReadContext.Reject(DocumentRejection.WrongType, path, node);
                    }

                    result.Add(new OdcsQualityOperator(name, [((YamlScalar)node!).Value]));
                    break;
            }
        }

        return result;
    }

    private static bool IsNumber(YamlNode? node) => node is YamlScalar scalar && scalar.TryGetDecimal(out _);

    private static string ScalarOf(YamlNode? node, string path) =>
        node is YamlScalar scalar ? scalar.Value : throw ReadContext.Reject(DocumentRejection.WrongType, path, node);
}
