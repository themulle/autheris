namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Modules.DataProducts.Odcs;
using Shouldly;

/// <summary>The field and value tables of the reader are compared with the vendored official schemas, so schema drift is a failing test.</summary>
public sealed class OdcsSchemaAlignmentTests
{
    [Theory]
    [InlineData("v3.2.0", "odcs/schema/odcs-json-schema-v3.2.0.json")]
    [InlineData("v3.1.0", "odcs/schema/odcs-json-schema-v3.1.0.json")]
    public void Tables_match_the_vendored_schema(string version, string file)
    {
        var latest = version == "v3.2.0";
        using var doc = JsonDocument.Parse(FixtureFiles.Read(file));
        var defs = doc.RootElement.GetProperty("$defs");

        var serverTypes = defs.GetProperty("Server").GetProperty("properties").GetProperty("type").GetProperty("enum").EnumerateArray().Select(e => e.GetString()!).ToArray();
        (latest ? OdcsSchemaTables.ServerTypesV32 : OdcsSchemaTables.ServerTypesV31).ShouldBe(serverTypes);

        var fields = latest ? OdcsSchemaTables.ServerFieldsV32 : OdcsSchemaTables.ServerFieldsV31;
        foreach (var branch in defs.GetProperty("Server").GetProperty("allOf").EnumerateArray())
        {
            var type = branch.GetProperty("if").GetProperty("properties").GetProperty("type").GetProperty("const").GetString()!;
            var reference = branch.GetProperty("then").GetProperty("$ref").GetString()!.Split('/')[^1];
            var expected = defs.GetProperty("ServerSource").GetProperty(reference).GetProperty("properties").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal);
            fields[type].Order(StringComparer.Ordinal).ShouldBe(expected, type);
        }

        serverTypes.ShouldAllBe(t => fields.ContainsKey(t));

        var baseProperty = defs.GetProperty("SchemaBaseProperty");
        var logicalTypes = baseProperty.GetProperty("properties").GetProperty("logicalType").GetProperty("enum").EnumerateArray().Select(e => e.GetString()!).ToArray();
        (latest ? OdcsSchemaTables.LogicalTypesV32 : OdcsSchemaTables.LogicalTypesV31).ShouldBe(logicalTypes);

        var options = latest ? OdcsSchemaTables.LogicalTypeOptionsV32 : OdcsSchemaTables.LogicalTypeOptionsV31;
        var seen = new HashSet<string>();
        foreach (var branch in baseProperty.GetProperty("allOf").EnumerateArray().Skip(1))
        {
            var then = branch.GetProperty("then").GetProperty("properties");
            if (!then.TryGetProperty("logicalTypeOptions", out var lto))
            {
                continue;
            }

            var cond = branch.GetProperty("if");
            var consts = cond.TryGetProperty("anyOf", out var any)
                ? any.EnumerateArray().Select(a => a.GetProperty("properties").GetProperty("logicalType").GetProperty("const").GetString()!)
                : [cond.GetProperty("properties").GetProperty("logicalType").GetProperty("const").GetString()!];
            foreach (var c in consts)
            {
                seen.Add(c);
                options[c].Order(StringComparer.Ordinal).ShouldBe(lto.GetProperty("properties").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal), c);
            }
        }

        options.Keys.Order(StringComparer.Ordinal).ShouldBe(seen.Order(StringComparer.Ordinal));

        if (latest)
        {
            OdcsSchemaTables.QualityDimensions.ShouldBe(defs.GetProperty("DataQuality").GetProperty("properties").GetProperty("dimension").GetProperty("enum").EnumerateArray().Select(e => e.GetString()!).ToArray());
            var operators = defs.GetProperty("DataQualityOperators").GetProperty("anyOf").EnumerateArray()
                .SelectMany(a => a.GetProperty("properties").EnumerateObject().Select(p => p.Name))
                .Distinct()
                .Order(StringComparer.Ordinal);
            OdcsSchemaTables.QualityOperators.Order(StringComparer.Ordinal).ShouldBe(operators);
        }
    }

    [Theory]
    [InlineData("odcs/schema/odcs-json-schema-v3.2.0.json", "v3.2.0")]
    [InlineData("odcs/schema/odcs-json-schema-v3.1.0.json", "v3.1.0")]
    public void The_accepted_api_versions_are_listed_in_the_schema(string file, string version)
    {
        using var doc = JsonDocument.Parse(FixtureFiles.Read(file));
        var versions = doc.RootElement.GetProperty("properties").GetProperty("apiVersion").GetProperty("enum").EnumerateArray().Select(e => e.GetString());
        versions.ShouldContain(version);
        (version is OdcsReader.Latest or OdcsReader.Previous).ShouldBeTrue();
    }
}
