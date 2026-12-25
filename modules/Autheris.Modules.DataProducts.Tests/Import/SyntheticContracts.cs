namespace Autheris.Modules.DataProducts.Tests.Import;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

/// <summary>A generated table: its schema, its name and its columns.</summary>
internal sealed record SyntheticTable(string Schema, string Name, IReadOnlyList<string> Columns);

/// <summary>
/// Generates a set of contracts in the shape a catalog emits: many small schemas, one contract with the maximum number of tables, and one schema that
/// is split over several contracts. Names are neutral and the output is the same on every run.
/// </summary>
internal static class SyntheticContracts
{
    public const int SplitParts = 8;
    public const int LargeTables = 2000;

    private static readonly string[] Classes = ["public", "internal", "confidential", "secret"];
    private static readonly string[] Categories = ["PII", "PII_SPECIAL", "FINANCIAL", "CREDENTIALS"];

    public sealed record Contract(string Id, string Yaml, IReadOnlyList<SyntheticTable> Tables);

    /// <summary>128 contracts: 119 small ones, one with 2,000 tables and eight that share the schema <c>ledger</c>.</summary>
    public static IReadOnlyList<Contract> All()
    {
        var result = new List<Contract>();
        for (var i = 0; i < 119; i++)
        {
            result.Add(Build($"area-{N(i)}", $"area{N(i)}", 0, 3 + (i % 18), 4 + (i % 9)));
        }

        result.Add(Build("large", "large", 0, LargeTables, 10));
        for (var part = 0; part < SplitParts; part++)
        {
            result.Add(Build($"ledger-{N(part)}", "ledger", part * 60, 60, 12));
        }

        return result;
    }

    public static Contract Build(string id, string schema, int firstTable, int tableCount, int columnCount)
    {
        var tables = Enumerable.Range(firstTable, tableCount)
            .Select(t => new SyntheticTable(schema, $"entity_{N(t)}", [.. Enumerable.Range(0, columnCount).Select(c => c == 0 ? "id" : c == 1 ? "parent_id" : $"field_{N(c)}")]))
            .ToList();
        var sb = new StringBuilder();
        sb.Append($$"""
            apiVersion: v3.2.0
            kind: DataContract
            id: {{id}}
            version: 1.0.0
            status: active
            servers:
              - server: main
                type: postgres
                environment: prod
                host: db.example.org
                database: warehouse
                schema: {{schema}}
            customProperties:
              - property: acme_release
                value: "2026.1"
            schema:

            """.ReplaceLineEndings("\n"));
        for (var t = 0; t < tables.Count; t++)
        {
            AppendTable(sb, tables[t], t, t == 0 ? tables[0].Name : tables[t - 1].Name);
        }

        return new Contract(id, sb.ToString(), tables);
    }

    private static void AppendTable(StringBuilder sb, SyntheticTable table, int number, string parent)
    {
        sb.Append($$"""
              - name: {{table.Name}}
                physicalType: table
                businessName: Entity {{number}}
                description: Records of entity {{number}} as the source system keeps them.
                dataGranularityDescription: One row per entity and version
                synonyms:
                  - { synonym: Thing {{number}}, locale: en }
                  - { synonym: Item {{number}}, locale: en }
                customProperties:
                  - { property: autheris_protectionClass, value: {{Classes[number % 4]}} }
                  - { property: autheris_logicalTable, value: {{table.Schema}}.entity }
                  - { property: acme_owner_area, value: area }
                relationships:
                  - { type: foreignKey, from: {{table.Name}}.parent_id, to: {{parent}}.id }
                properties:

            """.ReplaceLineEndings("\n"));
        for (var c = 0; c < table.Columns.Count; c++)
        {
            sb.Append(CultureInfo.InvariantCulture, $"      - name: {table.Columns[c]}\n        logicalType: string\n        physicalType: varchar(40)\n        businessName: Field {c}\n        description: Field {c} of entity {number}\n");
            if (c % 5 == 2)
            {
                // A category in the standard field and the class of the column in its own control.
                sb.Append(CultureInfo.InvariantCulture, $"        classification: {Categories[(number + c) % 4]}\n        customProperties:\n          - {{ property: autheris_columnProtectionClass, value: {Classes[2 + (c % 2)]} }}\n");
            }
            else if (c % 5 == 3)
            {
                sb.Append(CultureInfo.InvariantCulture, $"        classification: {Classes[(number + c) % 4]}\n        synonyms:\n          - {{ synonym: Property {c} }}\n");
            }
        }
    }

    private static string N(int value) => value.ToString(CultureInfo.InvariantCulture);
}
