namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

public static partial class TrinoMetadataQueryHandler
{
    private static readonly Regex InfoSchemaIdentifierRegex = new(
        @"^""?([A-Za-z_][A-Za-z0-9_]*)""?$", RegexOptions.CultureInvariant, RegexTimeout);

    private static readonly Regex InfoSchemaPredicateRegex = new(
        @"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'([^']*)'$", RegexOptions.CultureInvariant, RegexTimeout);

    private static readonly Regex InfoSchemaAndRegex = new(
        @"\s+AND\s+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);

    /// <summary>
    /// The accepted shape of an <c>information_schema</c> query: a select list of plain output columns (or <c>*</c>) and an optional WHERE
    /// that is a conjunction of equalities on filterable columns. Every other shape is refused instead of answered as a different query.
    /// </summary>
    private sealed class InfoSchemaShape
    {
        private static readonly string[] CatalogFilters = ["table_catalog", "table_schema", "table_name"];

        private InfoSchemaShape(IReadOnlyList<string>? select, Dictionary<string, string> filters)
        {
            Select = select;
            Filters = filters;
        }

        public IReadOnlyList<string>? Select { get; }

        public Dictionary<string, string> Filters { get; }

        public static InfoSchemaShape Parse(string view, string selectList, string trailing)
        {
            var (outputs, filterable) = view switch
            {
                "schemata" => (new[] { "catalog_name", "schema_name" }, new[] { "catalog_name", "schema_name" }),
                "tables" => (new[] { "table_catalog", "table_schema", "table_name", "table_type" }, CatalogFilters),
                _ => (new[] { "table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "is_nullable", "data_type" },
                    new[] { "table_catalog", "table_schema", "table_name", "column_name" })
            };

            List<string>? select = null;
            if (selectList.Trim() != "*")
            {
                select = [];
                foreach (var item in selectList.Split(','))
                {
                    var match = InfoSchemaIdentifierRegex.Match(item.Trim());
                    var output = match.Success ? outputs.FirstOrDefault(o => string.Equals(o, match.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) : null;
                    if (output is null)
                    {
                        throw TrinoJdbcMetadataShapes.NotSupported();
                    }

                    select.Add(output);
                }
            }

            var filters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var rest = trailing.Trim();
            if (rest.Length > 0)
            {
                if (rest.Length < 6 || !rest.StartsWith("WHERE", StringComparison.OrdinalIgnoreCase) || !char.IsWhiteSpace(rest[5]))
                {
                    throw TrinoJdbcMetadataShapes.NotSupported();
                }

                foreach (var part in InfoSchemaAndRegex.Split(rest[5..].Trim()))
                {
                    var match = InfoSchemaPredicateRegex.Match(part.Trim());
                    if (!match.Success
                        || !filterable.Contains(match.Groups[1].Value, StringComparer.OrdinalIgnoreCase)
                        || !filters.TryAdd(match.Groups[1].Value, match.Groups[2].Value))
                    {
                        throw TrinoJdbcMetadataShapes.NotSupported();
                    }
                }
            }

            return new InfoSchemaShape(select, filters);
        }

        public Autheris.Application.Sql.Interfaces.GovernedSqlResult Project(Autheris.Application.Sql.Interfaces.GovernedSqlResult result)
        {
            var select = Select;
            if (select is null)
            {
                return result;
            }

            var rows = result.Rows
                .Select(row => (IReadOnlyDictionary<string, object?>)select.ToDictionary(c => c, c => row.TryGetValue(c, out var v) ? v : null, StringComparer.OrdinalIgnoreCase))
                .ToList();
            return result with { Columns = select, Rows = rows };
        }
    }
}
