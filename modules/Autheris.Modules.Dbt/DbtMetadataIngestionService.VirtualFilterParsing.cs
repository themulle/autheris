namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Parsing of the virtual filters and access profiles of a dbt governance import payload (moved out of the main file unchanged).</summary>
public sealed partial class DbtMetadataIngestionService
{
    private static List<VirtualFilter> ParseVirtualFilters(JsonElement element)
    {
        var result = new List<VirtualFilter>();
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                var filter = ParseSingleFilter(prop.Name, prop.Value);
                if (filter != null) result.Add(filter);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                var name = item.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (string.IsNullOrWhiteSpace(name)) continue;
                var filter = ParseSingleFilter(name, item);
                if (filter != null) result.Add(filter);
            }
        }
        return result;
    }

    private static VirtualFilter? ParseSingleFilter(string name, JsonElement val)
    {
        var source = val.TryGetProperty("source", out var sProp) ? sProp.GetString() ?? "" : "";
        var sql = val.TryGetProperty("sql", out var sqlProp) ? sqlProp.GetString() : null;
        var validFrom = val.TryGetProperty("valid_from", out var vfProp) ? vfProp.GetString() : null;
        var validTo = val.TryGetProperty("valid_to", out var vtProp) ? vtProp.GetString() : null;

        var keyCols = new List<string>();
        if (val.TryGetProperty("key_columns", out var kcProp) && kcProp.ValueKind == JsonValueKind.Array)
        {
            foreach (var k in kcProp.EnumerateArray()) if (k.GetString() is string s) keyCols.Add(s);
        }

        var supersedes = new List<string>();
        if (val.TryGetProperty("supersedes", out var supProp) && supProp.ValueKind == JsonValueKind.Array)
        {
            foreach (var s in supProp.EnumerateArray()) if (s.GetString() is string str) supersedes.Add(str);
        }

        StructuredFilterDefinition? structured = null;
        if (val.TryGetProperty("from", out var fromProp) && fromProp.ValueKind == JsonValueKind.Object)
        {
            var fromTableStr = fromProp.TryGetProperty("table", out var ftProp) ? ftProp.GetString() ?? "" : "";
            var fromAlias = fromProp.TryGetProperty("alias", out var faProp) ? faProp.GetString() ?? "" : "";
            var parts = fromTableStr.Split('.');
            var fromTable = parts.Length == 2 ? new TableIdentifier(source, parts[0], parts[1]) : new TableIdentifier(source, "dbo", fromTableStr);

            var joins = new List<FilterJoin>();
            if (val.TryGetProperty("joins", out var joinsProp) && joinsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var j in joinsProp.EnumerateArray())
                {
                    var jTableStr = j.TryGetProperty("table", out var jt) ? jt.GetString() ?? "" : "";
                    var jAlias = j.TryGetProperty("alias", out var ja) ? ja.GetString() ?? "" : "";
                    var jLeft = j.TryGetProperty("left", out var jl) ? jl.GetString() ?? "" : "";
                    var jRight = j.TryGetProperty("right", out var jr) ? jr.GetString() ?? "" : "";
                    var jParts = jTableStr.Split('.');
                    var jTable = jParts.Length == 2 ? new TableIdentifier(source, jParts[0], jParts[1]) : new TableIdentifier(source, "dbo", jTableStr);
                    joins.Add(new FilterJoin(jTable, jAlias, jLeft, jRight));
                }
            }

            var whereConditions = new List<FilterCondition>();
            if (val.TryGetProperty("where", out var whereProp) && whereProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var w in whereProp.EnumerateArray())
                {
                    var col = w.TryGetProperty("column", out var wc) ? wc.GetString() ?? "" : "";
                    var opStr = w.TryGetProperty("op", out var wo) ? wo.GetString() ?? "eq" : "eq";
                    var wVal = w.TryGetProperty("value", out var wv) ? ReadConditionValue(wv, name) : null;
                    var op = opStr.ToLowerInvariant() switch
                    {
                        "eq" => FilterConditionOperator.Eq,
                        "neq" => FilterConditionOperator.NotEq,
                        "is_null" => FilterConditionOperator.IsNull,
                        "is_not_null" => FilterConditionOperator.IsNotNull,
                        _ => throw new ArgumentException($"Filter '{name}': unknown condition operator '{opStr}' (eq, neq, is_null, is_not_null).")
                    };
                    whereConditions.Add(new FilterCondition(col, op, wVal));
                }
            }

            structured = new StructuredFilterDefinition
            {
                From = fromTable,
                FromAlias = fromAlias,
                Joins = joins,
                Where = whereConditions
            };
        }

        return new VirtualFilter
        {
            Name = name,
            Source = source,
            Sql = sql,
            Structured = structured,
            KeyColumns = keyCols,
            ValidFromColumn = validFrom,
            ValidToColumn = validTo,
            Supersedes = supersedes
        };
    }

    /// <summary>The condition value: a string or null. Any other JSON type rejects the import instead of being coerced.</summary>
    private static string? ReadConditionValue(JsonElement value, string filterName) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString(),
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        _ => throw new ArgumentException($"Filter '{filterName}': a condition value must be a string.")
    };

    private static List<VirtualFilterAccessProfile> ParseAccessProfiles(JsonElement element, List<string> warnings)
    {
        var result = new List<VirtualFilterAccessProfile>();
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                var profile = ParseSingleProfile(prop.Name, prop.Value, warnings);
                if (profile != null) result.Add(profile);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                var name = item.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (string.IsNullOrWhiteSpace(name)) continue;
                var profile = ParseSingleProfile(name, item, warnings);
                if (profile != null) result.Add(profile);
            }
        }
        return result;
    }

    private static VirtualFilterAccessProfile? ParseSingleProfile(string name, JsonElement val, List<string> warnings)
    {
        var scope = val.TryGetProperty("scope", out var scProp) ? scProp.GetString() ?? "*" : "*";

        UncoveredPolicy? uncovered = null;
        if (val.TryGetProperty("uncovered", out var uProp) && uProp.GetString() is string uStr)
        {
            uncovered = string.Equals(uStr, "skip", StringComparison.OrdinalIgnoreCase) ? UncoveredPolicy.Skip : UncoveredPolicy.Deny;
        }

        GranteeType granteeType = GranteeType.User;
        Sid? granteeSid = null;

        if (val.TryGetProperty("grantee", out var gProp) && gProp.ValueKind == JsonValueKind.Object)
        {
            var gTypeStr = gProp.TryGetProperty("type", out var gt) ? gt.GetString() : "user";
            var parsedType = (gTypeStr?.ToLowerInvariant()) switch
            {
                "user" => GranteeType.User,
                "group" => GranteeType.Group,
                "serviceprincipal" => GranteeType.ServicePrincipal,
                _ => (GranteeType?)null
            };
            if (parsedType is null)
            {
                // A retired role grantee (or any unsupported type) is skipped and reported; it is never mapped to a user or group.
                warnings.Add($"Access profile '{name}': the grantee type is not supported (use user, group or serviceprincipal); the entry was skipped.");
                return null;
            }

            granteeType = parsedType.Value;
            if (gProp.TryGetProperty("sid", out var gs) && gs.GetString() is string s)
            {
                granteeSid = new Sid(s);
            }
        }

        var bindings = new List<FilterBinding>();
        if (val.TryGetProperty("bindings", out var bProp) && bProp.ValueKind == JsonValueKind.Array)
        {
            foreach (var b in bProp.EnumerateArray())
            {
                var fName = b.TryGetProperty("filter", out var fn) ? fn.GetString() ?? "" : "";
                var target = b.TryGetProperty("target", out var tgt) ? tgt.GetString() : null;
                var timeCol = b.TryGetProperty("time_column", out var tc) ? tc.GetString() : null;
                Dictionary<string, string>? map = null;
                if (b.TryGetProperty("map", out var m) && m.ValueKind == JsonValueKind.Object)
                {
                    map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var kv in m.EnumerateObject())
                    {
                        if (kv.Value.GetString() is string mv) map[kv.Name] = mv;
                    }
                }
                bindings.Add(new FilterBinding
                {
                    FilterName = fName,
                    TargetPattern = target,
                    TimeColumn = timeCol,
                    ColumnMap = map
                });
            }
        }

        return new VirtualFilterAccessProfile
        {
            Name = name,
            GranteeType = granteeType,
            GranteeSid = granteeSid,
            Scope = scope,
            Uncovered = uncovered,
            Bindings = bindings
        };
    }

    private static ImmutableArray<string>? ParseMetaRequiredFilterColumns(IReadOnlyDictionary<string, string>? meta) =>
        DbtSourceMetaMerger.ParseMetaRequiredFilterColumns(meta);

    /// <summary>Reads the declared groups; a declaration that cannot be read is reported as a finding instead of passing as "no requirement".</summary>
    private static ImmutableArray<ImmutableArray<string>>? ParseMetaRequiredFilterColumnGroups(
        IReadOnlyDictionary<string, string>? meta, TableIdentifier table, List<DbtSuppressedRelaxation> findings)
    {
        if (DbtSourceMetaMerger.IsMalformedRequiredFilterColumnGroups(meta))
        {
            findings.Add(new DbtSuppressedRelaxation(
                table, "required_filter_column_groups", "The declared required filter column groups could not be read and were not applied."));
        }

        return DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(meta);
    }

    /// <summary>Stored required filter columns (a conjunction) missing from the incoming set; each one is a relaxation.</summary>
    private static List<string> RemovedRequiredFilterColumns(ImmutableArray<string> stored, ImmutableArray<string> incoming)
    {
        var incomingSet = new HashSet<string>(incoming.IsDefault ? ImmutableArray<string>.Empty : incoming, StringComparer.OrdinalIgnoreCase);
        return (stored.IsDefault ? ImmutableArray<string>.Empty : stored).Where(c => !incomingSet.Contains(c)).ToList();
    }

    /// <summary>
    /// Required filter column groups are alternatives (any group satisfies the requirement). Relaxations: a stored group that is
    /// missing from the incoming groups (also when only its columns changed), and, when groups are stored, an incoming group that
    /// is not at least as strict as (a superset of) a stored group, because it adds a weaker alternative.
    /// </summary>
    private static IReadOnlyList<string> RelaxedRequiredFilterColumnGroups(ImmutableArray<ImmutableArray<string>> stored, ImmutableArray<ImmutableArray<string>> incoming) =>
        CatalogGovernanceRatchet.FindRequiredFilterColumnGroupRelaxations(stored, incoming);

    private static ImmutableArray<string>? ParseJsonRequiredFilterColumns(JsonElement item)
    {
        if (!item.TryGetProperty("required_filter_columns", out var prop) &&
            !item.TryGetProperty("requiredFilterColumns", out prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Array)
        {
            var list = new List<string>();
            foreach (var el in prop.EnumerateArray())
            {
                var s = el.GetString();
                if (!string.IsNullOrWhiteSpace(s)) list.Add(s);
            }
            return list.ToImmutableArray();
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            var val = prop.GetString();
            if (string.IsNullOrWhiteSpace(val)) return ImmutableArray<string>.Empty;
            return val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToImmutableArray();
        }

        return ImmutableArray<string>.Empty;
    }

    /// <summary>
    /// The groups a governance import declares, read by the parser of the manifest: a flat list or a comma list is one group. A declaration that is
    /// neither rejects the import; it must not pass as "no requirement".
    /// </summary>
    private static ImmutableArray<ImmutableArray<string>>? ParseJsonRequiredFilterColumnGroups(JsonElement item, TableIdentifier table, List<string> rejections)
    {
        if (!item.TryGetProperty("required_filter_column_groups", out var prop) &&
            !item.TryGetProperty("requiredFilterColumnGroups", out prop))
        {
            return null;
        }

        var meta = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["required_filter_column_groups"] = prop.ValueKind switch
            {
                JsonValueKind.Null => string.Empty,
                JsonValueKind.String => prop.GetString()!,
                _ => prop.GetRawText()
            }
        };
        if (!IsColumnGroupDeclaration(prop) || DbtSourceMetaMerger.IsMalformedRequiredFilterColumnGroups(meta))
        {
            rejections.Add($"Table '{table}': required_filter_column_groups must be a list of column names or of lists of column names.");
            return null;
        }

        return DbtSourceMetaMerger.ParseMetaRequiredFilterColumnGroups(meta);
    }

    private static bool IsColumnGroupDeclaration(JsonElement value) =>
        value.ValueKind is JsonValueKind.Null or JsonValueKind.String
        || (value.ValueKind == JsonValueKind.Array && value.EnumerateArray().All(static group =>
            group.ValueKind == JsonValueKind.String
            || (group.ValueKind == JsonValueKind.Array && group.EnumerateArray().All(static column => column.ValueKind == JsonValueKind.String))));
}
