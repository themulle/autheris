namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using Autheris.Application.Sql;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Functions;

public static partial class McpQueryGuideBuilder
{
    // Static and instance-independent: only the core set and the per-dialect base sets of the admitted dialects, never configuration.
    private static readonly Lazy<(IReadOnlyList<TargetSqlDialect> Admitted, IReadOnlyDictionary<TargetSqlDialect, string> Names)> AdmittedTargets =
        new(static () =>
        {
            var admitted = new List<TargetSqlDialect>();
            var names = new Dictionary<TargetSqlDialect, string>();
            foreach (var dialect in SqlDialectMapper.AdmittedDialects)
            {
                if (SqlDialectMapper.TryToTargetDialect(dialect, out var target) && names.TryAdd(target, SqlDialectMapper.DisplayName(dialect)))
                {
                    admitted.Add(target);
                }
            }

            return (admitted, names);
        });

    private static SqlFunctionSet ResolveCoreFunctions() =>
        SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.CoreOnly(), AdmittedTargets.Value.Admitted, null, timeZoneConversionAvailable: false);

    /// <summary>The guide rule for functions: how to choose them and the core names.</summary>
    internal static void AppendSqlFunctionRule(StringBuilder sb)
    {
        var core = ResolveCoreFunctions().Functions.Where(static f => f.Scope == SqlFunctionScope.Core).Select(static f => f.Name);
        sb.AppendLine("- **Functions:** Write core WebSQL. Use source functions only when needed and only in statements on that one source. `SHOW FUNCTIONS FROM <source>` (optionally with `LIKE '%date%'`) runs like any statement and lists what is permitted on that source with signature, example and scope; `describe_dataset` names the dialect of a table (`sourceDialect`, `sourceVersion`). A refused function (403 `" + GovernedSqlErrorCodes.FunctionNotPermitted + "`) names the permitted form in `hint` when the source has one.");
        sb.AppendLine("  Core: " + string.Join(", ", core) + ".");
    }

    /// <summary>The functions part of the reference section 9: core table, source-only names per dialect and constructs.</summary>
    internal static void AppendWebSqlFunctionReference(StringBuilder sb)
    {
        var set = ResolveCoreFunctions();
        sb.AppendLine("- **Functions:** Write core WebSQL: core functions work on every data source, also in statements over several sources. Source functions are permitted only in statements on that one source; a federated statement that uses one fails with 403 `" + GovernedSqlErrorCodes.FunctionNotPermitted + "` and `reason: federated`. Any other function is refused.");
        sb.AppendLine();
        sb.AppendLine("### Core Functions");
        sb.AppendLine();
        sb.AppendLine("| Name | Signature | Description |");
        sb.AppendLine("|---|---|---|");
        foreach (var f in set.Functions.Where(static f => f.Scope == SqlFunctionScope.Core))
        {
            var signatures = f.Signatures.Length == 0
                ? f.Name + "(...)"
                : string.Join("<br>", f.Signatures.Select(s => "`" + f.Name + "(" + string.Join(", ", s.Args) + ") -> " + s.Returns + "`"));
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"| `{f.Name}` | {signatures} | {f.Description} |"));
        }

        sb.AppendLine();
        sb.AppendLine("### Source Functions");
        sb.AppendLine();
        sb.AppendLine("Names permitted only in statements on a single data source of the given dialect (`SHOW FUNCTIONS FROM <source>` adds signatures and instance additions):");
        sb.AppendLine();
        var (admitted, names) = AdmittedTargets.Value;
        foreach (var dialect in admitted.OrderBy(d => names[d], StringComparer.Ordinal))
        {
            var only = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.SingleSource(dialect), admitted, null, timeZoneConversionAvailable: false).Functions
                .Where(static f => f.Scope == SqlFunctionScope.Source && !f.Instance)
                .Select(static f => f.Name)
                .ToArray();
            if (only.Length > 0)
            {
                sb.AppendLine("- **" + names[dialect] + ":** " + string.Join(", ", only));
            }
        }

        sb.AppendLine();
        sb.AppendLine("### Constructs");
        sb.AppendLine();
        sb.AppendLine("Syntax that needs no function permission:");
        sb.AppendLine();
        foreach (var c in set.Constructs)
        {
            sb.AppendLine("- `" + c.Syntax + "`: " + c.Description);
        }

        sb.AppendLine();
    }
}
