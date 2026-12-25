namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>Parameters, outputs and access paths of the described objects that are called like an operation (procedures and HTTP tables).</summary>
internal static class McpDescribedOperations
{
    public static IReadOnlyList<McpProcedureParameterInfo> MapProcedureParameters(IReadOnlyList<DiscoveryProcedureParameter>? parameters) =>
        parameters is { Count: > 0 }
            ? parameters.Select(static p => new McpProcedureParameterInfo(p.Name, p.Type, p.Type, p.Required, p.Description)).ToList()
            : [];

    public static IReadOnlyList<McpOperationArgumentInfo>? MapOperationArguments(IReadOnlyList<DiscoveryOperationArgument>? args) =>
        args is { Count: > 0 }
            ? args.Select(static a => new McpOperationArgumentInfo(a.Name, a.Location, a.Type, a.Format, a.Required, a.Description)).ToList()
            : null;

    public static IReadOnlyList<McpOperationArgumentInfo>? MapHttpOperationArguments(TableMetadata table) =>
        MapOperationArguments(Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper.BuildOperationArguments(table));

    public static IReadOnlyList<McpProcedureOutputInfo> MapProcedureOutputs(IReadOnlyList<DiscoveryProcedureOutput>? outputs) =>
        outputs is { Count: > 0 }
            ? outputs.Select(static o => new McpProcedureOutputInfo(o.Name, o.Type)).ToList()
            : [];

    public static IReadOnlyList<McpAccessPath> ProcedureAccessPaths(DiscoveryObject obj)
    {
        var procName = Autheris.Application.Products.ProductSource.IsProductSource(obj.Domain)
            && obj.Name.IndexOf(Autheris.Application.Products.ProductSource.Separator, StringComparison.Ordinal) is >= 0 and var at
            ? obj.Name[(at + Autheris.Application.Products.ProductSource.Separator.Length)..]
            : obj.Name;
        return
        [
            new McpAccessPath(
                "MCP call_procedure",
                "MCP",
                "call_procedure",
                $"Invoke procedure '{procName}' via call_procedure (not SQL).")
        ];
    }
}
