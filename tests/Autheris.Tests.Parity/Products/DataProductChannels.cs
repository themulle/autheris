using System.Text.Json;
using Autheris.Application.Products;
using Autheris.Tests.Parity.Channels;
using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Robin;

namespace Autheris.Tests.Parity.Products;

/// <summary>A column of a product read: its name and, where the channel reports it, whether the caller's mask applies to it.</summary>
public sealed record ProductColumn(string Name, bool? Masked);

/// <summary>One channel's answer to a product read, with the column metadata the channel reports (names only for GraphQL, OData and Trino).</summary>
public sealed record ProductRead(ChannelResult Result, IReadOnlyList<ProductColumn> Columns, bool HasMaskFlags, bool ProtocolCodes = false);

/// <summary>
/// The read of a data product through each of the six read channels (WebSQL, REST, Trino, MCP, GraphQL, OData) and the call of a procedure product
/// through REST and MCP. Every request goes through <see cref="RobinClient"/>, so the no-5xx/no-leak invariant applies to every answer.
/// </summary>
public sealed class DataProductChannels(IParityHost host)
{
    public static readonly string[] ReadChannels = ["WebSql", "Rest", "Trino", "Mcp", "GraphQl", "OData"];

    private readonly RobinClient _robin = new(host);

    public async Task<ProductRead> ReadAsync(string channel, ParityProduct product, IReadOnlyList<string> columns)
    {
        var list = string.Join(", ", columns);
        var sql = $"SELECT {list} FROM {product.ObjectName} ORDER BY id";
        var csv = string.Join(",", columns);
        var field = $"{ProductSource.Name}_{product.TenantSchema}_{product.Table}";
        switch (channel)
        {
            case "WebSql":
                return Describe(await _robin.WebSqlAsync(sql), withMasks: true);
            case "Rest":
                return Describe(await _robin.RestAsync($"/api/v1/data/{ProductSource.Name}/{product.TenantSchema}/{product.Table}?select={csv}&orderBy=id&limit=1000"), withMasks: true);
            case "Trino":
                return Describe(await _robin.TrinoAsync(sql), withMasks: false, protocolCodes: true);
            case "Mcp":
                return Describe(await _robin.McpAsync("query_sql", new { sql }), withMasks: true);
            case "GraphQl":
                return Describe(await _robin.GraphQlAsync($"{{ {field}(first: 1000) {{ {string.Join(" ", columns)} }} }}", field), withMasks: false);
            case "OData":
                return Describe(await _robin.ODataAsync($"/odata/{ProductSource.Name}/{product.TenantSchema}/{product.Table}?$select={csv}&$orderby=id"), withMasks: false);
            default:
                throw new ArgumentOutOfRangeException(nameof(channel), channel, "Unknown channel.");
        }
    }

    /// <summary>A WebSQL read through the raw JSON helper, so the response headers (<c>Retry-After</c>) are visible.</summary>
    public async Task<RobinHttpResponse> WebSqlWithHeadersAsync(ParityProduct product, IReadOnlyList<string> columns) =>
        await _robin.PostJsonAsync("/api/v1/sql", new { sql = $"SELECT {string.Join(", ", columns)} FROM {product.ObjectName} ORDER BY id" });

    /// <summary>
    /// Control read of a non-routing channel: the base table the caller is granted. It proves a rejected product read there is not a transport or
    /// authentication artefact.
    /// </summary>
    public async Task<ProductRead> ControlReadAsync(string channel)
    {
        var table = ParityProductHostFixture.BaseTable;
        return channel switch
        {
            "GraphQl" => Describe(await _robin.GraphQlAsync("{ default_public_parity_sales(first: 5) { id } }", "default_public_parity_sales"), withMasks: false),
            "OData" => Describe(await _robin.ODataAsync($"/odata/{table.Domain}/{table.Schema}/{table.TableName}?$select=id&$top=5"), withMasks: false),
            _ => throw new ArgumentOutOfRangeException(nameof(channel), channel, "Only GraphQL and OData need a control read."),
        };
    }

    /// <summary>Calls a procedure product: REST <c>POST /api/v1/procedures/{name}</c> or MCP <c>call_procedure</c>.</summary>
    public async Task<ProductRead> CallProcedureAsync(string channel, string procedure, IReadOnlyDictionary<string, object?> arguments)
    {
        switch (channel)
        {
            case "Rest":
                return Describe((await _robin.PostJsonAsync($"/api/v1/procedures/{procedure}", arguments)).Result, withMasks: false);
            case "Mcp":
                return Describe(await _robin.McpAsync("call_procedure", new { procedure_name = procedure, arguments }, tolerateRowless: true), withMasks: false);
            default:
                throw new ArgumentOutOfRangeException(nameof(channel), channel, "A procedure product is called through REST and MCP only.");
        }
    }

    /// <summary>Reads <c>columns</c> of the raw body (objects with a name and an optional masked flag, or plain names); falls back to the keys of the first row.</summary>
    private static ProductRead Describe(ChannelResult result, bool withMasks, bool protocolCodes = false)
    {
        var columns = new List<ProductColumn>();
        var flags = false;
        try
        {
            using var doc = JsonDocument.Parse(result.RawBody);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("columns", out var array) && array.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in array.EnumerateArray())
                {
                    if (c.ValueKind == JsonValueKind.String)
                    {
                        columns.Add(new ProductColumn(c.GetString() ?? string.Empty, null));
                    }
                    else if (c.ValueKind == JsonValueKind.Object && c.TryGetProperty("name", out var name))
                    {
                        bool? masked = withMasks && c.TryGetProperty("masked", out var m) && m.ValueKind is JsonValueKind.True or JsonValueKind.False
                            ? m.ValueKind == JsonValueKind.True
                            : null;
                        flags |= masked is not null;
                        columns.Add(new ProductColumn(name.GetString() ?? string.Empty, masked));
                    }
                }
            }
        }
        catch (JsonException)
        {
            // an error body without columns
        }

        if (columns.Count == 0 && result.Rows.Count > 0)
        {
            columns.AddRange(result.Rows[0].Keys.Select(k => new ProductColumn(k, null)));
        }

        return new ProductRead(result, columns, flags, protocolCodes);
    }
}
