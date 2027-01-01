using System.Globalization;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Apache.Arrow;
using Apache.Arrow.Arrays;
using Apache.Arrow.Ipc;
using Apache.Arrow.Types;
using Autheris.Application.DataSources;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using DuckDB.NET.Data;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>One request as one caller on one source. <paramref name="Visible"/>: the columns to name on a channel that has no "all columns".</summary>
public sealed record ChannelCall(EnforcementCaller Caller, FactSource Source, FactRequest Request, IReadOnlyList<string> Visible)
{
    public string Name => Source.ClientName(Request.Table);

    public IReadOnlyList<string> Named => Request.Columns ?? Visible;
}

/// <summary>
/// A way to read the facts. <paramref name="Expresses"/>: whether the channel has a syntax for the request on that source; a request it cannot
/// state is not sent. <paramref name="ProtectsGroups"/>: small groups are withheld on this channel. <paramref name="RowCap"/>: the most rows a request can ask for.
/// <paramref name="MasksInGateway"/>: masks of a SQL source are applied by the gateway and not by the database.
/// </summary>
public sealed record EnforcementChannel(
    string Name, IngressChannel? Ingress, Func<FactSource, FactRequest, bool> Expresses, Func<ChannelCall, Task<Observation>> RunAsync, bool ProtectsGroups = false, int? RowCap = null, bool MasksInGateway = false);

/// <summary>The channels of the harness. Every adapter sends the request in the syntax of its channel through the public entry point of the gateway.</summary>
public static class EnforcementChannels
{
    private const int All = 500;

    /// <summary>Ingress channels without an adapter, with the reason.</summary>
    public static readonly IReadOnlyDictionary<IngressChannel, string> NotCovered = new Dictionary<IngressChannel, string>
    {
        [IngressChannel.ProductLoad] = "no caller: the definer of a product reads its base tables; the product itself is a source of the harness",
    };

    public static readonly IReadOnlyList<EnforcementChannel> Channels =
    [
        // First, so that every other channel of the case runs after the events: an event must not change what the caller sees elsewhere.
        new("change-event", null, (s, r) => s.Kind == SourceKind.Sql && IsWholeTable(r) && r.Table == Facts.Table, ChangeEventAsync, MasksInGateway: true),
        new("websql", IngressChannel.WebSql, AnyRequest, c => WebSqlAsync(c, Sql(c))),
        new("trino", IngressChannel.Trino, AnyRequest, TrinoAsync),
        new("mcp-sql", IngressChannel.Mcp, AnyRequest, c => McpAsync(c, "query_sql", new { sql = Sql(c) }, "rows")),
        new("async-job", IngressChannel.AsyncJob, AnyRequest, JobAsync),
        new("arrow", IngressChannel.ArrowExport, AnyRequest, ArrowAsync),
        new("parquet", IngressChannel.Parquet, AnyRequest, ParquetAsync),
        new("olap", IngressChannel.Olap, AnyRequest, OlapAsync),
        new("sql-endpoint", IngressChannel.SqlEndpoints, (s, r) => s.Kind != SourceKind.Product && IsWholeTable(r) && r.Table == Facts.Table, SqlEndpointAsync),
        new("cross-source", IngressChannel.WebSql, (s, r) => r.GroupBy is null && AnyRequest(s, r), c => WebSqlAsync(c, CrossSourceSql(c))),
        new("rest", IngressChannel.Rest, IsRows, RestAsync),
        new("odata", IngressChannel.OData, (s, r) => r.GroupBy is null && (s.Kind is SourceKind.Sql or SourceKind.Product || (r.Filter.Count == 0 && r.OrderBy is null)), ODataAsync),
        new("graphql", IngressChannel.GraphQl, IsRows, c => GraphQlAsync(c, c.Source.GraphQlField(c.Request.Table), null), MasksInGateway: true),
        new("graphql-nested", IngressChannel.GraphQl, (s, r) => s.Key == "pg" && IsNested(r), c => GraphQlAsync(c, "pg_main_cats", "facts_pg"), MasksInGateway: true),
        new("graphql-relation", IngressChannel.GraphQl, (s, r) => s.Kind != SourceKind.Product && IsNested(r) && r.Filter.Count == 0 && r.OrderBy is null, c => GraphQlAsync(c, "side_main_cats", "facts_" + c.Source.Key), MasksInGateway: true),
        new("mcp-dataset", IngressChannel.Mcp, IsRows, McpDatasetAsync),
        new("mcp-sample", IngressChannel.Mcp, (_, r) => IsWholeTable(r with { Limit = null, OrderBy = r.OrderBy == "id" && !r.Descending ? null : r.OrderBy }), c => McpAsync(c, "sample_rows", new { dataset = c.Name, count = c.Request.Limit }, "rows"), RowCap: 20),
        new("stream", IngressChannel.Rest, (s, r) => s.Kind == SourceKind.Sql && r is { GroupBy: null, OrderBy: null, Limit: null, Offset: 0 }, StreamAsync),
        new("analytics", IngressChannel.Rest, (_, r) => r.GroupBy is not null, AnalyticsAsync, ProtectsGroups: true),
        new("metrics", IngressChannel.Rest, (s, r) => s.Kind == SourceKind.Sql && r is { GroupBy: not null, Table: Facts.Table }, MetricsAsync, ProtectsGroups: true),
        new("graphql-aggregate", IngressChannel.GraphQl, (s, r) => s.Kind is SourceKind.Sql or SourceKind.Product && r.GroupBy is not null, GraphQlAggregateAsync, ProtectsGroups: true),
    ];

    /// <summary>SQL text can state every request; a page needs an order to be the same on every source.</summary>
    private static bool AnyRequest(FactSource source, FactRequest request) => request.OrderBy is not null || request is { Limit: null, Offset: 0 };

    private static bool IsRows(FactSource source, FactRequest request) => request.GroupBy is null;

    private static bool IsNested(FactRequest request) => request is { GroupBy: null, Limit: null, Offset: 0, Table: Facts.Table };

    private static bool IsWholeTable(FactRequest request) => request is { Columns: null, GroupBy: null, OrderBy: null, Limit: null, Offset: 0 } && request.Filter.Count == 0;

    // ---------- SQL text ----------

    private static string Sql(ChannelCall c) => Sql(c.Request, c.Name);

    /// <summary>The request as a statement over <paramref name="from"/>.</summary>
    public static string Sql(FactRequest r, string from, string prefix = "")
    {
        string Q(string column) => $"{prefix}\"{column}\"";
        var columns = r.GroupBy is { } key ? $"{Q(key)}, COUNT(*) AS n, SUM({Q("amount")}) AS total" : r.Columns is null ? prefix + "*" : string.Join(", ", r.Columns.Select(Q));
        var sql = new StringBuilder($"SELECT {columns} FROM {from}");
        if (SqlPredicate(r, prefix) is { } predicate)
        {
            sql.Append(" WHERE ").Append(predicate);
        }

        if (r.GroupBy is { } group)
        {
            sql.Append(CultureInfo.InvariantCulture, $" GROUP BY {Q(group)}");
        }

        if (r.OrderBy is { } order)
        {
            sql.Append(CultureInfo.InvariantCulture, $" ORDER BY {Q(order)}{(r.Descending ? " DESC" : null)}");
        }

        if (r.Offset > 0)
        {
            sql.Append(CultureInfo.InvariantCulture, $" OFFSET {r.Offset}");
        }

        if (r.Limit is { } limit)
        {
            sql.Append(CultureInfo.InvariantCulture, $" LIMIT {limit}");
        }

        return sql.ToString();
    }

    private static string? SqlPredicate(FactRequest request, string prefix) => request.Filter.Count == 0 ? null : string.Join(" AND ", request.Filter.Select(a =>
    {
        var column = $"{prefix}\"{a.Column}\"";
        return a.Op switch
        {
            Op.IsNull => $"{column} IS NULL",
            Op.In => $"{column} IN ({string.Join(", ", a.Values.Select(v => SqlLiteral(a.Column, v)))})",
            _ => $"{column} {a.Op switch { Op.Eq => "=", Op.Ne => "<>", Op.Lt => "<", _ => ">=" }} {SqlLiteral(a.Column, a.Values[0])}",
        };
    }));

    /// <summary>The same rows out of a join with a table of another source: every <c>cat</c> has exactly one partner.</summary>
    private static string CrossSourceSql(ChannelCall c) => Sql(c.Request, $"{c.Name} f JOIN side.main.cats k ON f.cat = k.cat", "f.");

    private static string SqlLiteral(string column, string value) => Facts.Column(column).Type switch
    {
        FactType.Whole or FactType.Number => value,
        FactType.Date => $"DATE '{value}'",
        FactType.Timestamp => $"TIMESTAMP '{value.Replace('T', ' ')}'",
        _ => $"'{value}'",
    };

    private static Task<Observation> WebSqlAsync(ChannelCall c, string sql) => PostAsync(c, "/api/v1/sql", new { sql }, "rows");

    private static Task<Observation> OlapAsync(ChannelCall c) =>
        PostAsync(c, "/api/v1/olap/query", new { sql = Sql(c.Request, c.Source.Id(c.Request.Table).TableName), tableNames = new[] { c.Source.Id(c.Request.Table).ToString() } }, "rows");

    private static Task<Observation> SqlEndpointAsync(ChannelCall c) => GetAsync(c, "/api/v1/queries/facts_" + c.Source.Key, "rows");

    private static async Task<Observation> TrinoAsync(ChannelCall c)
    {
        using var client = c.Caller.CreateClient();
        using var first = await client.PostAsync("/v1/statement", new StringContent(Sql(c), Encoding.UTF8, "text/plain"));
        var response = first;
        IReadOnlyList<string> names = [];
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        while (true)
        {
            var body = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode)
            {
                return Refusals.From((int)response.StatusCode, body);
            }

            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.TryGetProperty("error", out var error))
            {
                return Refusals.From(error.GetProperty("errorType").GetString() == "INTERNAL_ERROR" ? 500 : 400, error.GetRawText());
            }

            names = root.TryGetProperty("columns", out var columns) ? Names(columns) : names;
            if (root.TryGetProperty("data", out var data))
            {
                rows.AddRange(data.EnumerateArray().Select(row => Row(names, row)));
            }

            if (!root.TryGetProperty("nextUri", out var next))
            {
                return Rows(rows);
            }

            response = await client.GetAsync(next.GetString());
        }
    }

    private static async Task<Observation> JobAsync(ChannelCall c)
    {
        using var client = c.Caller.CreateClient();
        using var submit = await client.PostAsJsonAsync("/api/v1/jobs/query", new { query = Sql(c), format = "json" });
        var accepted = await submit.Content.ReadAsStringAsync();
        if (!submit.IsSuccessStatusCode)
        {
            return Refusals.From((int)submit.StatusCode, accepted);
        }

        using var job = JsonDocument.Parse(accepted);
        var id = job.RootElement.GetProperty("id").GetString();
        string state = string.Empty, status = string.Empty;
        await WaitHelper.WaitUntil(async () =>
        {
            status = await client.GetStringAsync($"/api/v1/jobs/{id}");
            using var document = JsonDocument.Parse(status);
            state = document.RootElement.GetProperty("state").ToString();
            return state is "COMPLETED" or "FAILED" or "CANCELLED";
        }, WaitHelper.HangGuard, "the job did not end", TimeSpan.FromMilliseconds(50));
        return state == "COMPLETED" ? await GetAsync(c, $"/api/v1/jobs/{id}/result", null) : Refusals.From(400, status);
    }

    private static async Task<Observation> ArrowAsync(ChannelCall c)
    {
        using var client = c.Caller.CreateClient();
        // A request for the whole table uses the table form of the export, every other request its SQL form.
        using var response = IsWholeTable(c.Request)
            ? await client.PostAsync($"/api/v1/export/arrow?table={c.Name}", null)
            : await client.PostAsJsonAsync("/api/v1/export/arrow", new { sql = Sql(c) });
        if (!response.IsSuccessStatusCode)
        {
            return Refusals.From((int)response.StatusCode, await response.Content.ReadAsStringAsync());
        }

        var rows = new List<IReadOnlyDictionary<string, string?>>();
        using var reader = new ArrowStreamReader(new MemoryStream(await response.Content.ReadAsByteArrayAsync()));
        while (await reader.ReadNextRecordBatchAsync() is { } batch)
        {
            for (var i = 0; i < batch.Length; i++)
            {
                rows.Add(Enumerable.Range(0, batch.ColumnCount).ToDictionary(n => batch.Schema.GetFieldByIndex(n).Name, n => ArrowText(batch.Column(n), i), StringComparer.OrdinalIgnoreCase));
            }
        }

        return Rows(rows);
    }

    private static string? ArrowText(IArrowArray array, int index) => array switch
    {
        _ when array.IsNull(index) => null,
        StringArray a => a.GetString(index),
        BooleanArray a => a.GetValue(index)!.Value ? "true" : "false",
        Decimal128Array a => a.GetString(index),
        Decimal256Array a => a.GetString(index),
        Date32Array a => Canon.Date(DateOnly.FromDateTime(a.GetDateTime(index)!.Value)),
        TimestampArray a => Canon.Timestamp(a.GetTimestamp(index)!.Value.UtcDateTime),
        FixedSizeBinaryArray { Data.DataType: FixedSizeBinaryType { ByteWidth: 16 } } a => new Guid(a.GetBytes(index), bigEndian: true).ToString("D"),
        IReadOnlyList<object?> a => Convert.ToString(a[index], CultureInfo.InvariantCulture),
        Int32Array a => Convert.ToString(a.GetValue(index), CultureInfo.InvariantCulture),
        Int64Array a => Convert.ToString(a.GetValue(index), CultureInfo.InvariantCulture),
        DoubleArray a => Convert.ToString(a.GetValue(index), CultureInfo.InvariantCulture),
        _ => throw new InvalidOperationException("Unexpected Arrow column " + array.GetType().Name),
    };

    private static async Task<Observation> ParquetAsync(ChannelCall c)
    {
        using var client = c.Caller.CreateClient();
        using var response = await client.PostAsJsonAsync("/api/v1/sql?format=parquet", new { sql = Sql(c) });
        if (!response.IsSuccessStatusCode)
        {
            return Refusals.From((int)response.StatusCode, await response.Content.ReadAsStringAsync());
        }

        using var directory = new TempDirectory();
        var file = Path.Combine(directory.Path, "result.parquet");
        await File.WriteAllBytesAsync(file, await response.Content.ReadAsByteArrayAsync());
        await using var connection = new DuckDBConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COLUMNS(*)::VARCHAR FROM read_parquet('{file}')";
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        while (await reader.ReadAsync())
        {
            rows.Add(Enumerable.Range(0, reader.FieldCount).ToDictionary(reader.GetName, i => reader.IsDBNull(i) ? null : reader.GetString(i), StringComparer.OrdinalIgnoreCase));
        }

        return Rows(rows);
    }

    // ---------- URL and tool channels ----------

    private static Task<Observation> RestAsync(ChannelCall c)
    {
        var query = new List<string> { $"limit={c.Request.Limit ?? All}" };
        if (c.Request.Columns is { } columns) query.Add("select=" + string.Join(",", columns));
        if (c.Request.Filter.Count > 0) query.Add("filter=" + Uri.EscapeDataString(Predicate(c.Request, quoteAll: true)));
        if (c.Request.OrderBy is { } order) query.Add("orderBy=" + Uri.EscapeDataString(order + (c.Request.Descending ? " desc" : null)));
        if (c.Request.Offset > 0) query.Add($"offset={c.Request.Offset}");
        return GetAsync(c, $"/api/v1/data/{c.Name.Replace('.', '/')}?{string.Join("&", query)}", "data");
    }

    private static async Task<Observation> ODataAsync(ChannelCall c)
    {
        var query = new List<string> { $"$top={c.Request.PageSize ?? c.Request.Limit ?? All}" };
        if (c.Request.Columns is { } columns) query.Add("$select=" + string.Join(",", columns));
        if (c.Request.Filter.Count > 0) query.Add("$filter=" + Uri.EscapeDataString(Predicate(c.Request, quoteAll: false)));
        if (c.Request.OrderBy is { } order) query.Add("$orderby=" + Uri.EscapeDataString(order + (c.Request.Descending ? " desc" : null)));
        if (c.Request.Offset > 0) query.Add($"$skip={c.Request.Offset}");
        var path = $"/odata/v4/{c.Name.Replace('.', '/')}?{string.Join("&", query)}";
        if (c.Request.PageSize is null)
        {
            return await GetAsync(c, path, "value");
        }

        using var client = c.Caller.CreateClient();
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        for (var pages = 0; pages < All; pages++)
        {
            using var response = await client.GetAsync(path);
            var page = await ReadAsync(response, "value");
            if (page.Rows is null)
            {
                return page;
            }

            rows.AddRange(page.Rows);
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            if (!document.RootElement.TryGetProperty("@odata.nextLink", out var next))
            {
                return Rows(rows);
            }

            path = new Uri(next.GetString()!).PathAndQuery;
        }

        throw new InvalidOperationException("The links to the next page do not end.");
    }

    private static Task<Observation> McpDatasetAsync(ChannelCall c) => McpAsync(
        c,
        "query_dataset",
        new
        {
            dataset = c.Name,
            select = c.Request.Columns,
            filter = c.Request.Filter.Count > 0 ? Predicate(c.Request, quoteAll: true) : null,
            orderBy = c.Request.OrderBy is { } order ? order + (c.Request.Descending ? " desc" : null) : null,
            limit = c.Request.Limit ?? All,
            offset = c.Request.Offset,
        },
        "data");

    /// <summary>The filter grammar of REST, MCP and OData; OData writes dates and uuids without quotes.</summary>
    private static string Predicate(FactRequest request, bool quoteAll) => string.Join(" and ", request.Filter.Select(a =>
    {
        string Literal(string value) => Facts.Column(a.Column).Type is FactType.Whole or FactType.Number ? value
            : !quoteAll && Facts.Column(a.Column).Type is FactType.Date or FactType.Uuid ? value
            : !quoteAll && Facts.Column(a.Column).Type is FactType.Timestamp ? value + "Z"
            : $"'{value}'";
        return a.Op switch
        {
            Op.IsNull => $"{a.Column} eq null",
            Op.In when !quoteAll => $"({string.Join(" or ", a.Values.Select(v => $"{a.Column} eq {Literal(v)}"))})",
            Op.In => $"{a.Column} in ({string.Join(", ", a.Values.Select(Literal))})",
            _ => $"{a.Column} {a.Op switch { Op.Eq => "eq", Op.Ne => "ne", Op.Lt => "lt", _ => "ge" }} {Literal(a.Values[0])}",
        };
    }));

    private static async Task<Observation> McpAsync(ChannelCall c, string tool, object arguments, string rows)
    {
        using var client = c.Caller.CreateClient();
        await using var mcp = await McpClient.CreateAsync(new HttpClientTransport(
            new HttpClientTransportOptions { Endpoint = new Uri(client.BaseAddress!, "/mcp"), TransportMode = HttpTransportMode.StreamableHttp }, client, ownsHttpClient: false));
        try
        {
            var values = JsonSerializer.SerializeToElement(arguments).EnumerateObject().Where(p => p.Value.ValueKind != JsonValueKind.Null).ToDictionary(p => p.Name, p => (object?)p.Value.Clone());
            var result = await mcp.CallToolAsync(tool, values);
            var text = string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));
            return result.IsError == true ? Refusals.From(400, text) : Parse(text, rows);
        }
        catch (McpException ex)
        {
            return Refusals.From(400, ex.Message);
        }
    }

    private static async Task<Observation> StreamAsync(ChannelCall c)
    {
        using var client = c.Caller.CreateClient();
        using var response = await client.PostAsJsonAsync(
            $"/api/v1/data/{c.Name.Replace('.', '/')}/stream",
            new { select = c.Request.Columns, filter = StreamFilter(c.Request) });
        var body = await response.Content.ReadAsStringAsync();
        return response.IsSuccessStatusCode
            ? Rows([.. body.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => JsonDocument.Parse(line).RootElement).Where(e => !e.TryGetProperty("_meta", out _)).Select(e => Row([], e))])
            : Refusals.From((int)response.StatusCode, body);
    }

    /// <summary>The filter of the bulk stream: a JSON tree of field, operator and value.</summary>
    private static object? StreamFilter(FactRequest request)
    {
        static object Value(string column, string value) => Facts.Column(column).Type switch
        {
            FactType.Whole => int.Parse(value, CultureInfo.InvariantCulture),
            FactType.Number => decimal.Parse(value, CultureInfo.InvariantCulture),
            _ => value,
        };
        var nodes = request.Filter.Select(a => a.Op switch
        {
            Op.IsNull => (object)new { field = a.Column, op = "isnull" },
            Op.In => new { or = a.Values.Select(v => new { field = a.Column, op = "eq", value = Value(a.Column, v) }) },
            _ => new { field = a.Column, op = a.Op switch { Op.Eq => "eq", Op.Ne => "ne", Op.Lt => "lt", _ => "gte" }, value = Value(a.Column, a.Values[0]) },
        }).ToList();
        return nodes.Count switch { 0 => null, 1 => nodes[0], _ => new { and = nodes } };
    }

    /// <summary>Every row as an insert event through the enforcer of subscriptions and webhooks; an event that is not delivered is a missing row.</summary>
    private static async Task<Observation> ChangeEventAsync(ChannelCall c)
    {
        using var scope = c.Caller.Host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IIngressTransportContext>().Set(DataSourceTransportFlags.GraphQL);
        var enforcer = scope.ServiceProvider.GetRequiredService<IStreamRlsPolicyEnforcer>();
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        foreach (var row in c.Source.Rows)
        {
            var payload = Facts.Columns.ToDictionary(column => column.Name, column => EnforcementHost.Typed(column, row[column.Name]));
            var decision = await enforcer.EvaluateAndMaskAsync(
                new CdcEvent(Guid.NewGuid().ToString("N"), c.Source.Id(c.Request.Table), CdcOperation.Insert, null, payload, DateTimeOffset.UtcNow), c.Caller.Principal);
            if (decision.IsAllowed)
            {
                rows.Add(Row([], JsonSerializer.SerializeToElement(decision.MaskedPayload)));
            }
            else if (decision.FilterReason != "Filtered by row-level security")
            {
                return Refusals.From(403, decision.FilterReason ?? string.Empty);
            }
        }

        return Rows(rows);
    }

    // ---------- GraphQL ----------

    private static async Task<Observation> GraphQlAsync(ChannelCall c, string root, string? relation)
    {
        var r = c.Request;
        var arguments = new List<string> { $"first: {r.Limit ?? (relation is null ? 40 : 15)}" };
        if (r.Filter.Count > 0) arguments.Add("where: { " + Where(r) + " }");
        if (r.OrderBy is { } order) arguments.Add($"orderBy: [{{ {order}: {(r.Descending ? "DESC" : "ASC")} }}]");
        if (r.Offset > 0) arguments.Add($"offset: {r.Offset}");
        var facts = $"({string.Join(", ", arguments)}) {{ {string.Join(" ", c.Named)} }}";
        var observation = await PostAsync(c, "/graphql", new { query = relation is null ? $"{{ {root}{facts} }}" : $"{{ {root}(first: 4) {{ cat {relation}{facts} }} }}" }, root);
        return observation;
    }

    private static string Where(FactRequest request) => string.Join(", ", request.Filter.GroupBy(a => a.Column).Select(g => $"{g.Key}: {{ {string.Join(", ", g.Select(a =>
    {
        string Literal(string value) => Facts.Column(a.Column).Type is FactType.Whole or FactType.Number ? value : $"\"{value}\"";
        return a.Op switch
        {
            Op.IsNull => "isNull: true",
            Op.In => $"in: [{string.Join(", ", a.Values.Select(Literal))}]",
            _ => $"{a.Op switch { Op.Eq => "eq", Op.Ne => "neq", Op.Lt => "lt", _ => "gte" }}: {Literal(a.Values[0])}",
        };
    }))} }}"));

    private static Task<Observation> GraphQlAggregateAsync(ChannelCall c)
    {
        var field = c.Source.GraphQlField(c.Request.Table) + "_aggregate";
        var where = c.Request.Filter.Count > 0 ? $"where: {{ {Where(c.Request)} }}, " : null;
        return PostAsync(
            c,
            "/graphql",
            new { query = $"{{ {field}({where}groupBy: [{c.Request.GroupBy}], aggregates: [{{ fn: COUNT, alias: \"n\" }}, {{ fn: SUM, column: amount, alias: \"total\" }}]) {{ groups {{ key {{ {c.Request.GroupBy} }} aggregates {{ alias intValue decimalValue floatValue }} }} }} }}" },
            field);
    }

    private static Task<Observation> AnalyticsAsync(ChannelCall c) => PostAsync(
        c,
        "/api/v1/analytics/aggregate",
        new
        {
            dataset = c.Name,
            groupBy = new[] { c.Request.GroupBy },
            aggregates = new object[] { new { function = "COUNT", alias = "n" }, new { function = "SUM", column = "amount", alias = "total" } },
            where = SqlPredicate(c.Request, string.Empty),
        },
        "groups");

    private static async Task<Observation> MetricsAsync(ChannelCall c)
    {
        var (count, total) = ("n_" + c.Source.Key, "total_" + c.Source.Key);
        var answer = await PostAsync(c, "/api/v1/analytics/metrics/query", new { metrics = new[] { count, total }, groupBy = new[] { c.Request.GroupBy }, where = SqlPredicate(c.Request, string.Empty) }, "groups");
        return answer.Rows is null ? answer : answer with { Rows = [.. answer.Rows.Select(r => (IReadOnlyDictionary<string, string?>)r.ToDictionary(cell => cell.Key == count ? "n" : cell.Key == total ? "total" : cell.Key, cell => cell.Value, StringComparer.OrdinalIgnoreCase))] };
    }

    // ---------- answers ----------

    private static async Task<Observation> GetAsync(ChannelCall c, string path, string? rows)
    {
        using var client = c.Caller.CreateClient();
        using var response = await client.GetAsync(path);
        return await ReadAsync(response, rows);
    }

    private static async Task<Observation> PostAsync(ChannelCall c, string path, object body, string rows)
    {
        using var client = c.Caller.CreateClient();
        using var response = await client.PostAsJsonAsync(path, body);
        return await ReadAsync(response, rows);
    }

    private static async Task<Observation> ReadAsync(HttpResponseMessage response, string? rows)
    {
        var body = await response.Content.ReadAsStringAsync();
        return response.IsSuccessStatusCode ? Parse(body, rows) : Refusals.From((int)response.StatusCode, body);
    }

    /// <summary>Rows of a JSON answer: the array <paramref name="name"/> wherever it is in the document, or the document itself.</summary>
    private static Observation Parse(string body, string? name)
    {
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("errors", out _))
        {
            return Refusals.From(400, body);
        }

        var array = name is null ? root : Find(root, name) ?? throw new InvalidOperationException($"No '{name}' in {body[..Math.Min(body.Length, 400)]}");
        if (array.ValueKind == JsonValueKind.Object && array.TryGetProperty("groups", out var groups))
        {
            array = groups;
        }

        var names = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("columns", out var columns) ? Names(columns) : [];
        return Rows([.. array.EnumerateArray().SelectMany(Children).Select(row => Row(names, row))]);
    }

    /// <summary>A parent of a nested query stands for its children; every other row stands for itself.</summary>
    private static IEnumerable<JsonElement> Children(JsonElement row)
    {
        if (row.ValueKind == JsonValueKind.Object && row.EnumerateObject().FirstOrDefault(p => p.Name.StartsWith("facts_", StringComparison.Ordinal)) is { Value.ValueKind: JsonValueKind.Array } nested)
        {
            return nested.Value.EnumerateArray();
        }

        return [row];
    }

    private static JsonElement? Find(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (element.TryGetProperty(name, out var hit) && hit.ValueKind is JsonValueKind.Array or JsonValueKind.Object)
        {
            return hit;
        }

        return element.EnumerateObject().Select(p => Find(p.Value, name)).FirstOrDefault(e => e is not null);
    }

    private static List<string> Names(JsonElement columns) =>
        [.. columns.EnumerateArray().Select(c => c.ValueKind == JsonValueKind.String ? c.GetString()! : c.GetProperty("name").GetString()!)];

    private static Dictionary<string, string?> Row(IReadOnlyList<string> names, JsonElement row)
    {
        var cells = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (row.ValueKind == JsonValueKind.Array)
        {
            foreach (var (value, index) in row.EnumerateArray().Select((v, i) => (v, i)))
            {
                cells[names[index]] = Text(value);
            }

            return cells;
        }

        // Protocol fields (OData, GraphQL) and the bookkeeping of a group are not cells.
        foreach (var property in row.EnumerateObject().Where(p => !p.Name.StartsWith('@') && !p.Name.StartsWith("__", StringComparison.Ordinal) && p.Name is not ("count" or "isMergedOther" or "rowCount")))
        {
            // Aggregates come as a key object and as named values, some channels repeat a sum under the name of its column.
            if (property is { Name: "sum" or "avg" or "min" or "max", Value.ValueKind: JsonValueKind.Object })
            {
                continue;
            }

            if (property.Value.ValueKind == JsonValueKind.Object)
            {
                foreach (var (name, value) in Row([], property.Value))
                {
                    cells[name] = value;
                }
            }
            else if (property.Value.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in property.Value.EnumerateArray().Where(e => e.TryGetProperty("alias", out _)))
                {
                    cells[item.GetProperty("alias").GetString()!] = item.EnumerateObject().Where(p => p.Name != "alias").Select(p => Text(p.Value)).FirstOrDefault(v => v is not null);
                }
            }
            else
            {
                cells[property.Name] = Text(property.Value);
            }
        }

        return cells;
    }

    private static string? Text(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        JsonValueKind.String => value.GetString(),
        _ => value.GetRawText(),
    };

    private static Observation Rows(IReadOnlyList<IReadOnlyDictionary<string, string?>> rows) => new([.. rows.Select(row => (IReadOnlyDictionary<string, string?>)row.ToDictionary(
        cell => cell.Key,
        cell => Canon.Value(Facts.Columns.FirstOrDefault(column => column.Name == cell.Key)?.Type ?? FactType.Number, cell.Value),
        StringComparer.OrdinalIgnoreCase))]);
}

/// <summary>Maps the codes of the protocols to the kind of refusal, which is what the channels must agree on.</summary>
public static class Refusals
{
    private static readonly (string Text, RefusalKind Kind)[] Codes =
    [
        ("REQUIRED_FILTER", RefusalKind.RequiredFilter),
        ("NEGATED_FILTER", RefusalKind.NegatedFilter),
        ("MASKED_COLUMN", RefusalKind.MaskedColumn),
        ("cannot be enforced", RefusalKind.NotEnforceable),
        ("PROVIDER_ERROR", RefusalKind.ServerError),
        ("SQL_STATEMENT_REJECTED", RefusalKind.ServerError),
        ("SQL_COMPILER_INVARIANT", RefusalKind.ServerError),
        ("COLUMN_NOT_RELEASED", RefusalKind.HiddenColumn),
        ("COLUMN_UNAVAILABLE", RefusalKind.HiddenColumn),
        ("BAD_REQUEST", RefusalKind.InvalidRequest),
        ("DATASET_NOT_FOUND", RefusalKind.AccessDenied),
        ("PERMISSION_DENIED", RefusalKind.AccessDenied),
        ("INTERNAL", RefusalKind.ServerError),
        ("SQL_POLICY_DENIED", RefusalKind.AccessDenied),
        ("ACCESS_DENIED", RefusalKind.AccessDenied),
        ("GRAPHQL_VALIDATION_FAILED", RefusalKind.InvalidRequest),
        ("INVALID_QUERY", RefusalKind.InvalidRequest),
    ];

    public static Observation From(int status, string body)
    {
        var kind = status >= 500 && status != 501 ? RefusalKind.ServerError
            : Codes.Where(c => body.Contains(c.Text, StringComparison.OrdinalIgnoreCase)).Select(c => (RefusalKind?)c.Kind).FirstOrDefault()
              ?? (status == 501 ? RefusalKind.Unsupported : status is 403 or 404 ? RefusalKind.AccessDenied : RefusalKind.Other);
        return Observation.Refused(kind, $"{status} {(body.Length > 500 ? body[..500] : body)}");
    }
}
