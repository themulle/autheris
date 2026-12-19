namespace Autheris.Tests.Parity.Channels;

using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Robin;

/// <summary>Executes logical parity queries against the OData v4 endpoint using <c>$filter</c>, <c>$apply</c>, and <c>$orderby</c>.</summary>
public sealed class ODataChannel(IParityHost? host = null) : IParityChannel
{
    public string Name => "OData";

    public static string? RenderPathAndQuery(ParityQuery query)
    {
        if (query.RawSql is not null)
        {
            return null;
        }

        var parts = query.Table.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        var path = $"/odata/v4/{parts[0]}/{parts[1]}/{parts[2]}";
        var clauses = new List<string>();

        if (query.Where is { Count: > 0 })
        {
            var filter = string.Join(" and ", query.Where.Select(w => $"{w.Column} eq '{w.Value.Replace("'", "''", StringComparison.Ordinal)}'"));
            clauses.Add($"$filter={Uri.EscapeDataString(filter)}");
        }

        if (query.Aggregates.Count > 0)
        {
            var aggTerms = new List<string>();
            foreach (var a in query.Aggregates)
            {
                var term = a.Fn switch
                {
                    ParityFn.Count when a.Column is null or "*" => $"$count as {a.Alias}",
                    ParityFn.Count => $"{a.Column} with countdistinct as {a.Alias}",
                    ParityFn.Sum when a.Column is not null => $"{a.Column} with sum as {a.Alias}",
                    ParityFn.Avg when a.Column is not null => $"{a.Column} with average as {a.Alias}",
                    ParityFn.Min when a.Column is not null => $"{a.Column} with min as {a.Alias}",
                    ParityFn.Max when a.Column is not null => $"{a.Column} with max as {a.Alias}",
                    ParityFn.CountDistinct when a.Column is not null => $"{a.Column} with countdistinct as {a.Alias}",
                    _ => null,
                };
                if (term is null)
                {
                    return null;
                }

                aggTerms.Add(term);
            }

            var apply = query.GroupBy is { Count: > 0 }
                ? $"groupby(({string.Join(",", query.GroupBy)}),aggregate({string.Join(",", aggTerms)}))"
                : $"aggregate({string.Join(",", aggTerms)})";
            clauses.Add($"$apply={Uri.EscapeDataString(apply)}");
        }

        if (query.GroupBy is { Count: > 0 })
        {
            clauses.Add($"$orderby={Uri.EscapeDataString(string.Join(",", query.GroupBy))}");
        }

        return clauses.Count == 0 ? path : $"{path}?{string.Join("&", clauses)}";
    }

    public async Task<ChannelResult> ExecuteAsync(ParityQuery query, CancellationToken ct)
    {
        if (host is null)
        {
            return ChannelResult.CreatePending();
        }

        var pathAndQuery = RenderPathAndQuery(query);
        if (pathAndQuery is null)
        {
            return ChannelResult.CreateNotExpressible();
        }

        var robin = new RobinClient(host);
        return await robin.ODataAsync(pathAndQuery);
    }
}
