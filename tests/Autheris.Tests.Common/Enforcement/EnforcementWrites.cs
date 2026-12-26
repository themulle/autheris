using System.Net.Http.Json;
using System.Text.Json;

namespace Autheris.Tests.Common.Enforcement;

/// <summary>
/// Row writes: a caller who may change the rows he can read tries to change every row by its key. The rows that changed must be the rows the oracle
/// calls visible, on each write channel.
/// </summary>
public static class EnforcementWrites
{
    private const string Dataset = "pg.main." + Facts.WriteTable;

    public static readonly IReadOnlyDictionary<string, Func<HttpClient, int, Task<HttpResponseMessage>>> Channels = new Dictionary<string, Func<HttpClient, int, Task<HttpResponseMessage>>>
    {
        ["write-rest"] = static (client, id) =>
        {
            var request = new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/data/{Dataset.Replace('.', '/')}/{id}") { Content = JsonContent.Create(new { note = "changed" }) };
            request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("N"));
            return client.SendAsync(request);
        },
        ["write-graphql"] = static (client, id) => client.PostAsJsonAsync("/graphql", new
        {
            query = $"mutation {{ updateDatasetRowByPk(dataset: \"{Dataset}\", key: [{{ column: \"id\", intValue: {id} }}], patch: [{{ column: \"note\", stringValue: \"changed\" }}], idempotencyKey: \"{Guid.NewGuid():N}\") {{ affectedRows }} }}",
        }),
    };

    /// <summary>The keys of the rows the caller changed on <paramref name="channel"/>. A refused row is not changed; a server error ends the attempt.</summary>
    public static async Task<(IReadOnlyList<int> Changed, string? Failure)> ChangedAsync(EnforcementCaller caller, string channel)
    {
        using var client = caller.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Scope", "Sql.Write");
        var changed = new List<int>();
        foreach (var row in caller.Host.Sources.Single(s => s.Key == "pg").Rows)
        {
            using var response = await Channels[channel](client, row.Id);
            var body = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode || body.Contains("\"errors\"", StringComparison.Ordinal))
            {
                if (Refusals.From((int)response.StatusCode, body) is { Refusal: RefusalKind.ServerError } error)
                {
                    return (changed, $"row {row.Id}: {error.Detail}");
                }
            }
            else if (AffectedRows(JsonDocument.Parse(body).RootElement) == 1)
            {
                changed.Add(row.Id);
            }
        }

        return (changed, null);
    }

    private static int AffectedRows(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return 0;
        }

        return element.TryGetProperty("affectedRows", out var count) ? count.GetInt32() : element.EnumerateObject().Sum(p => AffectedRows(p.Value));
    }
}
