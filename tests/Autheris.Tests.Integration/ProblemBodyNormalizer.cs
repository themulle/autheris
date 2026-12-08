using System.Linq;
using System.Text.Json;

namespace Autheris.Tests.Integration;

/// <summary>Shared helper for indistinguishability checks: compares problem bodies without the per-request identity.</summary>
internal static class ProblemBodyNormalizer
{
    /// <summary>
    /// Flattens a JSON problem body to its stable members; <c>instance</c>, <c>correlationId</c> and <c>traceId</c> differ per request
    /// (the instance echoes the path asked for) and are excluded. A body that is not a JSON object compares as it is.
    /// </summary>
    internal static string WithoutRequestIdentity(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return body;
            }

            return string.Join("|", doc.RootElement.EnumerateObject()
                .Where(p => p.Name is not ("instance" or "correlationId" or "traceId"))
                .Select(p => p.Name + "=" + p.Value));
        }
        catch (JsonException)
        {
            return body;
        }
    }
}
