namespace Autheris.Application.Sql.Federation.KeySet;

using System;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// #1924 (WP-7): binding the join keys of a driving table as the operation argument of a declarative HTTP table. The join column on
/// the HTTP side is a declared path or query parameter; the gateway sends one request per distinct key, or IN-list batches of repeated
/// values when the parameter is repeatable and the response is declared to carry it as a column (so each row can be attributed to its key).
/// </summary>
public static class HttpKeyBinding
{
    /// <summary>The effective operation parameter (path placeholders included) of an HTTP table that <paramref name="column"/> names, or null.</summary>
    public static HttpEndpointParameter? FindParameter(TableMetadata table, string column)
    {
        ArgumentNullException.ThrowIfNull(table);
        if (table.Table.DataSourceType != DataSourceType.HttpDeclarative ||
            table.Table.HttpEndpoint is null ||
            string.IsNullOrWhiteSpace(column))
        {
            return null;
        }

        foreach (var parameter in HttpEndpointParameterRules.ResolveEffectiveParameters(table.Table.HttpEndpoint))
        {
            if (string.Equals(parameter.Name, column, StringComparison.OrdinalIgnoreCase))
            {
                return parameter;
            }
        }

        return null;
    }

    /// <summary>Whether <paramref name="column"/> of <paramref name="table"/> is an operation argument that a join key can bind.</summary>
    public static bool IsBindable(TableMetadata table, string column) => FindParameter(table, column) is not null;

    /// <summary>
    /// Whether the keys are sent as IN-list batches: the parameter is repeatable and is a catalog column of the table. Otherwise every
    /// key is sent in its own request.
    /// </summary>
    public static bool IsBatched(TableMetadata table, HttpEndpointParameter parameter)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(parameter);
        return HttpEndpointParameterRules.IsRepeatable(parameter) && table.GetColumn(parameter.Name) is not null;
    }

    /// <summary>Keys per batched request: the configured key-set batch size, at most the repeated-value bound of a parameter.</summary>
    public static int BatchSize(DynamicKeySetOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        int configured = options.MaxKeySetBatchSize > 0 ? options.MaxKeySetBatchSize : KeyBatcher.DefaultBatchSize;
        return Math.Clamp(configured, 1, HttpEndpointParameterRules.MaxRepeatedValues);
    }

    /// <summary>The upstream requests <paramref name="keys"/> keys need: one per key, or one per batch.</summary>
    public static long RequestCount(long keys, bool batched, int batchSize) =>
        keys <= 0 ? 0 : batched ? (keys + batchSize - 1) / Math.Max(1, batchSize) : keys;

    /// <summary>
    /// The binding bounds: at most <see cref="DynamicKeySetOptions.MaxKeySetKeys"/> keys, and for batches at most
    /// <see cref="DynamicKeySetOptions.MaxKeySetBatches"/> requests.
    /// </summary>
    public static bool IsWithinBounds(long keys, long requests, bool batched, DynamicKeySetOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return keys <= options.MaxKeySetKeys && (!batched || requests <= options.MaxKeySetBatches);
    }
}
