namespace Autheris.Application.Sql.Interfaces;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Options.DataSources;

/// <summary>
/// Issue #1860: the typed channel through which a governed query entered the gateway. It is stamped by server code (endpoint
/// metadata or an explicit non-HTTP entry point) and never parsed from client input. Every other channel taxonomy (the
/// <see cref="SqlTransports"/> names, the decision-point <see cref="AccessTransport"/>, the ingress <see cref="DataSourceTransportFlags"/>
/// and the cost-metering class) is derived from it through the single table in <see cref="IngressChannels"/>.
/// </summary>
public enum IngressChannel
{
    WebSql = 1,
    Trino,
    Rest,
    GraphQl,
    OData,
    Mcp,
    ArrowExport,
    AsyncJob,
    SqlEndpoints,
    Olap,
    Parquet,
    ProductLoad
}

/// <summary>Where the statement cost of a channel is charged (#1860).</summary>
public enum ChannelMetering
{
    /// <summary>The statement cost gate of the governed executor charges it (client SQL).</summary>
    Executor,

    /// <summary>The channel meters client SQL at its own ingress; the executor does not charge it a second time.</summary>
    Ingress,

    /// <summary>No client SQL (planned, bounded table reads or operator-declared statements); outside the cost bucket by policy.</summary>
    Unmetered
}

/// <summary>One row of the channel table.</summary>
/// <param name="Channel">The channel.</param>
/// <param name="FederationTransport">The <see cref="SqlTransports"/> name carried in <see cref="GovernedSqlQueryRequest.Transport"/>.
/// GraphQL and OData read through the planner like REST and therefore share the <see cref="SqlTransports.Rest"/> name.</param>
/// <param name="DecisionTransport">The transport the decision point sees for a read on this channel.</param>
/// <param name="Ingress">The ingress flag the endpoint stamps, or <see cref="DataSourceTransportFlags.None"/> for a channel without one.</param>
/// <param name="Metering">Where the statement cost is charged.</param>
/// <param name="AllowListable">True when the federation name may appear in <c>WebSql:CrossSource:AllowedTransports</c>.</param>
/// <param name="ProductReadExempt">True when the channel may read data products without being allow-listed.</param>
public sealed record IngressChannelInfo(
    IngressChannel Channel,
    string FederationTransport,
    AccessTransport DecisionTransport,
    DataSourceTransportFlags Ingress,
    ChannelMetering Metering,
    bool AllowListable,
    bool ProductReadExempt);

/// <summary>
/// The single channel mapping table (#1860). Unknown or unset transport names fail closed: they are cost metered, not allow-listable,
/// not exempt, and are judged by the decision point as <see cref="AccessTransport.WebSql"/> (client SQL).
/// </summary>
public static class IngressChannels
{
    private static readonly IngressChannelInfo[] Rows =
    [
        new(IngressChannel.WebSql, SqlTransports.WebSql, AccessTransport.WebSql, DataSourceTransportFlags.WebSql, ChannelMetering.Executor, AllowListable: true, ProductReadExempt: false),
        new(IngressChannel.Trino, SqlTransports.Trino, AccessTransport.Trino, DataSourceTransportFlags.Trino, ChannelMetering.Executor, AllowListable: true, ProductReadExempt: false),
        new(IngressChannel.Rest, SqlTransports.Rest, AccessTransport.Rest, DataSourceTransportFlags.Rest, ChannelMetering.Unmetered, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.GraphQl, SqlTransports.Rest, AccessTransport.GraphQl, DataSourceTransportFlags.GraphQL, ChannelMetering.Unmetered, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.OData, SqlTransports.Rest, AccessTransport.OData, DataSourceTransportFlags.OData, ChannelMetering.Unmetered, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.Mcp, SqlTransports.Mcp, AccessTransport.Mcp, DataSourceTransportFlags.Mcp, ChannelMetering.Executor, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.ArrowExport, SqlTransports.ArrowExport, AccessTransport.ArrowExport, DataSourceTransportFlags.None, ChannelMetering.Ingress, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.AsyncJob, SqlTransports.AsyncJob, AccessTransport.WebSql, DataSourceTransportFlags.None, ChannelMetering.Ingress, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.SqlEndpoints, SqlTransports.SqlEndpoints, AccessTransport.WebSql, DataSourceTransportFlags.None, ChannelMetering.Unmetered, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.Olap, SqlTransports.Olap, AccessTransport.Olap, DataSourceTransportFlags.None, ChannelMetering.Ingress, AllowListable: true, ProductReadExempt: true),
        new(IngressChannel.Parquet, SqlTransports.Parquet, AccessTransport.WebSql, DataSourceTransportFlags.None, ChannelMetering.Executor, AllowListable: true, ProductReadExempt: false),

        // Stage 1 of a data product, run as the product definer: never allow-listable, never settable by a client.
        new(IngressChannel.ProductLoad, SqlTransports.ProductLoad, AccessTransport.Federation, DataSourceTransportFlags.None, ChannelMetering.Executor, AllowListable: false, ProductReadExempt: false),
    ];

    private static readonly FrozenDictionary<IngressChannel, IngressChannelInfo> ByChannel =
        Rows.ToFrozenDictionary(static r => r.Channel);

    // The first channel of a shared federation name is its canonical channel (Rest for GraphQL and OData).
    private static readonly FrozenDictionary<string, IngressChannelInfo> ByFederationTransport =
        Rows.GroupBy(static r => r.FederationTransport, StringComparer.OrdinalIgnoreCase)
            .ToFrozenDictionary(static g => g.Key, static g => g.First(), StringComparer.OrdinalIgnoreCase);

    /// <summary>Every row of the table, in declaration order.</summary>
    public static IReadOnlyList<IngressChannelInfo> All => Rows;

    /// <summary>The row of <paramref name="channel"/>; an undefined value throws (server bug, no fallback).</summary>
    public static IngressChannelInfo Info(IngressChannel channel) =>
        ByChannel.TryGetValue(channel, out var info)
            ? info
            : throw new ArgumentOutOfRangeException(nameof(channel), channel, "Undefined ingress channel.");

    /// <summary>The canonical channel of a federation transport name, or null for a blank or unknown name.</summary>
    public static IngressChannel? FromTransportName(string? transport) =>
        !string.IsNullOrWhiteSpace(transport) && ByFederationTransport.TryGetValue(transport, out var info) ? info.Channel : null;

    /// <summary>The channel of a server-stamped ingress flag, or null for <see cref="DataSourceTransportFlags.None"/> or a multi-bit value.</summary>
    public static IngressChannel? FromIngress(DataSourceTransportFlags ingress)
    {
        if (ingress == DataSourceTransportFlags.None)
        {
            return null;
        }

        foreach (var row in Rows)
        {
            if (row.Ingress == ingress)
            {
                return row.Channel;
            }
        }

        return null;
    }

    /// <summary>
    /// The channel of a request: the stamped <see cref="GovernedSqlQueryRequest.Channel"/>, else the canonical channel of its
    /// <see cref="GovernedSqlQueryRequest.Transport"/>, else null (unknown). A stamped channel whose federation name differs from the
    /// request's transport is a server bug and throws (fail closed).
    /// </summary>
    public static IngressChannel? Of(GovernedSqlQueryRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Channel is not { } stamped)
        {
            return FromTransportName(request.Transport);
        }

        if (!string.Equals(Info(stamped).FederationTransport, request.Transport, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The stamped ingress channel does not match the request transport.");
        }

        return stamped;
    }

    /// <summary>The channel name recorded in the query audit (<c>channel</c>); <c>Unknown</c> for a transport outside the table.</summary>
    public static string AuditName(GovernedSqlQueryRequest request) => Of(request)?.ToString() ?? "Unknown";

    /// <summary>The decision-point transport of a read on <paramref name="channel"/>; unknown channels are judged as client SQL.</summary>
    public static AccessTransport DecisionTransportOf(IngressChannel? channel) =>
        channel is { } c ? Info(c).DecisionTransport : AccessTransport.WebSql;

    /// <summary>The decision-point transport of a server-stamped ingress, or <paramref name="fallback"/> when nothing usable was stamped.</summary>
    public static AccessTransport DecisionTransportOf(DataSourceTransportFlags ingress, AccessTransport fallback) =>
        FromIngress(ingress) is { } c ? Info(c).DecisionTransport : fallback;

    /// <summary>The federation names that may be configured in <c>WebSql:CrossSource:AllowedTransports</c>.</summary>
    internal static IReadOnlyList<string> AllowListableTransportNames() =>
        Rows.Where(static r => r.AllowListable)
            .Select(static r => r.FederationTransport)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    /// <summary>The metering class of a federation name; blank and unknown names are metered by the executor (fail closed).</summary>
    public static ChannelMetering MeteringOf(string? transport) =>
        !string.IsNullOrWhiteSpace(transport) && ByFederationTransport.TryGetValue(transport, out var info)
            ? info.Metering
            : ChannelMetering.Executor;

    /// <summary>True when the federation name may read data products without being allow-listed; blank and unknown names never may.</summary>
    public static bool IsProductReadExempt(string? transport) =>
        !string.IsNullOrWhiteSpace(transport) && ByFederationTransport.TryGetValue(transport, out var info) && info.ProductReadExempt;
}
