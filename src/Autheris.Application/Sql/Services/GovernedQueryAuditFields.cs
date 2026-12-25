namespace Autheris.Application.Sql.Services;

using System.Collections.Generic;
using Autheris.Application.Sql.Interfaces;

/// <summary>The base fields of the <c>WEBSQL_QUERY</c> audit record of a governed read.</summary>
internal static class GovernedQueryAuditFields
{
    /// <summary>The name a Trino client gives itself (<c>X-Trino-Source</c>): a label for the reader, not a verified fact.</summary>
    public const string ClientSource = "clientSource";

    /// <summary>Set when the statement only described its columns, so no row was delivered.</summary>
    public const string DescribeOutput = "describeOutput";

    /// <summary>The base fields; <c>channel</c> is the typed ingress channel of the request (#1860), <c>Unknown</c> outside the channel table.</summary>
    public static Dictionary<string, object?> Create(
        GovernedSqlQueryRequest request,
        string redactedOriginalSql,
        string originalSqlHash,
        string? dataSource,
        object? virtualFilters)
    {
        var fields = new Dictionary<string, object?>
        {
            ["originalSql"] = redactedOriginalSql,
            ["originalSqlHash"] = originalSqlHash,
            ["dataSource"] = dataSource,
            ["channel"] = IngressChannels.AuditName(request),
            ["virtual_filters"] = virtualFilters,
            // the statement's tables are attributed by the table entries of the executor or of the calling channel
            [StatementTableFacts.AuditMarker] = true
        };
        if (request.MaskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Null)
        {
            fields[MaskedAggregatesOption.PropertyName] = MaskedAggregatesOption.NullValue;
        }

        AddClientSession(fields, request);

        return fields;
    }

    /// <summary>The client name of a Trino statement, and whether only its columns were delivered (<c>DESCRIBE OUTPUT</c>).</summary>
    public static void AddClientSession(IDictionary<string, object?> fields, GovernedSqlQueryRequest request)
    {
        if (request.TrinoSession is not { } session)
        {
            return;
        }

        if (session.Source is { } clientSource)
        {
            fields[ClientSource] = clientSource;
        }

        if (session.DescribeOutput)
        {
            fields[DescribeOutput] = true;
        }
    }
}
