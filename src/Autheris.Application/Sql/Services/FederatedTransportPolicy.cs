namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using Autheris.Application.Products;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Options;
using TrinoSqlEngine.Analysis;

/// <summary>
/// The single evaluator of the cross-source transport gate. A transport outside the configured allowlist is only
/// admitted for a read that touches data products exclusively, on the server-stamped Rest and Mcp transports.
/// Every uncertain input denies (fail-closed).
/// </summary>
public static class FederatedTransportPolicy
{
    /// <summary>Same rule as the allowlist itself: a non-blank transport that is listed (ignoring case).</summary>
    public static bool IsTransportListed(CrossSourceOptions options, string? transport)
    {
        if (options is null || string.IsNullOrWhiteSpace(transport))
        {
            return false;
        }

        foreach (var allowed in options.GetEffectiveAllowedTransports())
        {
            if (string.Equals(allowed, transport, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The server-stamped read transports (REST, MCP, Arrow export, async job, SQL endpoints, OLAP) may read products without being listed. GraphQL and OData are stamped Rest.</summary>
    public static bool IsExemptTransport(string? transport) =>
        !string.IsNullOrWhiteSpace(transport)
        && (string.Equals(transport, SqlTransports.Rest, StringComparison.OrdinalIgnoreCase)
            || string.Equals(transport, SqlTransports.Mcp, StringComparison.OrdinalIgnoreCase)
            || string.Equals(transport, SqlTransports.ArrowExport, StringComparison.OrdinalIgnoreCase)
            || string.Equals(transport, SqlTransports.AsyncJob, StringComparison.OrdinalIgnoreCase)
            || string.Equals(transport, SqlTransports.SqlEndpoints, StringComparison.OrdinalIgnoreCase)
            || string.Equals(transport, SqlTransports.Olap, StringComparison.OrdinalIgnoreCase));

    /// <summary>A table is a product only when its domain, effective source and metadata source are all the product source.</summary>
    public static bool IsProductTable(string? domain, string? effectiveDataSource, string? sourceName) =>
        ProductSource.IsProductSource(domain)
        && ProductSource.IsProductSource(effectiveDataSource)
        && ProductSource.IsProductSource(sourceName);

    /// <summary>Admits an unlisted transport for a product-only read: federation enabled, exempt transport, product-only. Any failure denies.</summary>
    public static bool AdmitsUnlistedProductRead(CrossSourceOptions? options, string? transport, bool productOnly)
    {
        try
        {
            return options is { Enabled: true } && IsExemptTransport(transport) && productOnly;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Stage 1, before routing: a plain SELECT whose every referenced catalog is the product source.</summary>
    public static bool IsProductOnlyCandidate(SqlQueryMetadata? metadata, string? requestedDataSource, string? defaultDataSourceName)
    {
        try
        {
            if (metadata is null || !IsPlainSelect(metadata) || metadata.ReferencedTables is not { Count: > 0 })
            {
                return false;
            }

            foreach (var target in metadata.ReferencedTables)
            {
                var domain = !string.IsNullOrWhiteSpace(target.Catalog)
                    ? target.Catalog
                    : (requestedDataSource ?? defaultDataSourceName);
                if (!ProductSource.IsProductSource(domain))
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Stage 2, on the resolved routing: every distinct referenced table is resolved and every resolved table is a product.</summary>
    public static bool IsProductOnly(SqlQueryMetadata? metadata, IReadOnlyList<ResolvedSourceTable>? tables)
    {
        try
        {
            if (metadata is null || tables is not { Count: > 0 } || !IsPlainSelect(metadata) || metadata.ReferencedTables is not { Count: > 0 })
            {
                return false;
            }

            foreach (var table in tables)
            {
                if (!IsProductTable(table.ResolvedIdentifier.Domain, table.EffectiveDataSource, table.Metadata?.Table?.SourceName))
                {
                    return false;
                }
            }

            foreach (var referenced in metadata.ReferencedTables)
            {
                var covered = false;
                foreach (var table in tables)
                {
                    if (table.Target.Equals(referenced) || SameTarget(table.Target, referenced))
                    {
                        covered = true;
                        break;
                    }
                }

                if (!covered)
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool SameTarget(TableAccessTarget a, TableAccessTarget b) =>
        string.Equals(a.Catalog, b.Catalog, StringComparison.OrdinalIgnoreCase)
        && string.Equals(a.Schema, b.Schema, StringComparison.OrdinalIgnoreCase)
        && string.Equals(a.TableName, b.TableName, StringComparison.OrdinalIgnoreCase);

    private static bool IsPlainSelect(SqlQueryMetadata metadata) =>
        metadata.StatementType == SqlStatementType.Select
        && metadata.TableFunctionCalls is not { Count: > 0 }
        && !metadata.HasSessionProperties
        && !metadata.HasInlineFunctionDefinitions;
}
