namespace Autheris.Application.Sql.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

public sealed record SourceGroup(
    string GroupingKey,
    bool IsCoLocated,
    string? CoLocationGroup,
    IReadOnlyList<ResolvedSourceTable> Tables)
{
    public IReadOnlyList<string> DistinctDatabases => Tables
        .Select(t => t.Metadata.Table.PhysicalDatabaseName ?? t.Metadata.Identifier.Domain)
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();

    public bool IsMultiDatabase => DistinctDatabases.Count > 1;
}

/// <summary>Groups the tables of a statement by their source, or by the co-location group of their source, for the query analysis.</summary>
public static class SourceGroups
{
    public static string ComputeGroupingKey(
        ResolvedSourceTable table,
        DataSourceConnectionOptions? connectionOptions,
        CrossSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(options);

        bool isCoLocationEnabled = options.CoLocation?.Enabled == true;
        if (isCoLocationEnabled &&
            connectionOptions != null &&
            !string.IsNullOrWhiteSpace(connectionOptions.CoLocationGroup) &&
            string.Equals(connectionOptions.Provider, "SqlServer", StringComparison.OrdinalIgnoreCase))
        {
            return $"colocated:{connectionOptions.CoLocationGroup}";
        }

        var source = table.Metadata.Table.SourceName ?? table.Metadata.Identifier.Domain;
        return $"source:{source}";
    }

    public static IReadOnlyList<SourceGroup> Partition(
        IReadOnlyList<ResolvedSourceTable> tables,
        IReadOnlyDictionary<string, DataSourceConnectionOptions>? connectionOptionsBySource,
        CrossSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(options);

        var partitions = new List<SourceGroup>();
        var grouped = tables.GroupBy(t =>
        {
            var source = t.Metadata.Table.SourceName ?? t.Metadata.Identifier.Domain;
            DataSourceConnectionOptions? conn = null;
            connectionOptionsBySource?.TryGetValue(source, out conn);
            return ComputeGroupingKey(t, conn, options);
        });

        foreach (var g in grouped)
        {
            bool isCoLocated = g.Key.StartsWith("colocated:", StringComparison.OrdinalIgnoreCase);
            string? groupName = isCoLocated ? g.Key["colocated:".Length..] : null;
            partitions.Add(new SourceGroup(
                GroupingKey: g.Key,
                IsCoLocated: isCoLocated,
                CoLocationGroup: groupName,
                Tables: g.ToList()));
        }

        return partitions;
    }
}
