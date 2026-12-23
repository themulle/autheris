namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

/// <summary>
/// Resolves every name a client sends to a metric query (group by, order by, filter columns) against what the semantic layer declares:
/// a dimension, an entity, a time dimension (with a standard grain, or <c>metric_time</c>) or a column of the queried base tables.
/// A name that resolves to none of these is refused with the existing client error, so no name from a request ever reaches the planned
/// SQL as anything but a resolved, quoted identifier. SQL expressions come only from the validated manifest.
/// </summary>
internal sealed class SemanticRequestNames
{
    private readonly IReadOnlyList<DbtSemanticModel> _models;
    private readonly HashSet<string> _declared = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _prefixes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _columns = new(StringComparer.OrdinalIgnoreCase);

    internal SemanticRequestNames(IReadOnlyList<DbtSemanticModel> models, IEnumerable<TableMetadata> tables)
    {
        _models = models;
        foreach (var model in models)
        {
            _prefixes.Add(model.Name);
            foreach (var dim in model.Dimensions)
            {
                _declared.Add(dim.Name);
            }

            foreach (var entity in model.Entities)
            {
                _declared.Add(entity.Name);
                _prefixes.Add(entity.Name);
                if (!string.IsNullOrWhiteSpace(entity.Role))
                {
                    _prefixes.Add(entity.Role);
                }
            }
        }

        foreach (var table in tables)
        {
            foreach (var column in table.Columns)
            {
                _columns.Add(column.ColumnName);
            }
        }
    }

    /// <summary>Every group by name must be a declared dimension, entity or time dimension reference.</summary>
    internal void ValidateGroupBy(IReadOnlyList<string>? groupBy)
    {
        foreach (var name in groupBy ?? [])
        {
            if (!Resolves(name, allowColumns: false))
            {
                throw new ArgumentException($"Dimension '{name}' is not a declared dimension, entity or time dimension of the queried semantic models.", nameof(groupBy));
            }
        }
    }

    /// <summary>Every order by name must be a group by name or one of the requested outputs (metrics and measures).</summary>
    internal static void ValidateOrderBy(
        IReadOnlyList<TableOrderBy>? orderBy,
        IReadOnlyList<string>? groupBy,
        IEnumerable<string> outputNames)
    {
        if (orderBy is not { Count: > 0 })
        {
            return;
        }

        var allowed = new HashSet<string>(groupBy ?? [], StringComparer.OrdinalIgnoreCase);
        allowed.UnionWith(outputNames);
        foreach (var item in orderBy)
        {
            if (string.IsNullOrWhiteSpace(item.Column) || !allowed.Contains(item.Column))
            {
                throw new ArgumentException($"Order by '{item.Column}' is neither a requested dimension nor a requested metric.", nameof(orderBy));
            }
        }
    }

    /// <summary>Every column a filter references must be a declared dimension, entity, time dimension reference or a base table column.</summary>
    internal void ValidateFilter(TableFilterClause? where)
    {
        if (where is null)
        {
            return;
        }

        IEnumerable<string> names = where.ReferencedColumns;
        if (!string.IsNullOrWhiteSpace(where.SqlPredicate))
        {
            names = names.Concat(SemanticSqlColumnQualifier.ExtractColumnIdentifiers(where.SqlPredicate));
        }

        foreach (var name in names)
        {
            if (!Resolves(name, allowColumns: true))
            {
                throw new GatewayInvalidQueryException(ClientFilterPredicate.InvalidMessage, "INVALID_QUERY_OPTION");
            }
        }
    }

    private bool Resolves(string? name, bool allowColumns)
    {
        if (string.IsNullOrWhiteSpace(name) || !string.Equals(name, name.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        if (SemanticTimeGrainHelper.TryParseDimensionRef(name, _models, out var timeRef) && timeRef is not null)
        {
            return (timeRef.Grain is null || SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain)) &&
                (timeRef.EntityPrefix is null || _prefixes.Contains(timeRef.EntityPrefix));
        }

        if (_declared.Contains(name) || (allowColumns && _columns.Contains(name)))
        {
            return true;
        }

        var separator = name.IndexOf("__", StringComparison.Ordinal);
        if (separator <= 0 || separator + 2 >= name.Length)
        {
            return false;
        }

        var prefix = name[..separator];
        var leaf = name[(separator + 2)..];
        return _prefixes.Contains(prefix) && (_declared.Contains(leaf) || (allowColumns && _columns.Contains(leaf)));
    }
}
