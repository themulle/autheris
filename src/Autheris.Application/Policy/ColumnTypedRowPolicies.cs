namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// Gives the values of the row policies of a decision, a write rule or a grant the types of the catalog columns they are compared with
/// (<see cref="PolicyValueTypes"/>), so every channel compares a date as a date and a uuid as a uuid.
/// </summary>
internal static class ColumnTypedRowPolicies
{
    public const string MisfitReason = "A row policy value does not fit the type of its column (fail-closed).";
    private const string MisfitCode = "ROW_POLICY_VALUE_TYPE";

    /// <summary>One value that does not fit denies the whole table: the log names the column and the grants, never the value.</summary>
    public static TableAccessDecision LoggedMisfit(this TableAccessDecision decision, ILogger logger)
    {
        if (decision.RowPolicyMisfit is { } misfit)
        {
            logger.LogWarning(
                "Access to {Table} is denied: a row policy value does not fit the type of column {Column} (grants: {GrantIds}). The migration report lists all of them.",
                decision.Table.ToQualifiedName(), misfit.Column, string.Join(", ", misfit.GrantIds));
        }

        return decision;
    }

    /// <summary>The decision with typed values; a value that does not fit its column denies the table.</summary>
    public static TableAccessDecision Apply(TableAccessDecision decision, TableMetadata metadata)
    {
        if (!decision.IsAllowed)
        {
            return decision;
        }

        if (decision.RowPolicy is null && decision.PerCellColumns is null)
        {
            // Sources whose rows are filtered in memory keep the filter as text; its stored inputs are judged by the same rule.
            return decision.ConsentFilterRecipe is not { } recipe ? decision
                : MisfitOf(recipe, metadata) is { } column ? Misfit(decision, metadata, column)
                : WithNumbersAsText(decision, recipe, metadata);
        }

        PolicyPredicate Typed(PolicyPredicate predicate) => Bind(predicate, metadata);
        try
        {
            return decision.MapRowPolicies(
                policy => policy is PolicyPredicateRowPolicy typed ? typed.Map(Typed) : policy,
                cells => cells is PerCellColumnPolicy typed ? typed.MapScopes(Typed) : cells);
        }
        catch (PolicyValueTypeException ex)
        {
            return Misfit(decision, metadata, ex.Column);
        }
    }

    private static TableAccessDecision Misfit(TableAccessDecision decision, TableMetadata metadata, string column) =>
        Denied(metadata) with { RowPolicyMisfit = new RowPolicyMisfit(column, [.. decision.Grants.Select(static g => g.GrantId)]) };

    /// <summary>The first column whose stored value does not fit. An allow grant without a filter shows every row, so the filters of the others decide nothing.</summary>
    private static string? MisfitOf(ConsentRowFilterRecipe recipe, TableMetadata metadata) =>
        (recipe.Allow.Any(static f => f.Count == 0) ? [] : recipe.Allow.SelectMany(static f => f)).FirstOrDefault(f => !Fits(f, metadata, deny: false))?.ColumnName
        ?? recipe.Deny.SelectMany(static f => f).FirstOrDefault(f => !Fits(f, metadata, deny: true))?.ColumnName;

    /// <summary>
    /// The text form of the filter with the numbers for text columns written as texts, because the evaluator of the text never relates the two. A
    /// decision whose text does not contain the filter of the recipe stays as it is: its numbers then match no row.
    /// </summary>
    private static TableAccessDecision WithNumbersAsText(TableAccessDecision decision, ConsentRowFilterRecipe recipe, TableMetadata metadata)
    {
        var allow = recipe.Allow.Select(f => WithNumbersAsText(f, metadata)).ToList();
        if (allow.SequenceEqual(recipe.Allow, ReferenceEqualityComparer.Instance) || decision.CombinedRowFilterSql is not { } text)
        {
            return decision;
        }

        string? Text(IReadOnlyList<IReadOnlyList<ConsentRowFilter>> filters) => new RowFilterSqlBuilder().BuildCombinedRowFilter(
            [.. filters.Select(static f => new Consent { RowFilters = f })], [.. recipe.Deny.Select(static f => new Consent { Effect = ConsentEffect.Deny, RowFilters = f })], metadata.Dialect);
        return Text(recipe.Allow) is { Length: > 0 } before && Text(allow) is { } after
            ? decision.ReplaceConsentFilterText(before, after, recipe with { Allow = allow })
            : decision;
    }

    private static IReadOnlyList<ConsentRowFilter> WithNumbersAsText(IReadOnlyList<ConsentRowFilter> filters, TableMetadata metadata)
    {
        List<ConsentRowFilter>? result = null;
        for (var i = 0; i < filters.Count; i++)
        {
            if (IsLiteral(filters[i]) && filters[i].Operator.ToUpperInvariant() is "EQ" or "IN"
                && PolicyValueTypes.IsTextColumn(metadata.GetColumn(filters[i].ColumnName)?.DataType) && NumbersAsText(filters[i].ValueJson) is { } json)
            {
                result ??= [.. filters];
                var f = filters[i];
                result[i] = new ConsentRowFilter
                {
                    Id = f.Id, ConsentId = f.ConsentId, FilterGroup = f.FilterGroup, TableColumnId = f.TableColumnId, ColumnName = f.ColumnName, Operator = f.Operator,
                    ValueType = f.ValueType, ValueJson = json, ValueSource = f.ValueSource, UserAttribute = f.UserAttribute, FilterType = f.FilterType
                };
            }
        }

        return result ?? filters;
    }

    private static string? NumbersAsText(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            static object? Text(JsonElement e) => e.ValueKind == JsonValueKind.Number ? Convert.ToString(PolicyParameterNamer.ToPolicyValue(e).Value, CultureInfo.InvariantCulture) : e.Clone();
            return root.ValueKind switch
            {
                JsonValueKind.Number => JsonSerializer.Serialize(Text(root)),
                JsonValueKind.Array when root.EnumerateArray().Any(static e => e.ValueKind == JsonValueKind.Number) => JsonSerializer.Serialize(root.EnumerateArray().Select(Text).ToList()),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null; // the builder of the filter refuses it
        }
    }

    public static PolicyPredicate Bind(PolicyPredicate predicate, TableMetadata metadata) =>
        PolicyValueTypes.Bind(predicate, column => metadata.GetColumn(column)?.DataType, DialectOf(metadata), relateTextAndNumbers: true);

    /// <summary>The dialect that names the types of the table; a source of an unknown kind has the general type names.</summary>
    public static TargetSqlDialect DialectOf(TableMetadata metadata) =>
        DatabaseDialectExtensions.TryParseDialect(metadata.Table?.SourceType, out var dialect) ? PolicyParameterNamer.ToTargetDialect(dialect) : TargetSqlDialect.Ansi;

    public static TableAccessDecision Denied(TableMetadata metadata) => TableAccessDecision.Denied(metadata.Identifier, MisfitReason) with
    {
        DenialKind = TableAccessDenialKind.Policy,
        Reasons = [new DecisionReason(DecisionStep.DefaultDeny, MisfitCode, "RowScope", null)],
    };

    /// <summary>Refuses to store a literal filter whose value does not fit its column. A column or an operator the builder does not know is judged elsewhere.</summary>
    /// <exception cref="RowFilterValueException">The value of a filter does not fit.</exception>
    public static void EnsureFits(IEnumerable<ConsentRowFilter> filters, TableMetadata metadata, bool deny)
    {
        if (filters.FirstOrDefault(filter => !FitsWhenStored(filter, metadata, deny)) is { } misfit)
        {
            throw new RowFilterValueException(misfit.ColumnName);
        }
    }

    /// <summary>
    /// <see cref="Fits(ConsentRowFilter, TableMetadata, bool)"/>, and a LIKE pattern only for a text column. A stored pattern on another type is left
    /// to the database, which may convert the column.
    /// </summary>
    public static bool FitsWhenStored(ConsentRowFilter filter, TableMetadata metadata, bool deny) =>
        Fits(filter, metadata, deny) && !(IsLiteral(filter) && string.Equals(filter.Operator, "LIKE", StringComparison.OrdinalIgnoreCase)
            && !PolicyValueTypes.IsPatternColumn(metadata.GetColumn(filter.ColumnName)?.DataType));

    /// <summary>False for a literal filter whose value cannot be compared with its column (<paramref name="deny"/>: the filter excludes rows).</summary>
    public static bool Fits(ConsentRowFilter filter, TableMetadata metadata, bool deny)
    {
        if (!IsLiteral(filter))
        {
            return true;
        }

        PolicyPredicate predicate;
        try
        {
            predicate = new TypedRowFilterBuilder().Build([filter], default);
        }
        catch (InvalidOperationException)
        {
            // The operator or the JSON form is not one of a stored filter: other rules decide about it.
            return true;
        }

        return MisfitColumn(deny ? PolicyPredicate.Create(new UnaryExpression(UnaryOperator.Not, predicate.Expression), predicate.Parameters) : predicate, metadata) is null;
    }

    /// <summary>The column of the protected table whose value does not fit; null when every value fits.</summary>
    public static string? MisfitColumn(PolicyPredicate predicate, TableMetadata metadata)
    {
        try
        {
            Bind(predicate, metadata);
            return null;
        }
        catch (PolicyValueTypeException ex)
        {
            return ex.Column;
        }
    }

    public static bool IsLiteral(ConsentRowFilter filter) =>
        filter.FilterType == RowFilterType.SimpleColumnPredicate && string.Equals(filter.ValueSource, ConsentRowFilterShape.LiteralSource, StringComparison.OrdinalIgnoreCase);
}
