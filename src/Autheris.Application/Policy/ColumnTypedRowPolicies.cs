namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

/// <summary>
/// Gives the values of the row policies of a decision, a write rule or a grant the types of the catalog columns they are compared with
/// (<see cref="PolicyValueTypes"/>), so every channel compares a date as a date and a uuid as a uuid.
/// </summary>
internal static class ColumnTypedRowPolicies
{
    public const string MisfitReason = "A row policy value does not fit the type of its column (fail-closed).";
    private const string MisfitCode = "ROW_POLICY_VALUE_TYPE";

    /// <summary>The decision with typed values; a value that does not fit its column denies the table.</summary>
    public static TableAccessDecision Apply(TableAccessDecision decision, TableMetadata metadata)
    {
        if (!decision.IsAllowed || (decision.RowPolicy is null && decision.PerCellColumns is null))
        {
            return decision;
        }

        PolicyPredicate Typed(PolicyPredicate predicate) => Bind(predicate, metadata);
        try
        {
            return decision.MapRowPolicies(
                policy => policy is PolicyPredicateRowPolicy typed ? typed.Map(Typed) : policy,
                cells => cells is PerCellColumnPolicy typed ? typed.MapScopes(Typed) : cells);
        }
        catch (PolicyValueTypeException)
        {
            return Denied(metadata);
        }
    }

    public static PolicyPredicate Bind(PolicyPredicate predicate, TableMetadata metadata) =>
        PolicyValueTypes.Bind(predicate, column => metadata.GetColumn(column)?.DataType, relateTextAndNumbers: true);

    public static TableAccessDecision Denied(TableMetadata metadata) => TableAccessDecision.Denied(metadata.Identifier, MisfitReason) with
    {
        DenialKind = TableAccessDenialKind.Policy,
        Reasons = [new DecisionReason(DecisionStep.DefaultDeny, MisfitCode, "RowScope", null)],
    };

    /// <summary>Refuses to store a literal filter whose value does not fit its column. A column or an operator the builder does not know is judged elsewhere.</summary>
    /// <exception cref="InvalidOperationException">The value of a filter does not fit.</exception>
    public static void EnsureFits(IEnumerable<ConsentRowFilter> filters, TableMetadata metadata)
    {
        foreach (var filter in filters.Where(IsLiteral))
        {
            try
            {
                Bind(new TypedRowFilterBuilder().Build([filter], default), metadata);
            }
            catch (PolicyValueTypeException)
            {
                throw ConsentRowFilterShape.Refuse(filter, "the value does not fit the type of the column");
            }
            catch (InvalidOperationException)
            {
                // The operator or the JSON form is not one of a stored filter: other rules decide about it.
            }
        }
    }

    public static bool IsLiteral(ConsentRowFilter filter) =>
        filter.FilterType == RowFilterType.SimpleColumnPredicate && string.Equals(filter.ValueSource, ConsentRowFilterShape.LiteralSource, StringComparison.OrdinalIgnoreCase);
}
