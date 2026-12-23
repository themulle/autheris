namespace TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The typed NULL that stands for a whole projection item over a masked aggregate (<see cref="MaskedAggregateMode.Null"/>). It is a leaf:
/// nothing of the original item is kept. Only the security visitor creates it, never the AST builder, and the coverage verifier accepts it
/// only as the direct expression of an aliased projection item.
/// </summary>
/// <param name="TypeName">A canonical name of the closed type list (<see cref="Security.MaskedAggregateType"/>).</param>
/// <param name="KeepsSingleRow">
/// True when the item was the aggregate of a block without GROUP BY: the emitted form keeps the implicit group, so the block still
/// returns exactly one row.
/// </param>
public sealed record MaskedAggregateNullExpression(string TypeName, bool KeepsSingleRow) : Expression;
