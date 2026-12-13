namespace Autheris.Application.Federation.Interfaces;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Authorizes the leaf values of governed subgraph types (<c>Federation:TypeMappings</c>) through the access decision point.
/// One instance per request: the decision for a mapped type is made once per request and reused for all its fields.
/// </summary>
public interface ISubgraphResultAuthorizer
{
    /// <summary>True when the GraphQL object type is mapped to a governed catalog table.</summary>
    bool IsMappedType(string? typeName);

    /// <summary>
    /// Returns the value the caller may see for a leaf field of a mapped type: the value itself, a masked value, or no value
    /// (<see cref="SubgraphLeafOutcome.ColumnDenied"/>, <see cref="SubgraphLeafOutcome.AccessDenied"/>).
    /// </summary>
    ValueTask<SubgraphLeafResult> AuthorizeLeafAsync(
        ClaimsPrincipal? principal,
        string typeName,
        string fieldName,
        string responseName,
        object? value,
        CancellationToken ct = default);
}

/// <summary>What the caller may see of a subgraph leaf value.</summary>
public enum SubgraphLeafOutcome
{
    /// <summary>The value is returned unchanged.</summary>
    Clear,

    /// <summary>The value is masked (<see cref="SubgraphLeafResult.Value"/> holds the masked value).</summary>
    Masked,

    /// <summary>The column is denied: the field resolves to null.</summary>
    ColumnDenied,

    /// <summary>The table is not readable for the caller (or the decision failed): the field resolves to null with an error.</summary>
    AccessDenied
}

/// <summary>The outcome and the value to return.</summary>
public readonly record struct SubgraphLeafResult(SubgraphLeafOutcome Outcome, object? Value);
