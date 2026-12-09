namespace Autheris.Application.Policy.Explain;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Reports whether one mechanism applies to the context, using the same predicate its enforcement site uses. Implementations
/// are side-effect free (no quota, ticket, audit or metric) and return <c>null</c> when the mechanism does not apply.
/// </summary>
public interface IDecisionTraceContributor
{
    DecisionTraceMechanism Mechanism { get; }

    ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct);
}

/// <summary>Marks a contributor class or an enforcement method as the trace anchor of a mechanism.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class TracesMechanismAttribute(DecisionTraceMechanism mechanism) : Attribute
{
    public DecisionTraceMechanism Mechanism { get; } = mechanism;
}
