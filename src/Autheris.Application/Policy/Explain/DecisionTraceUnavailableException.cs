namespace Autheris.Application.Policy.Explain;

using System;
using Autheris.Domain.Model;

/// <summary>
/// The trace cannot be produced completely. The message is fixed; <see cref="Mechanism"/> is for server logs only and must
/// never reach a response.
/// </summary>
#pragma warning disable CA1032 // Only the shapes that keep the message fixed are offered.
public sealed class DecisionTraceUnavailableException : Exception
{
    public const string FixedMessage = "The decision trace is unavailable.";

    public DecisionTraceUnavailableException(DecisionTraceMechanism? mechanism = null, Exception? inner = null)
        : base(FixedMessage, inner)
    {
        Mechanism = mechanism;
    }

    public DecisionTraceMechanism? Mechanism { get; }
}
#pragma warning restore CA1032
