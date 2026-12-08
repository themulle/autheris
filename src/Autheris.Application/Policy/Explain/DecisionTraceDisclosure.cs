namespace Autheris.Application.Policy.Explain;

using Autheris.Domain.Model;

/// <summary>Central audience rules of the decision trace; the builder is the only caller.</summary>
internal static class DecisionTraceDisclosure
{
    /// <summary>Mechanisms a <see cref="DecisionTraceAudience.Self"/> caller never learns about (a Virtual Filter never changes what a caller learns).</summary>
    public static bool IsVisible(DecisionTraceMechanism mechanism, DecisionTraceAudience audience) =>
        audience != DecisionTraceAudience.Self
        || mechanism is not (DecisionTraceMechanism.VirtualFilter
            or DecisionTraceMechanism.FederatedVirtualFilter
            or DecisionTraceMechanism.AuthorizationHook);

    /// <summary>Source ids are only for administrators and auditors.</summary>
    public static DecisionTraceEntry ForAudience(DecisionTraceEntry entry, DecisionTraceAudience audience) =>
        audience == DecisionTraceAudience.Administrator || entry.SourceId is null ? entry : entry with { SourceId = null };
}
