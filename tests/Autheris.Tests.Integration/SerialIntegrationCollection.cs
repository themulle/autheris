namespace Autheris.Tests.Integration;

using Xunit;

/// <summary>
/// Isolated lane (issue #1695): runs alone after the parallel phase. Use it for classes that mutate process-wide state
/// (environment variables, listeners, ambient statics, global limits) or depend on wall-clock budgets.
/// Lanes: classes without [Collection] share the serial default collection; allow-listed collections and
/// <c>[Collection("Parallel.ClassName")]</c> classes run in parallel; this collection and every
/// <c>DisableParallelization = true</c> collection run alone.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SerialIntegrationCollection
{
    public const string Name = "SerialIntegration";
}
