using Xunit;

// Issue #1695: classes without [Collection] share ONE serial default collection (fail-safe for new classes);
// only allow-listed collections and "Parallel.<Class>" opt-ins run alongside it. See the architecture ratchet
// IntegrationTestParallelismArchitectureTests and tests/Autheris.Tests.Architecture/Baselines/integration-parallel-allowlist.txt.
[assembly: CollectionBehavior(CollectionBehavior.CollectionPerAssembly, DisableTestParallelization = false, MaxParallelThreads = 4)]
