namespace Autheris.Tests.Unit.Governance.Contracts;

using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;

internal static class ContractTestSupport
{
    public static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    public static StoredAssertion Assertion(string id, AssertionSeverity severity = AssertionSeverity.Critical, string? rule = null, AssertionState state = AssertionState.Unknown, DateTimeOffset? at = null, DateTimeOffset? expires = null) =>
        new(id, AssertionType.Freshness, "created_at", rule ?? "{\"threshold\":\"24h\"}", severity, state, state == AssertionState.Fail ? "STALE" : null, at, expires);

    public static StoredContract Contract(
        string table = "orders",
        ContractEnforcement enforcement = ContractEnforcement.Block,
        DataContractStatus status = DataContractStatus.Active,
        int? maxAgeMinutes = null,
        params StoredAssertion[] assertions) =>
        new(
            "contract-" + table,
            $"acme.sales.{table}".ToLowerInvariant(),
            "acme",
            "sales",
            table,
            "1.0.0",
            status,
            enforcement,
            assertions.Length == 0 ? [Assertion("fresh")] : assertions,
            "S-1-5-21-ADMIN",
            T0,
            T0,
            ResultMaxAgeMinutes: maxAgeMinutes,
            ContentHash: new string('a', 64));
}
