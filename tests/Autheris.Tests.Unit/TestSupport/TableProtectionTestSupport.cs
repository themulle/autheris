namespace Autheris.Tests.Unit.TestSupport;

using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Builds the writer a test acts as when it changes table protection.</summary>
internal static class TableCallers
{
    /// <summary>A manual writer of the principal's tenant (the route's caller).</summary>
    public static ColumnClassificationCaller Manual(SecurityPrincipalContext principal) =>
        ColumnClassificationCaller.Manual(principal, ClassificationAdminScope.Tenant);

    /// <summary>The dbt ingestion writer.</summary>
    public static ColumnClassificationCaller Dbt(Autheris.Domain.Common.TenantId tenant) =>
        ColumnClassificationCaller.Ingestion("system:dbt-sync", tenant);
}

/// <summary>The governance domain service dbt tests hand to the ingestion service, over a legacy in-memory repository.</summary>
internal static class TableProtectionServices
{
    public static Autheris.Application.Governance.Domains.GovernanceDomainService For(
        IGovernanceDomainRepository repository, ITableMetadataRepository tables, TimeProvider time, IColumnClassificationStore? store = null) =>
        new(
            repository,
            tables,
            Autheris.Tests.Unit.Security.NullFake.Create<IConsentRepository>(),
            new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(),
            Autheris.Tests.Unit.Security.NullFake.Create<IGovernanceCapabilities>(),
            timeProvider: time,
            columnStore: store ?? new LegacyRepositoryTableStore(repository));
}

/// <summary>
/// Table protection store for tests that only observe the repository: it forwards every table write to the legacy repository method and
/// reports it as applied. It models no precedence; precedence is covered by the store and contract tests.
/// </summary>
internal sealed class LegacyRepositoryTableStore(IGovernanceDomainRepository repository) : IColumnClassificationStore
{
    public Task<ColumnClassificationWriteResult> ApplyAsync(ColumnClassificationWrite write, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public async Task<TableProtectionWriteResult> ApplyTableProtectionAsync(TableProtectionWrite write, CancellationToken ct = default)
    {
        var (_, columns) = await repository.GetProtectionAsync(write.Tenant, write.TableId, ct).ConfigureAwait(false);
        var redundant = (columns ?? new Dictionary<string, ObjectProtection>())
            .Where(c => c.Value.Class is { } cls && cls <= write.DeclaredClass)
            .Select(static c => c.Key)
            .Order(StringComparer.Ordinal)
            .ToList();
        if (!write.DryRun)
        {
            await repository.SetTableProtectionAsync(write.Tenant, write.TableId, write.Protection, redundant, new Sid(write.Actor), ct).ConfigureAwait(false);
        }

        return new TableProtectionWriteResult(ColumnWriteOutcome.Applied, null, null, redundant, []);
    }
}
