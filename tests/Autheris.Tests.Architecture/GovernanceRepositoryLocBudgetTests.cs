namespace Autheris.Tests.Architecture;

using System;
using System.IO;
using System.Linq;
using Shouldly;
using Xunit;

public sealed class GovernanceRepositoryLocBudgetTests
{
    // Post-consolidation budget ceiling with appropriate headroom (parent guidance WP-SIMPL-20d).
    // Original AD-1 target was 7,000 lines; Wave 4-7 unified governance store extensions
    // (WP-SIMPL-41/42/45/47/48/52) temporarily raised the total and WP-SIMPL-52 PR 6 will ratchet it back down when legacy tables/repos are dropped.
    // #1009 W3 permission request engine persistence on top of the #1043 consent batch reads (+49 LOC over 15,818).
    // #1009 W8-02 scoped audit read with owner scoping and bound cursors in AuditSqlCore (+18 LOC).
    // #1009 W7-03 deprovisioning revokes all grant kinds; kind-complete read + tenant-scoped by-id revoke, including the
    // GovernanceRepository.ConsentSystemRevocation partial (+149 LOC).
    // #1009 4A structural (overlay-free) catalog batch read for container ownership, so a catalog page does not read the dataset
    // catalog overlay once per table (+10 LOC).
    // #1856 extracted the document, doc link, usage and trusted document facades and the discovery artifact members into standalone
    // stores over IGovernanceDbSession and replaced the unused IGovernanceSqlDialect.Upsert by UpsertBound (-374 LOC against main).
    // #1856 WP4 extracted functional rights, consumer aggregation, CDC watermarks, caller attributes and virtual filters into
    // standalone stores over IGovernanceDbSession (with WriteWithAuditAsync moved onto IGovernanceDbSession).
    // #1856 WP4 also extracted semantic manifests into GovernanceSemanticManifestStore.
    // #1856 WP4 Batch 2 extracted data products and identity store into standalone stores over IGovernanceDbSession.
    // #1856 WP3 extracted audit pipeline configuration; WP4 Batch 3 extracted CloudEvent subscriptions, retention and webhook outbox into standalone stores over IGovernanceDbSession.
    // #1856 WP4 Batch 4 extracted access profiles, golden queries, webhook secret rewrap and authz migration report into standalone stores over IGovernanceDbSession.
    // #1856 WP4 Batch 5 decoupled the 4 catalog helpers, un-nested GrantRecordStore, decoupled GovernanceDomainIdentity, and extracted CDC stream & key stores over IGovernanceDbSession.
    // #1856 WP4 Batch 6 migrated migration runners and UcProvisioningStore to IGovernanceDbSession (concrete Infra params = 0), moved WriteWithAuditAndConsentEventsAsync off GovernanceRepository, and extracted GovernanceProfileAssignmentStore and GovernanceCatalogChangeStore.
    // #1856 WP4 Batch 7 extracted GovernanceAuditPurgeKeyProvider, GovernanceConsentWorkflowConfigRepository, and GovernanceConsentWorkflowAdminRepository over IGovernanceDbSession (and folded the 4 IAuditLogRepository purge methods into GovernanceRepository.Audit.cs).
    // #1856 WP4 Batch 8 extracted GovernanceConsentEventOutbox, GovernanceTableRelationRepository, and GovernanceAuditChainExportSource over IGovernanceDbSession (and removed ITableRelationRepository from IGovernanceRepository).
    // #1856 WP4 Batch 9 extracted GovernanceClassificationRepository, GovernanceGrantExpiryStore, and GovernanceColumnCatalogVersionWriter over IGovernanceDbSession.
    public const int MaxAllowedLoc = 9_480;

    [Fact]
    [Trait("Category", "Architecture")]
    public void Ad1_metric_is_a_shrink_only_ratchet()
    {
        var srcDir = Path.Combine(RepositoryScan.RepoRoot, "src");
        var patterns = new[] { "*GovernanceRepository*.cs", "*SqlCore.cs", "*GovernanceDialect.cs" };

        var files = patterns
            .SelectMany(pattern => Directory.GetFiles(srcDir, pattern, SearchOption.AllDirectories))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var totalLines = files.Sum(file => File.ReadAllLines(file).Length);

        totalLines.ShouldBeLessThanOrEqualTo(
            MaxAllowedLoc,
            $"AD-1 governance repository consolidation metric: expected <= {MaxAllowedLoc} LOC across unified partials and cores, but found {totalLines} LOC across {files.Count} files.");
    }

    [Fact]
    [Trait("Category", "Architecture")]
    public void Only_AuditSqlCore_keeps_the_SqlCore_suffix()
    {
        var allowed = new[] { "AuditSqlCore.cs" };
        var actual = Directory.GetFiles(Path.Combine(RepositoryScan.RepoRoot, "src"), "*SqlCore.cs", SearchOption.AllDirectories)
            .Select(Path.GetFileName)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();

        actual.Where(n => !allowed.Contains(n)).ShouldBeEmpty("No new *SqlCore.cs files: SQL lives in GovernanceRepository partials.");
    }
}
