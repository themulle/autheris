namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>#1940: in-memory governance services for the Git sync governance tests.</summary>
public sealed partial class HttpApiSyncGovernanceTests
{
    private sealed class Tables : ITableMetadataRepository
    {
        public Dictionary<TableIdentifier, TableMetadata> Items { get; } = new();

        /// <summary>Once set, every read fails like a dropped database connection.</summary>
        public bool FailReads { get; set; }

        /// <summary>Turns <see cref="FailReads"/> on with the first write.</summary>
        public bool FailReadsAfterUpsert { get; set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            FailReads ? throw new InvalidOperationException("connection lost") : Task.FromResult(Items.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            FailReads ? throw new InvalidOperationException("connection lost") : Task.FromResult<IReadOnlyList<TableMetadata>>(Items.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            // Like the store: a new table gets an id (columns carry theirs).
            var tableId = metadata.Table.Id != Guid.Empty ? metadata.Table.Id : Guid.NewGuid();

            var stored = metadata with { Table = metadata.Table with { Id = tableId } };
            Items[metadata.Identifier] = stored;
            if (FailReadsAfterUpsert) FailReads = true;
            return Task.FromResult(stored);
        }

        /// <summary>Like the store, a table that still carries protections or grants is kept.</summary>
        public bool RefuseDeletes { get; set; }

        public Task<bool> DeleteTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(!RefuseDeletes && Items.Remove(table));

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);

        public Task FlushCatalogVersionAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class Domains : IGovernanceDomainRepository
    {
        public List<GovernanceDomain> Containers { get; } = [];
        public Dictionary<Guid, ObjectProtection> TableProtection { get; } = new();
        public Dictionary<Guid, Dictionary<string, ObjectProtection>> ColumnProtection { get; } = new();
        public Dictionary<Guid, ContainerDefaults> Assignment { get; } = new();

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(Containers.Skip(offset).Take(limit).ToList());

        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(Containers.FirstOrDefault(d => d.Id == domainId));

        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default) => throw new NotSupportedException();

        public Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((
                TableProtection.GetValueOrDefault(tableId),
                ColumnProtection.TryGetValue(tableId, out var columns) ? columns : new Dictionary<string, ObjectProtection>(StringComparer.OrdinalIgnoreCase)));

        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult(Assignment.TryGetValue(tableId, out var container) ? container : ContainerDefaults.Unassigned);
    }

    private sealed class ProtectionWriter : IIngestionColumnWriter
    {
        public List<(string Dataset, ProtectionClass? Class)> TableWrites { get; } = [];
        public List<(Guid Column, ProtectionEdit? Edit)> ColumnWrites { get; } = [];

        public bool CanWriteColumns => true;

        public bool CanWriteTableProtection => true;

        /// <summary>Answers a table class write as kept by a Data Governance decision.</summary>
        public bool SkipTableClass { get; set; }

        public Task<DomainServiceResult<ProtectionWriteOutcome>> SetTableProtectionAsync(
            string systemActor, string datasetId, ProtectionClass? requestedClass, string? requestedMaskCategory, bool dryRun, CancellationToken ct)
        {
            TableWrites.Add((datasetId, requestedClass));
            var effective = new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.Empty), null, requestedClass ?? ProtectionClass.Confidential, requestedClass ?? ProtectionClass.Confidential,
                null, new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest);
            return Task.FromResult(new DomainServiceResult<ProtectionWriteOutcome>(DomainServiceStatus.Ok, new ProtectionWriteOutcome(datasetId, Guid.Empty, null, effective, Outcome: SkipTableClass ? ColumnWriteOutcome.SkippedByPrecedence : ColumnWriteOutcome.Applied)));
        }

        public Task<IngestionColumnWriteResult> ApplyAsync(
            string systemActor, Guid columnId, ColumnClassificationEdit edit, bool dryRun, string sourceLabel, string targetName, List<string> warnings, CancellationToken ct)
        {
            ColumnWrites.Add((columnId, edit.Protection));
            return Task.FromResult(new IngestionColumnWriteResult(ColumnWriteOutcome.Applied));
        }
    }

    private sealed class ConsentPlanner(Tables tables) : IDeclarativeManifestPlanner
    {
        public List<DeclarativeConsentManifest> Applied { get; } = [];
        public Exception? FailOnApply { get; set; }
        public Exception? FailOnValidate { get; set; }

        public Task<DeclarativeManifestPlan> ValidateAndDiffAsync(
            ClaimsPrincipal caller, DeclarativeConsentManifest manifest, SecurityPrincipalContext? callerContext = null, DeclarativePruneMode pruneMode = DeclarativePruneMode.False, CancellationToken ct = default)
        {
            if (FailOnValidate is { } failure)
            {
                throw failure;
            }

            var diff = manifest.Policies.Select(p =>
            {
                var exists = tables.Items.ContainsKey(new TableIdentifier(p.Domain, p.Schema, p.TableName));
                return new DeclarativeDiffEntry(exists ? DeclarativeDiffAction.Add : DeclarativeDiffAction.Skipped, p.GranteeType, p.GranteeRef, $"{p.Domain}.{p.Schema}.{p.TableName}", p.Effect, p.ValidUntil, p.Description);
            }).ToList();
            var preview = new DeclarativeApplyResult(diff.Count, 0, 0, 0, true, []);
            return Task.FromResult(new DeclarativeManifestPlan(manifest, pruneMode, callerContext, callerContext!.UserSid, "state", preview, diff));
        }

        public Task<DeclarativeManifestPlan> ValidateProposalAsync(
            ClaimsPrincipal submitter, DeclarativeConsentManifest manifest, SecurityPrincipalContext? callerContext = null, DeclarativePruneMode pruneMode = DeclarativePruneMode.False, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<DeclarativeApplyResult> ApplyAsync(DeclarativeManifestPlan plan, ClaimsPrincipal caller, CancellationToken ct = default)
        {
            if (FailOnApply is { } failure)
            {
                throw failure;
            }

            Applied.Add(plan.Manifest);
            var ids = plan.Diff.Select(static _ => Guid.NewGuid()).ToList();
            Created.AddRange(ids);
            return Task.FromResult(new DeclarativeApplyResult(plan.Diff.Count, plan.Diff.Count, 0, 0, false, []) { CreatedConsentIds = ids });
        }

        public List<Guid> Created { get; } = [];
        public List<Guid> Revoked { get; } = [];

        public Task<int> UndoAsync(DeclarativeApplyResult applied, ClaimsPrincipal caller, CancellationToken ct = default)
        {
            Revoked.AddRange(applied.CreatedConsentIds ?? []);
            return Task.FromResult(0);
        }
    }

    private sealed class OwnerAssigner : IHttpApiSyncOwnerAssigner
    {
        public List<(Guid Domain, string Dataset)> Assigned { get; } = [];

        public Task<bool> AssignAsync(SecurityPrincipalContext caller, Guid domainId, string datasetId, CancellationToken ct)
        {
            Assigned.Add((domainId, datasetId));
            return Task.FromResult(true);
        }
    }

    private sealed class Audit : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Add(entry);

        /// <summary>Makes the governance audit entry of the apply fail, after the owner assignment and the consents were written.</summary>
        public bool FailGovernanceApplied { get; set; }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            FailGovernanceApplied && entry.EventType == AuditEventTypes.HttpApiSyncGovernanceApplied
                ? throw new InvalidOperationException("audit unavailable")
                : Add(entry);

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Add(entry);

        private Task Add(AuditLogEntry entry)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    /// <summary>The effective protection from the in-memory store, resolved like the production snapshot provider.</summary>
    private sealed class Protection(Tables tables, Domains domains) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default)
        {
            var meta = tables.Items[table];
            var id = meta.Table.Id;
            return ValueTask.FromResult(Autheris.Application.Governance.Protection.EffectiveProtectionResolver.Resolve(
                domains.Assignment.TryGetValue(id, out var container) ? container : ContainerDefaults.Unassigned,
                domains.TableProtection.GetValueOrDefault(id),
                domains.ColumnProtection.TryGetValue(id, out var columns) ? columns : null,
                meta.Columns.Select(static c => c.ColumnName).ToList()));
        }
    }

    private static IGovernanceCapabilities Capabilities()
    {
        var capabilities = NSubstitute.Substitute.For<IGovernanceCapabilities>();
        NSubstitute.SubstituteExtensions.Returns(
            capabilities.IsGovernance(NSubstitute.Arg.Any<ClaimsPrincipal?>()),
            call => call.ArgAt<ClaimsPrincipal?>(0)?.IsInRole("GovernanceAdmin") == true);
        return capabilities;
    }
}
