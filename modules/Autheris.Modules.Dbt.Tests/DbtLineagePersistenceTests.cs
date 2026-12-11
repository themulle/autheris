namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Lineage;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>dbt ingestion stores the lineage graph durably, so it survives a restart, and keeps the previous graph when the write fails.</summary>
public sealed class DbtLineagePersistenceTests
{
    private const string Manifest = """
    {
      "metadata": { "dbt_version": "1.8.0", "project_name": "corp" },
      "nodes": {
        "model.corp.stg_orders": {
          "name": "stg_orders", "database": "postgres", "schema": "raw",
          "config": { "materialized": "view" }, "tags": [], "meta": {}, "columns": {},
          "depends_on": { "nodes": [] }
        },
        "model.corp.fct_orders": {
          "name": "fct_orders", "database": "postgres", "schema": "analytics",
          "config": { "materialized": "table" }, "tags": [], "meta": {}, "columns": {},
          "depends_on": { "nodes": ["model.corp.stg_orders"] }
        }
      }
    }
    """;

    private static async Task<DbtSyncResult> IngestAsync(ILineageGraphStore store)
    {
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(), new InMemoryTableMetadataRepository(), store, NullLogger<DbtMetadataIngestionService>.Instance);
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(Manifest));
        return await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IngestedLineage_AfterRestart_IsRestoredWithUpstream()
    {
        var repository = new RecordingLineageRepository();

        (await IngestAsync(new LineageGraphStore(repository))).Success.ShouldBeTrue();

        // A new process restores the graph from the durable store before any new ingestion.
        var restarted = new LineageGraphStore(repository);
        (await restarted.RestoreAsync()).ShouldBeTrue();

        restarted.GetUpstreamNodeIds("postgres.analytics.fct_orders").ShouldBe(["postgres.raw.stg_orders"]);
        restarted.GetNode("postgres.raw.stg_orders")!.DownstreamNodeIds.ShouldBe(["postgres.analytics.fct_orders"]);
    }

    [Fact]
    public async Task FailedLineageWrite_KeepsThePreviousGraph_AndWarns()
    {
        var repository = new RecordingLineageRepository { FailWrites = true };
        var store = new LineageGraphStore(repository);

        var result = await IngestAsync(store);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldContain(w => w.Contains("Lineage could not be stored", StringComparison.Ordinal));
        store.Count.ShouldBe(0);
    }

    private sealed class RecordingLineageRepository : ILineageGraphRepository
    {
        private readonly Dictionary<string, IReadOnlyCollection<LineageNode>> _graphs = new(StringComparer.Ordinal);

        private long _version;

        public bool FailWrites { get; init; }

        public Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<LineageNode>>(_graphs.Values.SelectMany(g => g).ToList());

        public Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
        {
            if (FailWrites)
            {
                throw new InvalidOperationException("governance database unavailable");
            }

            _graphs[tenantId ?? string.Empty] = nodes.ToList();
            _version++;
            return Task.CompletedTask;
        }

        public Task<long> GetGraphVersionAsync(CancellationToken ct = default) => Task.FromResult(_version);
    }
}
