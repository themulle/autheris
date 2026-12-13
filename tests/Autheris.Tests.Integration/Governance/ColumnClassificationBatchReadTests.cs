namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1043: the set-based column classification and mask override reads return, per column, exactly the rows and order of the
/// per-column reads they replace (global scope, and global plus the local scope), so the sensitivity lookup and the classification
/// resolver keep their decisions.
/// </summary>
[Trait("Category", "Security")]
public sealed class ColumnClassificationBatchReadTests : IClassFixture<ColumnClassificationBatchReadTests.HostFixture>
{
    private readonly HostFixture _fixture;

    public ColumnClassificationBatchReadTests(HostFixture fixture) => _fixture = fixture;

    [Theory]
    [InlineData(null)]
    [InlineData(ClassificationScopes.Global)]
    [InlineData(ClassificationScopes.Local)]
    public async Task BatchReads_EqualThePerColumnReads(string? scope)
    {
        var (repo, columnIds) = await _fixture.SeedAsync();

        var classifications = await repo.GetColumnClassificationsBatchAsync(columnIds, scope);
        var overrides = await repo.GetColumnMaskOverridesBatchAsync(columnIds, scope);

        foreach (var id in columnIds)
        {
            var single = await repo.GetColumnClassificationsAsync(id, scope);
            var batch = classifications.TryGetValue(id, out var c) ? c : [];
            batch.Select(Key).ShouldBe(single.Select(Key), $"classifications of column {id} (scope {scope ?? "*"})");

            var singleOverrides = await repo.GetColumnMaskOverridesAsync(id, scope);
            var batchOverrides = overrides.TryGetValue(id, out var o) ? o : [];
            batchOverrides.Select(Key).ShouldBe(singleOverrides.Select(Key), $"overrides of column {id} (scope {scope ?? "*"})");
        }

        // The seed has global and local rows: a global read never returns local rows, a local read returns both.
        var allowed = ClassificationScopes.IsLocal(scope) ? new[] { ClassificationScopes.Global, ClassificationScopes.Local } : new[] { ClassificationScopes.Global };
        classifications.Values.SelectMany(static l => l).ShouldAllBe(r => allowed.Contains(r.Scope));
        overrides.Values.SelectMany(static l => l).ShouldAllBe(r => allowed.Contains(r.Scope));
        classifications.Values.SelectMany(static l => l).Any(static r => r.Scope == ClassificationScopes.Local).ShouldBe(ClassificationScopes.IsLocal(scope));
        overrides.Values.SelectMany(static l => l).Any(static r => r.Scope == ClassificationScopes.Local).ShouldBe(ClassificationScopes.IsLocal(scope));
    }

    [Fact]
    public async Task BatchReads_OfNoColumns_AreEmpty()
    {
        var (repo, _) = await _fixture.SeedAsync();

        (await repo.GetColumnClassificationsBatchAsync([], ClassificationScopes.Local)).ShouldBeEmpty();
        (await repo.GetColumnMaskOverridesBatchAsync([], ClassificationScopes.Local)).ShouldBeEmpty();
    }

    private static string Key(ColumnClassification c) => $"{c.Scope}|{c.TableColumnId.ToLowerInvariant()}|{c.Code}|{c.Source}";

    private static string Key(ColumnMaskOverride o) => $"{o.Id}|{o.Scope}|{o.TableColumnId.ToLowerInvariant()}|{o.Code}|{o.MaskFunction}|{o.ParamsJson}|{o.KeyRef}";

    public sealed class HostFixture : IDisposable
    {
        private readonly System.Threading.SemaphoreSlim _lock = new(1, 1);
        private (IClassificationRepository Repo, IReadOnlyList<string> ColumnIds)? _seeded;

        public WebApplicationFactory<Program> Root { get; } = new();

        public WebApplicationFactory<Program> Factory { get; }

        public HostFixture()
        {
            Factory = Root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("ColumnClassificationBatchRead"));
            });
        }

        public async Task<(IClassificationRepository Repo, IReadOnlyList<string> ColumnIds)> SeedAsync()
        {
            await _lock.WaitAsync();
            try
            {
                if (_seeded is { } done)
                {
                    return done;
                }

                var services = Factory.Services;
                var governance = services.GetRequiredService<IGovernanceRepository>();
                var repo = services.GetRequiredService<IClassificationRepository>();
                var table = new TableIdentifier("dom_batch", "main", "people");
                var columns = Enumerable.Range(0, 6).Select(i => new TableColumn { Id = Guid.NewGuid(), ColumnName = $"c{i}", DataType = "text" }).ToList();
                await governance.UpsertTableMetadataAsync(new TableMetadata
                {
                    Table = new Table { Id = Guid.NewGuid(), DisplayName = table.TableName, TableName = table.TableName, SchemaName = table.Schema, SourceType = "PostgreSql", SourceName = table.Domain },
                    Identifier = table,
                    Columns = columns
                });

                var stored = await governance.GetTableMetadataAsync(table);
                var ids = stored!.Columns.Select(static c => c.Id.ToString()).ToList();
                var now = DateTimeOffset.UtcNow;

                var columnStore = services.GetRequiredService<Autheris.Application.Governance.Classification.IColumnClassificationStore>();
                async Task Classify(string columnId, string scope, string code) => await columnStore.ApplyAsync(
                    new Autheris.Application.Governance.Classification.ColumnClassificationWrite(
scope, columnId, ClassificationSource.Admin, "test", null, [code], [], null,
                        OwnSourceRemovalsOnly: false, DryRun: false, now));

                async Task Override(string columnId, string scope, string? code, MaskFunction function) => await repo.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
                {
                    Scope = scope, TableColumnId = columnId, Code = code, MaskFunction = function, ParamsJson = "{\"constant\":\"***\"}", UpdatedBy = "test", UpdatedAt = now
                });

                // c0: global PII + PUBLIC; c1, c2: local only; c3: global + local; c4, c5: none.
                await Classify(ids[0], ClassificationScopes.Global, ClassificationScopes.PiiCode);
                await Classify(ids[0], ClassificationScopes.Global, ClassificationScopes.PublicCode);
                await Classify(ids[1], ClassificationScopes.Local, ClassificationScopes.ConfidentialCode);
                await Classify(ids[2], ClassificationScopes.Local, ClassificationScopes.FinancialCode);
                await Classify(ids[3], ClassificationScopes.Global, ClassificationScopes.FinancialCode);
                await Classify(ids[3], ClassificationScopes.Local, ClassificationScopes.PiiCode);
                await Classify(ids[3], ClassificationScopes.Local, ClassificationScopes.CredentialsCode);

                await Override(ids[0], ClassificationScopes.Global, null, MaskFunction.TypeSafeRedact);
                await Override(ids[1], ClassificationScopes.Local, ClassificationScopes.ConfidentialCode, MaskFunction.Redact);
                await Override(ids[2], ClassificationScopes.Local, null, MaskFunction.Nullify);
                await Override(ids[3], ClassificationScopes.Global, ClassificationScopes.FinancialCode, MaskFunction.Nullify);
                await Override(ids[3], ClassificationScopes.Local, ClassificationScopes.PiiCode, MaskFunction.TypeSafeRedact);

                // Include an id twice and an id no row refers to.
                var requested = new List<string>(ids) { ids[0], Guid.NewGuid().ToString() };
                _seeded = (repo, requested);
                return _seeded.Value;
            }
            finally
            {
                _lock.Release();
            }
        }

        public void Dispose()
        {
            Factory.Dispose();
            Root.Dispose();
            _lock.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }
}
