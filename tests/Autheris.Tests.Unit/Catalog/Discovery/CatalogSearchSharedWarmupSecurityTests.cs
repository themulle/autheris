namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1803: a search verifies its candidates on a compact per-caller search view; the search index, the field token cache and the
/// sanitized source texts are shared by every caller. What one caller's search warms must never change what another caller finds: the
/// matches, their order and the totals of a caller with denied columns, withheld column texts and an ungranted table are the same whether
/// the shared structures are cold or were warmed by a caller who sees everything, and the other way round.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogSearchSharedWarmupSecurityTests
{
    private const string DeniedMarker = "zebracornmarker";
    private const string WithheldMarker = "hiddenmaskmarker";
    private const string VisibleTerm = "pineapplezone";
    private const string DeniedColumn = "diagnosis_code";

    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Sid FullSid = new("S-1-5-21-1803-FULL");
    private static readonly Sid RestrictedSid = new("S-1-5-21-1803-RESTRICTED");

    public static TheoryData<string, bool> Queries()
    {
        var data = new TheoryData<string, bool>();
        foreach (var q in new[] { DeniedMarker, WithheldMarker, DeniedColumn, VisibleTerm, $"{VisibleTerm} {DeniedMarker}", "records" })
        {
            data.Add(q, false);
            data.Add(q, true);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Queries))]
    public async Task A_search_warmed_by_a_caller_who_sees_everything_returns_the_restricted_callers_cold_results(string q, bool relevance)
    {
        var cold = await SearchAsync(await Harness.CreateAsync(), RestrictedSid, q, relevance);

        var warmed = await Harness.CreateAsync();
        await SearchAsync(warmed, FullSid, q, relevance);
        await SearchAsync(warmed, FullSid, q, !relevance);
        var afterWarmUp = await SearchAsync(warmed, RestrictedSid, q, relevance);

        afterWarmUp.ShouldBe(cold);
    }

    [Theory]
    [MemberData(nameof(Queries))]
    public async Task A_search_warmed_by_a_restricted_caller_returns_the_full_callers_cold_results(string q, bool relevance)
    {
        var cold = await SearchAsync(await Harness.CreateAsync(), FullSid, q, relevance);

        var warmed = await Harness.CreateAsync();
        await SearchAsync(warmed, RestrictedSid, q, relevance);
        await SearchAsync(warmed, RestrictedSid, q, !relevance);
        var afterWarmUp = await SearchAsync(warmed, FullSid, q, relevance);

        afterWarmUp.ShouldBe(cold);
    }

    [Theory]
    [InlineData(DeniedMarker, false)]
    [InlineData(DeniedMarker, true)]
    [InlineData(WithheldMarker, false)]
    [InlineData(WithheldMarker, true)]
    [InlineData(DeniedColumn, true)]
    public async Task After_a_full_callers_search_the_restricted_caller_still_finds_only_what_it_can_see(string q, bool relevance)
    {
        var harness = await Harness.CreateAsync();
        var full = await SearchAsync(harness, FullSid, q, relevance);

        var restricted = await SearchAsync(harness, RestrictedSid, q, relevance);

        full.ShouldContain(r => r.StartsWith("crm.dbo.patients|", StringComparison.Ordinal));
        restricted.ShouldNotContain(r => r.StartsWith("crm.dbo.patients|", StringComparison.Ordinal));
        restricted.ShouldNotContain(r => r.StartsWith("crm.dbo.patients_shadow|", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_restricted_table_found_through_its_visible_text_lists_only_its_visible_columns_after_a_warm_up()
    {
        var harness = await Harness.CreateAsync();
        await SearchAsync(harness, FullSid, $"{VisibleTerm} {DeniedMarker}", relevance: true);

        var restricted = await SearchAsync(harness, RestrictedSid, $"{VisibleTerm} {DeniedMarker}", relevance: true);

        restricted.ShouldContain("crm.dbo.patients|id,region,notes");
        restricted.ShouldNotContain(r => r.StartsWith("crm.dbo.patients_shadow|", StringComparison.Ordinal));
        restricted.ShouldNotContain(r => r.Contains(DeniedColumn, StringComparison.Ordinal));
    }

    // The keyset listing (REST, MCP search_catalog) and the search surface, as one comparable trace: listed tables in order, their
    // visible columns, and the total.
    private static async Task<List<string>> SearchAsync(Harness harness, Sid sid, string q, bool relevance)
    {
        var caller = DiscoveryTestBuilder.Caller(DiscoveryTestBuilder.User(sid.Value, Tenant.Value), Tenant);
        var page = await harness.NewDiscovery().ListKeysetAsync(
            new DiscoveryKeysetQuery(Search: q, First: 50, CountTotal: true, OrderByRelevance: relevance), caller);
        var hits = await harness.NewDiscovery().SearchAsync(
            q, new DiscoverySearchOptions(null, 50, null, null, DiscoverySurface.Search), caller);

        var trace = new List<string>();
        foreach (var item in page.Items)
        {
            trace.Add($"{item.Table.Identifier}|{string.Join(',', DiscoveryColumnVisibility.VisibleColumns(item.Object).Select(static c => c.Name))}");
        }

        foreach (var hit in hits)
        {
            trace.Add($"search:{hit.Domain}.{hit.Schema}.{hit.Name}");
        }

        trace.Add($"total={page.TotalCount}");
        return trace;
    }

    private sealed class Harness
    {
        private readonly FakeDiscoveryTableRepository _tables;
        private readonly CatalogSearchEngine _engine;

        private Harness(FakeDiscoveryTableRepository tables, CatalogSearchEngine engine)
        {
            _tables = tables;
            _engine = engine;
        }

        public static async Task<Harness> CreateAsync()
        {
            var repo = new FakeDiscoveryTableRepository();
            repo.Tables.AddRange(
            [
                Table("patients", $"Sales area {VisibleTerm} of the record."),
                Table("patients_shadow", $"Sales area {VisibleTerm} of the shadow record."),
                Table("visits", "Visit region."),
                Table("registry", "Region of the registry.", description: $"Public registry, see {DeniedMarker}")
            ]);
            var engine = new CatalogSearchEngine(
                new CatalogSearchScale4500Tests.NoopEmbeddingGenerator(),
                Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
                NullLogger<CatalogSearchEngine>.Instance,
                new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero)));
            await engine.RebuildIndexAsync(repo.Tables);
            return new Harness(repo, engine);
        }

        // One discovery service per request (scoped, as in the host); the search engine and the static text caches are shared.
        public DiscoveryService NewDiscovery() => new(
            _tables,
            new FakeAccessDecisionPoint(Decide),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions()),
            searchEngine: _engine);

        private static TableAccessDecision Decide(Autheris.Application.Policy.Pdp.AccessRequest request)
        {
            var table = request.Object;
            if (request.Subject.UserSid == FullSid)
            {
                return TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            }

            if (table.Identifier.TableName == "patients_shadow")
            {
                return TableAccessDecision.Denied(table.Identifier, "no grant");
            }

            var levels = table.Columns.ToDictionary(
                static c => c.ColumnName,
                static c => c.ColumnName switch
                {
                    DeniedColumn => ColumnAccessLevel.Deny,
                    "notes" => ColumnAccessLevel.Mask,
                    _ => ColumnAccessLevel.Clear
                },
                StringComparer.OrdinalIgnoreCase);
            return TableAccessDecision.Allowed(table.Identifier, levels) with
            {
                HiddenCatalogTextColumns = new HashSet<string>(["notes"], StringComparer.OrdinalIgnoreCase)
            };
        }

        private static TableMetadata Table(string name, string regionDescription, string description = "Directory of records") => new()
        {
            Identifier = new TableIdentifier("crm", "dbo", name),
            OwnerTenantId = Tenant.Value,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "crm",
                SchemaName = "dbo",
                TableName = name,
                DisplayName = name,
                Description = description,
                IsActive = true
            },
            Columns =
            [
                Column("id", "Surrogate row key."),
                Column("region", regionDescription),
                Column("notes", $"Free form remarks {WithheldMarker}."),
                Column(DeniedColumn, $"Internal classification {DeniedMarker} assigned by the clinic.")
            ]
        };

        private static TableColumn Column(string name, string description) => new()
        {
            Id = Guid.NewGuid(),
            ColumnName = name,
            DataType = "varchar",
            DisplayName = name,
            Description = description
        };
    }
}
