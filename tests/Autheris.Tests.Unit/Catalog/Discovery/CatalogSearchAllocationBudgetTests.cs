namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CatalogSearchAllocationCollection
{
    public const string Name = "CatalogSearchAllocation";
}

/// <summary>
/// Issue #1795: a catalog search on a 5,000-table catalog (40 columns per table with descriptions, 4,040 tables sharing a long source
/// description) must allocate a bounded amount, not the 0.8-1.3 GB it allocated while every candidate's whole table and column text was joined
/// and tokenized again on every request. Measured process-wide in a collection that runs alone.
/// </summary>
[Collection(CatalogSearchAllocationCollection.Name)]
public sealed class CatalogSearchAllocationBudgetTests
{
    // About 9-21 MiB per search remain here (issue #1802: compact BM25 index and allocation-free relevant-column matching; 50-120 MiB
    // before, mostly the per-hit work of the search engine for 4,000+ hits). Joining and tokenizing the candidates' text per request
    // allocated 750-1,300 MiB on the same shape (#1795).
    private const long MaxBytesPerSearch = 32L * 1024 * 1024;

    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Lazy<Task<CatalogSearchScale4500Tests.ScaleHarness>> Harness = new(
        () => CatalogSearchScale4500Tests.ScaleHarness.CreateAsync(tableCount: 5000, sharedSourceCount: 4040, directMatchCount: 6, describedColumns: 38));

    [Theory]
    [InlineData("tdsls400", null, 6)]
    [InlineData("ttdsls400", "relevance", 6)]
    [InlineData("company_shared_narrative", "relevance", 4040)]
    [InlineData("company_shared_narrative", null, 4040)]
    [InlineData("lieferbedingung", "relevance", 21)]
    public async Task A_search_on_a_5000_table_catalog_allocates_a_bounded_amount_not_gigabytes(string q, string? sort, int expectedTotal)
    {
        var harness = await Harness.Value;
        var query = new ExternalCatalogListQuery(Q: q, PageSize: 50, Sort: sort);
        var warmup = await harness.Reader.ListObjectsAsync(Caller(), Tenant, query);
        warmup.IsSuccess.ShouldBeTrue();

        var before = GC.GetTotalAllocatedBytes(precise: true);
        var result = await harness.Reader.ListObjectsAsync(Caller(), Tenant, query);
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        result.IsSuccess.ShouldBeTrue();
        result.Value!.TotalCount.ShouldBe(expectedTotal);
        allocated.ShouldBeLessThan(MaxBytesPerSearch, $"q={q} sort={sort} allocated {allocated / 1048576.0:F1} MiB");
    }

    private static ClaimsPrincipal Caller() => CatalogSearchScale4500Tests.BuildCallerPrincipal();
}
