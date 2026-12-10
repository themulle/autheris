namespace Autheris.Tests.Unit.Persistence;

using System.Data;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

/// <summary>Issue #1787: a catalog natural-key lookup never picks an arbitrary row when the key matches more than once.</summary>
public sealed class CatalogNaturalKeyLookupTests
{
    private static DataTableReader Rows(params string[] ids)
    {
        var table = new DataTable();
        table.Columns.Add("id", typeof(string));
        foreach (var id in ids)
        {
            table.Rows.Add(id);
        }

        return table.CreateDataReader();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SecondMatch_FailsClosed()
    {
        using var reader = Rows("a", "b");

        await Should.ThrowAsync<CatalogIdentityConflictException>(() => CatalogNaturalKeyLookup.ReadSingleValueAsync(reader, CancellationToken.None));
    }

    [Fact]
    public async Task SingleMatch_ReturnsValue_AndNoMatch_ReturnsNull()
    {
        using (var one = Rows("a"))
        {
            (await CatalogNaturalKeyLookup.ReadSingleValueAsync(one, CancellationToken.None)).ShouldBe("a");
        }

        using var none = Rows();
        (await CatalogNaturalKeyLookup.ReadSingleValueAsync(none, CancellationToken.None)).ShouldBeNull();
    }
}
