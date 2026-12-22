namespace Autheris.Tests.Unit.Federation;

using System.Linq;
using Autheris.Application.Sql.Federation.KeySet;
using Shouldly;
using Xunit;

/// <summary>Keys that a case- or trailing-space-insensitive source treats as equal are read in one batch, so no row is returned once per spelling.</summary>
[Trait("Category", "Security")]
public sealed class KeyBatcherTolerantKeyTests
{
    [Fact]
    public void TolerantEqualKeys_ShareABatch()
    {
        object[] keys = ["a", "b", "c", "A", "d", "a "];

        var batches = KeyBatcher.CreateBatches(keys, batchSize: 2);

        batches.Single(b => b.Contains("a")).ShouldBe(["a", "A", "a "], ignoreOrder: true);
        batches.SelectMany(b => b).Count().ShouldBe(keys.Length);
        batches.SelectMany(b => b).Distinct().Count().ShouldBe(keys.Length);
    }

    [Fact]
    public void KeysWithoutCollisions_KeepThePlainSplit()
    {
        object[] keys = ["a", "b", "c", "d", "e"];

        var batches = KeyBatcher.CreateBatches(keys, batchSize: 2);

        batches.Select(b => b.Count).ShouldBe([2, 2, 1]);
        batches.SelectMany(b => b).ShouldBe(keys);
    }

    [Fact]
    public void GroupLargerThanTheBatchSize_IsReportedAsOversized()
    {
        object[] keys = ["a", "A", "x"];

        var batches = KeyBatcher.CreateBatches(keys, batchSize: 1);

        KeyBatcher.ExceedsBatchSize(batches, 1).ShouldBeTrue();
    }

    [Fact]
    public void NonTextKeys_AreNeverGrouped()
    {
        object[] keys = [1, 2, 3];

        KeyBatcher.CreateBatches(keys, batchSize: 2).Select(b => b.Count).ShouldBe([2, 1]);
    }
}
