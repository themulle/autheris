namespace Autheris.Modules.OpenMetadata.Tests;

using Autheris.Application.Catalog.OpenMetadata;
using Shouldly;
using Xunit;

/// <summary>
/// SR-L-23: the sanitised OpenMetadata sync warnings contain stable codes and counts only.
/// </summary>
[Trait("Category", "Security")]
public sealed class OpenMetadataSyncResultSecurityTests
{
    [Fact]
    public void SanitizedWarnings_AreCodesWithCounts_WithoutTableNamesOrExceptionText()
    {
        var result = new OpenMetadataSyncResult(0, 0, 0, [], [
            "Failed to map or upsert table svc_b.db.dbo.secret: connection string Server=x;Password=y",
            "Failed to map or upsert table svc_b.db.dbo.other: boom",
            "Failed to map or upsert table svc_b.db.dbo.third: boom",
            "Skipped OpenMetadata table svc_c.db.dbo.t: service is outside ServiceFilter."
        ], false);

        result.SanitizedWarnings.ShouldBe(["OM_TABLE_MAP_FAILED: 3", "OM_TABLE_SKIPPED: 1"]);
        string.Join(' ', result.SanitizedWarnings).ShouldNotContain("secret");
        string.Join(' ', result.SanitizedWarnings).ShouldNotContain("Password");
    }
}
