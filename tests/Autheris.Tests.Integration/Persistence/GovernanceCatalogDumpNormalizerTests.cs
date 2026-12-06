namespace Autheris.Tests.Integration;

using Shouldly;
using Xunit;

/// <summary>Pure tests of the definition normaliser of <see cref="GovernanceCatalogDump"/> (no database container).</summary>
public sealed class GovernanceCatalogDumpNormalizerTests
{
    [Fact]
    public void NormalizeDefinition_IgnoresIndentationHeaderSpellingAndTrailingSemicolon()
    {
        var legacy = "CREATE OR ALTER TRIGGER dbo.trg ON dbo.T\r\n    INSTead OF UPDATE\r\n\r\n  AS\r\n      THROW   51000, 'append only', 1;\r\nEND";
        var folded = "CREATE TRIGGER dbo.trg ON dbo.T\nINSTead OF UPDATE\nAS\nTHROW 51000, 'append only', 1;\nEND;";

        GovernanceCatalogDump.NormalizeDefinition(legacy).ShouldBe(GovernanceCatalogDump.NormalizeDefinition(folded));
    }

    [Fact]
    public void NormalizeDefinition_MapsCreateOrReplace_AndKeepsSecurityTokens()
    {
        var normalized = GovernanceCatalogDump.NormalizeDefinition("CREATE OR REPLACE FUNCTION f()\n  RAISE EXCEPTION USING ERRCODE = '55000';\nEND;");

        normalized.ShouldStartWith("CREATE FUNCTION f()");
        normalized.ShouldContain("ERRCODE = '55000'");
        GovernanceCatalogDump.NormalizeDefinition("x\nRAISE USING ERRCODE = '55000';").ShouldNotBe(GovernanceCatalogDump.NormalizeDefinition("x\nRAISE USING ERRCODE = '55001';"));
    }

    [Theory]
    [InlineData("2026-12-06T10:15:00Z", true)]
    [InlineData("2026-12-06 10:15:00.123", true)]
    [InlineData("1970-01-01T00:00:00Z", false)]
    [InlineData("hello", false)]
    public void IsVolatileTimestampText_MasksAllButTheFixedEpochSeed(string value, bool expected) =>
        GovernanceCatalogDump.IsVolatileTimestampText(value).ShouldBe(expected);

    [Fact]
    public void PinSqlServerCollation_PinsCatalogTextColumns_AndLeavesNumericCatalogColumnsAlone()
    {
        var pinned = GovernanceCatalogDump.PinSqlServerCollation(
            "SELECT t.name + N' ' + i.type_desc + N' ' + dc.definition FROM sys.indexes i WHERE i.type > 0 AND o.type <> 'TR' AND o.type_desc = N'X'");

        pinned.ShouldContain("t.name COLLATE DATABASE_DEFAULT");
        pinned.ShouldContain("i.type_desc COLLATE DATABASE_DEFAULT");
        pinned.ShouldContain("dc.definition COLLATE DATABASE_DEFAULT");
        pinned.ShouldContain("o.type COLLATE DATABASE_DEFAULT <> 'TR'");
        pinned.ShouldContain("o.type_desc COLLATE DATABASE_DEFAULT =");
        pinned.ShouldContain("i.type > 0");
    }
}
