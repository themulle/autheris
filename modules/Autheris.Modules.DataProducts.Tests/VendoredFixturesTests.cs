namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Shouldly;

public sealed class VendoredFixturesTests
{
    [Fact]
    public void Every_vendored_file_matches_its_pinned_hash_and_no_file_is_unpinned()
    {
        var pinned = FixtureFiles.Read("SHA256SUMS")
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Split("  ", 2))
            .ToDictionary(p => p[1].Trim(), p => p[0], StringComparer.Ordinal);

        var actual = Directory.EnumerateFiles(FixtureFiles.Root, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(FixtureFiles.Root, f).Replace('\\', '/'))
            .Where(f => f is not ("SHA256SUMS" or "NOTICE.md"))
            .ToList();

        actual.Order(StringComparer.Ordinal).ShouldBe(pinned.Keys.Order(StringComparer.Ordinal));
        foreach (var file in actual)
        {
            var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(FixtureFiles.Root, file)))).ToLowerInvariant();
            hash.ShouldBe(pinned[file], file);
        }
    }

    [Fact]
    public void Licence_notices_and_the_four_schemas_are_present()
    {
        FixtureFiles.Read("odcs/LICENSE").ShouldContain("Apache License");
        FixtureFiles.Read("odps/LICENSE").ShouldContain("Apache License");
        FixtureFiles.Read("NOTICE.md").ShouldContain("d0a71fdc6da6731b0418ed24abd187aaffb99057");
        foreach (var schema in new[]
        {
            "odcs/schema/odcs-json-schema-v3.2.0.json", "odcs/schema/odcs-json-schema-v3.1.0.json",
            "odps/schema/odps-json-schema-v1.1.0.json", "odps/schema/odps-json-schema-v1.0.0.json",
        })
        {
            FixtureFiles.Read(schema).ShouldContain("\"$schema\"");
        }

        FixtureFiles.Examples("odcs").Count().ShouldBeGreaterThan(40);
        FixtureFiles.Examples("odps").Count().ShouldBe(5);
    }
}
