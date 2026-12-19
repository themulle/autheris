namespace Autheris.Tests.Integration.Governance;

using System;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Npgsql;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>GOV-07: an undefined masking mode is refused on write; a profile whose classification row is missing reads back as the most restrictive mode (PostgreSQL).</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileMaskingModeIntegrityTests
{

    [Fact]
    public async Task PostgreSqlStore_UndefinedMaskingMode_IsRefusedOnWrite_AndMissingLevelRowReadsAsStrict()
    {
        using var repo = GovernanceTestDatabase.CreateRepository(Substitute.For<IEpochValidationService>(), out var connectionString);
        var profiles = new GovernanceAccessProfileRepository(repo);

        AccessProfile Profile(MaskingPolicyMode mode) => new()
        {
            ProfileId = "prof-mode",
            Name = "Mode Profile",
            MaskingMode = mode,
            TargetTables = ["tem.*"],
            ValidTo = DateTimeOffset.UtcNow.AddDays(10),
            CreatedBy = "admin@autheris.internal"
        };

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => profiles.UpsertProfileAsync(Profile((MaskingPolicyMode)7)));

        // The mode is a PII level row with a CHECK 0..2; a profile left without that row (another writer) reads as the most restrictive mode.
        await profiles.UpsertProfileAsync(Profile(MaskingPolicyMode.Default));
        (await profiles.GetProfileAsync("prof-mode"))!.MaskingMode.ShouldBe(MaskingPolicyMode.Default);
        await using (var raw = new NpgsqlConnection(connectionString))
        {
            await raw.OpenAsync();
            await using var cmd = raw.CreateCommand();
            cmd.CommandText = "DELETE FROM access_profile_classification_access WHERE profile_id = 'prof-mode'";
            (await cmd.ExecuteNonQueryAsync()).ShouldBe(1);
        }

        var fetched = await profiles.GetProfileAsync("prof-mode");
        fetched.ShouldNotBeNull();
        fetched.MaskingMode.ShouldBe(MaskingPolicyMode.Strict);
    }
}
