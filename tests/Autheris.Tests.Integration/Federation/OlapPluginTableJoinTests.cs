namespace Autheris.Tests.Integration.Federation;

using System;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

/// <summary>
/// #1934: the OLAP endpoint joins a PostgreSQL table with a declared plugin table of a listed plugin: the governed join keys of the SQL
/// table are bound to the plugin's required argument (one call per distinct key) and the join runs in DuckDB.
/// </summary>
[Collection(PluginTableJoinCollection.Name)]
public sealed class OlapPluginTableJoinTests(PluginTableJoinFixture fixture) : IAsyncLifetime
{
    public Task InitializeAsync()
    {
        fixture.Plugin.Reset();
        return Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    [Trait("Category", "Security")]
    public async Task OlapJoinOnRequiredArgument_BindsTheFilteredDrivingKeys_OneCallPerDistinctKey()
    {
        var (status, body) = await fixture.OlapAsync(
            "SELECT c.serial_number, s.licconversion FROM crane c JOIN license s ON s.devices = c.serial_number " +
            "WHERE c.crane_type = 'A' ORDER BY c.serial_number",
            "md.main.crane",
            "ext.lic.license");

        using (body)
        {
            status.ShouldBe(HttpStatusCode.OK, body.RootElement.ToString());
            var rows = body.RootElement.GetProperty("rows").EnumerateArray()
                .Select(r => $"{r[0].GetString()}:{r[1].GetString()}")
                .ToList();
            rows.ShouldBe(["SN1:L-SN1", "SN2:L-SN2", "SN2:L-SN2"]);
        }

        // the driving filter is applied in DuckDB after staging, so every governed non-null key of crane is bound once.
        fixture.Plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["SN1", "SN2", "SN3"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OlapMaskedDrivingKey_IsNeverHandedToThePlugin()
    {
        var (status, body) = await fixture.OlapAsync(
            "SELECT c.crane_type, s.licconversion FROM crane_masked c JOIN license s ON s.devices = c.serial_number",
            "md.main.crane_masked",
            "ext.lic.license");

        using (body)
        {
            ((int)status).ShouldBeInRange(400, 499);
        }

        fixture.Plugin.Calls.ShouldBeEmpty();
    }
}
