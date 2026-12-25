namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #2042 through the real host: a mask override that is added after the approval masks a column the grant only recorded as clear, on every
/// channel; the same column stays in clear for a grant that released it.
/// Run: dotnet test tests/Autheris.Tests.Integration --filter "FullyQualifiedName~SnapshotClearHostPathTests"
/// </summary>
[Trait("Category", "Security")]
[Collection(SerialIntegrationCollection.Name)]
public sealed class SnapshotClearHostPathTests(SnapshotClearHostPathTests.OriginFixture fixture) : IClassFixture<SnapshotClearHostPathTests.OriginFixture>
{
    private const string Value = "PLAINVALUE2042";
    private static readonly TableIdentifier Staff = new("default", "main", "staff");

    [Theory]
    [InlineData("websql")]
    [InlineData("rest")]
    [InlineData("odata")]
    [InlineData("graphql")]
    [InlineData("mcp-query-sql")]
    [InlineData("mcp-query-dataset")]
    [InlineData("arrow-export")]
    [InlineData("bulk-stream")]
    public async Task A_later_mask_override_masks_the_recorded_column_and_not_the_released_one(string channel)
    {
        await fixture.SetOverrideAsync(present: false);
        (await ReadAsync(channel, OriginFixture.SnapshotSid)).ShouldContain(Value, customMessage: "before the override exists");

        await fixture.SetOverrideAsync(present: true);
        (await ReadAsync(channel, OriginFixture.SnapshotSid)).ShouldNotContain(Value);
        (await ReadAsync(channel, OriginFixture.ReleaseSid)).ShouldContain(Value);
    }

    /// <summary>The federated engine computes on staged rows: a masked column is refused or empty, never in clear.</summary>
    [Fact]
    public async Task A_federated_read_follows_the_same_level()
    {
        await fixture.SetOverrideAsync(present: true);

        (await OlapAsync(OriginFixture.SnapshotSid)).ShouldNotContain(Value);
        (await OlapAsync(OriginFixture.ReleaseSid)).ShouldContain(Value);
    }

    private async Task<string> OlapAsync(string sid)
    {
        fixture.CallerSid = sid;
        var response = await fixture.Client().PostAsJsonAsync("/api/v1/olap/query", new { sql = "SELECT id, note FROM staff", tableNames = new[] { "default.main.staff" } });
        return await response.Content.ReadAsStringAsync();
    }

    private async Task<string> ReadAsync(string channel, string sid)
    {
        fixture.CallerSid = sid;
        var client = fixture.Client();
        const string sql = "SELECT id, note FROM default.main.staff";
        switch (channel)
        {
            case "graphql":
                using (var doc = await fixture.GraphQlAsync("{ default_main_staff(first: 5) { id note } }"))
                {
                    return doc.RootElement.ToString();
                }

            case "mcp-query-sql":
            case "mcp-query-dataset":
                await using (var mcp = await McpTestClient.ConnectAsync(client))
                {
                    var (isError, payload) = channel == "mcp-query-sql"
                        ? await McpTestClient.CallJsonAsync(mcp, "query_sql", new { sql })
                        : await McpTestClient.CallJsonAsync(mcp, "query_dataset", new { dataset = "default.main.staff", select = new[] { "id", "note" }, limit = 5 });
                    isError.ShouldBeFalse(payload.ToString());
                    return payload.ToString();
                }
        }

        var response = channel switch
        {
            "websql" => await client.PostAsJsonAsync("/api/v1/sql", new { sql }),
            "rest" => await client.GetAsync("/api/v1/data/default/main/staff?select=id,note&limit=5"),
            "odata" => await client.GetAsync("/odata/v4/default/main/staff?$select=id,note&$top=5"),
            "arrow-export" => await client.PostAsync("/api/v1/export/arrow?table=default.main.staff", content: null),
            "bulk-stream" => await client.PostAsJsonAsync("/api/v1/data/default/main/staff/stream", new { select = new[] { "id", "note" } }),
            _ => throw new ArgumentOutOfRangeException(nameof(channel))
        };
        var bytes = await response.Content.ReadAsByteArrayAsync();
        var body = System.Text.Encoding.UTF8.GetString(bytes);
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);
        return body;
    }

    public sealed class OriginFixture : RowFilterChannelParityTests.Fixture
    {
        public const string SnapshotSid = "S-1-5-21-2042-SNAPSHOT";
        public const string ReleaseSid = "S-1-5-21-2042-RELEASE";

        protected override IReadOnlyCollection<string> RequiredGraphQlFields => [.. base.RequiredGraphQlFields, "default_main_staff"];

        protected override void SeedExtraData(NpgsqlConnection connection)
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = $"CREATE TABLE staff (id INTEGER PRIMARY KEY, note TEXT); INSERT INTO staff VALUES (1, '{Value}');";
            cmd.ExecuteNonQuery();
        }

        protected override async Task SeedExtraGovernanceAsync(IGovernanceRepository repo)
        {
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table { Id = Guid.NewGuid(), DisplayName = "staff", TableName = "staff", SchemaName = "main", SourceType = "PostgreSql", SourceName = "default" },
                Identifier = Staff,
                PrimaryKeyColumns = ["id"],
                ReplaceKeyDefinition = true,
                Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "note", DataType = "varchar" }]
            });
            var staff = (await repo.GetTableMetadataAsync(Staff))!;
            foreach (var (sid, origin) in new[] { (SnapshotSid, ColumnRuleOrigin.Snapshot), (ReleaseSid, ColumnRuleOrigin.Release) })
            {
                await repo.CreateConsentAsync(new Consent
                {
                    TableId = staff.Table.Id,
                    TableIdentifier = Staff,
                    GranteeSid = new Sid(sid),
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                    ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                    ColumnRules = staff.Columns
                        .Select(c => new ConsentColumnRule { TableColumnId = c.Id, ColumnName = c.ColumnName, AccessLevel = ColumnAccessLevel.Clear, Origin = origin })
                        .ToList()
                });
            }
        }

        /// <summary>Adds or removes the override through the store, which publishes the catalog change like the admin route does.</summary>
        public async Task SetOverrideAsync(bool present)
        {
            using var scope = Services.CreateScope();
            var staff = (await scope.ServiceProvider.GetRequiredService<IGovernanceRepository>().GetTableMetadataAsync(Staff))!;
            var repository = scope.ServiceProvider.GetRequiredService<IClassificationRepository>();
            var column = staff.GetColumn("note")!.Id.ToString();
            if (present)
            {
                await repository.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
                {
                    Id = Guid.NewGuid(), Scope = ClassificationScopes.Local, TableColumnId = column, Code = null, MaskFunction = MaskFunction.Nullify,
                    UpdatedBy = "steward", UpdatedAt = DateTimeOffset.UtcNow
                });
            }
            else
            {
                await repository.DeleteColumnMaskOverrideAsync(ClassificationScopes.Local, column, null);
            }
        }
    }
}
