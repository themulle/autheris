namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>A prepared statement of the Trino channel is governed and audited like the same statement sent directly.</summary>
[Trait("Category", "Security")]
[Collection(SerialIntegrationCollection.Name)]
public sealed class TrinoPreparedStatementGovernanceTests(TrinoPreparedStatementGovernanceTests.Fixture fixture) : IClassFixture<TrinoPreparedStatementGovernanceTests.Fixture>
{
    private const string Statement = "SELECT id FROM air1 WHERE id > ? ORDER BY id";

    private async Task<JsonElement> SendAsync(string sql, string source)
    {
        using var client = fixture.Client();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/statement") { Content = new StringContent(sql, Encoding.UTF8, "text/plain") };
        request.Headers.Add("X-Trino-User", "ada");
        request.Headers.Add("X-Trino-Catalog", "default");
        request.Headers.Add("X-Trino-Schema", "main");
        request.Headers.Add("X-Trino-Source", source);
        request.Headers.Add("X-Trino-Wait-Timeout", "60s");
        request.Headers.Add("X-Trino-Prepared-Statement", "p=" + Uri.EscapeDataString(Statement) + ",hidden=" + Uri.EscapeDataString("SELECT * FROM crane"));
        using var response = await client.SendAsync(request);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
    }

    [Theory]
    [InlineData("EXECUTE p USING 6", "prepared")]
    [InlineData("EXECUTE IMMEDIATE 'SELECT id FROM air1 WHERE id > ? ORDER BY id' USING BIGINT '6'", "immediate")]
    public async Task Execute_ReturnsTheRowsAndTheAuditOfThePlainStatement(string sql, string source)
    {
        var plain = await SendAsync("SELECT id FROM air1 WHERE id > 6 ORDER BY id", source + "-plain");
        var executed = await SendAsync(sql, source);

        var expected = "[" + string.Join(",", fixture.ExpectedIds.Where(static i => i > 6).Order().Select(static i => $"[{i}]")) + "]";
        plain.GetProperty("data").GetRawText().ShouldBe(expected, plain.ToString());
        executed.GetProperty("data").GetRawText().ShouldBe(expected, executed.ToString());

        var plainAudit = await AuditAsync(source + "-plain");
        var audit = await AuditAsync(source);
        audit.Select(static e => e.EventType).ShouldBe(plainAudit.Select(static e => e.EventType));
        using var details = JsonDocument.Parse(audit.Single(static e => e.DetailsJson.Contains("originalSql", StringComparison.Ordinal)).DetailsJson);
        details.RootElement.GetProperty("channel").GetString().ShouldBe("Trino");
        details.RootElement.TryGetProperty("cost", out _).ShouldBeTrue();
        details.RootElement.GetProperty("originalSql").GetString()!.ShouldNotContain("6");
    }

    [Theory]
    [InlineData("EXECUTE hidden")]
    [InlineData("EXECUTE IMMEDIATE 'SELECT * FROM crane'")]
    [InlineData("DESCRIBE OUTPUT hidden")]
    public async Task TableWithoutAGrant_IsRefusedInEveryForm_LikeAMissingTable(string sql)
    {
        var refused = (await SendAsync(sql, "hidden")).GetProperty("error");
        var missing = (await SendAsync("SELECT * FROM absent", "missing")).GetProperty("error");

        refused.GetRawText().Replace("crane", "absent", StringComparison.Ordinal).ShouldBe(missing.GetRawText());
    }

    /// <summary>A column that repeats the schema of its table gives the rows of the same statement with aliases.</summary>
    [Theory]
    [InlineData(
        "SELECT main.client.client_id FROM main.client WHERE EXISTS (SELECT 1 FROM main.air1 WHERE main.air1.client_id = main.client.client_id) ORDER BY main.client.client_id",
        "SELECT c.client_id FROM main.client c WHERE EXISTS (SELECT 1 FROM main.air1 a WHERE a.client_id = c.client_id) ORDER BY c.client_id")]
    [InlineData(
        "SELECT main.air1.id FROM main.air1 WHERE main.air1.id IN (SELECT main.air1.id + 1 FROM main.air1 WHERE main.air1.id < 8) ORDER BY main.air1.id",
        "SELECT a.id FROM main.air1 a WHERE a.id IN (SELECT b.id + 1 FROM main.air1 b WHERE b.id < 8) ORDER BY a.id")]
    [InlineData(
        "SELECT main.air1.id FROM main.air1 JOIN (SELECT main.client.client_id FROM main.client WHERE main.client.client_id > 3) x ON x.client_id = main.air1.client_id ORDER BY 1",
        "SELECT a.id FROM main.air1 a JOIN (SELECT c.client_id FROM main.client c WHERE c.client_id > 3) x ON x.client_id = a.client_id ORDER BY 1")]
    public async Task QualifiedColumns_ReturnTheRowsOfTheStatementWithAliases(string qualified, string aliased)
    {
        var expected = await SendAsync(aliased, "aliased");
        var actual = await SendAsync(qualified, "qualified");

        expected.GetProperty("data").GetArrayLength().ShouldBeGreaterThan(0, expected.ToString());
        actual.GetProperty("data").GetRawText().ShouldBe(expected.GetProperty("data").GetRawText(), actual.ToString());
    }

    [Theory]
    [InlineData("SELECT client_id FROM main.client WHERE EXISTS (SELECT 1 FROM (SELECT 5 AS client_id) client WHERE main.client.client_id = client.client_id)")]
    [InlineData("SELECT client_id FROM main.client WHERE EXISTS (WITH client AS (SELECT 5 AS client_id) SELECT 1 FROM client WHERE main.client.client_id = 5)")]
    public async Task QualifiedColumn_HiddenByAnotherRelation_IsRefused_NeverAnsweredWithOtherRows(string sql)
    {
        var error = (await SendAsync(sql, "hidden-name")).GetProperty("error");

        error.GetProperty("errorName").GetString().ShouldBe("AMBIGUOUS_NAME");
        error.GetProperty("errorCode").GetInt32().ShouldBe(62);
    }

    [Theory]
    [InlineData("TIMESTAMP '2026-07-01 12:11:12 +02:00'")]
    [InlineData("TIMESTAMP '2026-07-01 12:11:12 Europe/Berlin'")]
    [InlineData("TIMESTAMP '2026-07-01 10:11:12 UTC'")]
    public async Task InstantWithAnyOffset_FindsTheSameRow(string value)
    {
        foreach (var filter in new[] { "at = ?", "at >= ? AND id < 3", "at IN (?)" })
        {
            var reply = await SendAsync($"EXECUTE IMMEDIATE 'SELECT id FROM moments WHERE {filter}' USING {value}", "instant");

            reply.TryGetProperty("data", out var data).ShouldBeTrue(reply.ToString());
            data.GetRawText().ShouldBe("[[2]]", filter);
        }
    }

    [Theory]
    [InlineData("2026-07-01T12:11:12+02:00")]
    [InlineData("2026-07-01T10:11:12Z")]
    public async Task InstantWithAnyOffset_FindsTheSameRow_ThroughGraphQl(string value)
    {
        using var reply = await fixture.GraphQlAsync($"{{ default_main_moments(where: {{ at: {{ eq: \"{value}\" }} }}) {{ id }} }}");

        reply.RootElement.GetProperty("data").GetProperty("default_main_moments").GetRawText().ShouldBe("[{\"id\":2}]");
    }

    [Theory]
    [InlineData("SHOW TABLES", "source-metadata")]
    [InlineData("PREPARE q FROM SELECT id FROM air1", "source-prepare")]
    [InlineData("DELETE FROM air1", "source-write")]
    public async Task ClientName_IsRecordedForStatementsThatReadNoTable(string sql, string source)
    {
        await SendAsync(sql, source);

        (await AuditAsync(source)).ShouldNotBeEmpty();
    }

    [Fact]
    public async Task DescribeOutput_IsMarkedInTheAudit()
    {
        await SendAsync("DESCRIBE OUTPUT p", "described");

        (await AuditAsync("described")).ShouldContain(static e => e.DetailsJson.Contains("\"describeOutput\":true", StringComparison.Ordinal));
        (await AuditAsync("described")).Where(static e => e.DetailsJson.Contains("originalSql", StringComparison.Ordinal)).ShouldHaveSingleItem();
    }

    private async Task<List<Autheris.Domain.Model.AuditLogEntry>> AuditAsync(string source)
    {
        List<Autheris.Domain.Model.AuditLogEntry> found = [];
        await Autheris.Tests.Common.WaitHelper.WaitUntil(async () =>
        {
            using var scope = fixture.Provider.CreateScope();
            var entries = await scope.ServiceProvider.GetRequiredService<IAuditLogRepository>().GetAuditLogEntriesAsync(500);
            found = [.. entries.Where(e => e.DetailsJson.Contains($"\"clientSource\":\"{source}\"", StringComparison.Ordinal))];
            return found.Count > 0;
        }, TimeSpan.FromSeconds(30), "the audit entry was not written");
        return found;
    }

    public sealed class Fixture : RowFilterChannelParityTests.Fixture
    {
        public IServiceProvider Provider => Services;

        protected override IReadOnlyCollection<string> RequiredGraphQlFields => [.. base.RequiredGraphQlFields, "default_main_moments"];

        protected override void SeedExtraData(Npgsql.NpgsqlConnection connection)
        {
            using var command = connection.CreateCommand();
            command.CommandText =
                """
                CREATE TABLE moments (id INTEGER PRIMARY KEY, at TIMESTAMPTZ NOT NULL);
                INSERT INTO moments VALUES (1, '2026-07-01 08:11:12+00'), (2, '2026-07-01 10:11:12+00'), (3, '2026-07-02 12:11:12+00');
                """;
            command.ExecuteNonQuery();
        }

        protected override async Task SeedExtraGovernanceAsync(IGovernanceRepository repo)
        {
            var id = new Autheris.Domain.Common.TableIdentifier("default", "main", "moments");
            await repo.CreateConsentAsync(Consent(await RegisterTableAsync(repo, id, ("id", "integer"), ("at", "timestamptz")), id, []));
        }
    }
}
