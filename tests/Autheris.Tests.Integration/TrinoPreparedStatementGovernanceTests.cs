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
        using var details = JsonDocument.Parse(audit.Single(static e => e.EventType == "WEBSQL_QUERY").DetailsJson);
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
    }
}
