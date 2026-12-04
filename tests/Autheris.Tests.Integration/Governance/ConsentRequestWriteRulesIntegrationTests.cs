namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Hosting;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// End-to-end regression coverage for Issue #1493: submitting a consent request with
/// <c>requestedWriteRules</c> and approving it as a distinct approver persists each row in
/// <c>CONSENT_WRITE_RULES</c> exactly once without primary-key violation.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentRequestWriteRulesIntegrationTests : IClassFixture<ConsentRequestWriteRulesIntegrationTests.HostFixture>
{
    private readonly HostFixture _fixture;

    public ConsentRequestWriteRulesIntegrationTests(HostFixture fixture) => _fixture = fixture;

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        public string ConnectionString { get; private set; } = string.Empty;

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Development");
            base.ConfigureWebHost(builder);
        }

        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            ConnectionString = GovernanceTestDatabase.Create("ConsentRequestWriteRulesIntegrationTests");
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Tenancy:DefaultTenantId"] = TestTenants.Default.Value,
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = ConnectionString,
                ["Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit"] = "500",
            });
        }
    }

    private HttpClient CreateClient(string userSid, string? roles = null, string? idempotencyKey = null)
    {
        var client = _fixture.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", userSid);
        client.DefaultRequestHeaders.Add("X-Test-Tenant", TestTenants.Default.Value);
        if (!string.IsNullOrWhiteSpace(roles))
        {
            client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        }

        if (!string.IsNullOrWhiteSpace(idempotencyKey))
        {
            client.DefaultRequestHeaders.Add("Idempotency-Key", idempotencyKey);
        }

        return client;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CreateAndApproveDataRequestWithWriteRules_PersistsConsentWriteRulesOnce(bool requestWriteOnly)
    {
        var tableName = "write_orders_" + Guid.NewGuid().ToString("N")[..8];
        var tableIdentifier = new TableIdentifier("sales", "dbo", tableName);
        var tableId = Guid.NewGuid();

        using (var scope = _fixture.Services.CreateScope())
        {
            var metadataRepo = scope.ServiceProvider.GetRequiredService<ITableMetadataRepository>();
            await metadataRepo.UpsertTableMetadataAsync(new TableMetadata
            {
                Identifier = tableIdentifier,
                Table = new Table
                {
                    Id = tableId,
                    SourceName = tableIdentifier.Domain,
                    SchemaName = tableIdentifier.Schema,
                    TableName = tableIdentifier.TableName,
                    IsActive = true
                },
                PrimaryKeyColumns = ["id"],
                Columns =
                [
                    new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "id", DataType = "int" },
                    new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "status", DataType = "varchar" },
                    new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "amount", DataType = "decimal" }
                ]
            });
        }

        await OpenDomainSeeder.AssignToOpenDomainAsync(_fixture.Services, TestTenants.Default, tableIdentifier);

        var insertRuleId = Guid.NewGuid();
        var updateRuleId = Guid.NewGuid();

        using var requesterClient = CreateClient("S-1-5-21-WRITE-REQ-" + Guid.NewGuid().ToString("N")[..6]);
        var createResponse = await requesterClient.PostAsJsonAsync(
            "/api/v1/consent/requests",
            new
            {
                table = tableIdentifier.ToString(),
                kind = "DATA",
                justification = "Write consent request PK regression verification",
                requestedValidTo = DateTimeOffset.UtcNow.AddDays(30),
                requestWriteOnly,
                requestedWriteRules = new[]
                {
                    new
                    {
                        id = insertRuleId,
                        operation = (int)WriteOperation.Insert,
                        columns = new[] { "id", "status" },
                        rowScope = (int)WriteRowScope.AllRows,
                        maxRowsPerStatement = 25L
                    },
                    new
                    {
                        id = updateRuleId,
                        operation = (int)WriteOperation.Update,
                        columns = new[] { "status" },
                        rowScope = (int)WriteRowScope.OwnRows,
                        maxRowsPerStatement = 10L
                    }
                }
            });

        var createBody = await createResponse.Content.ReadAsStringAsync();
        createResponse.StatusCode.ShouldBe(HttpStatusCode.Created, createBody);

        using var createJson = JsonDocument.Parse(createBody);
        var requestId = createJson.RootElement.GetProperty("id").GetGuid();
        var expectedVersion = createJson.RootElement.GetProperty("version").GetInt32();

        using var approverClient = CreateClient(
            "S-1-5-21-GOVADMIN-APP-" + Guid.NewGuid().ToString("N")[..6],
            roles: "GovernanceAdmin",
            idempotencyKey: "write-rules-decide-" + Guid.NewGuid().ToString("N"));
        var decideResponse = await approverClient.PostAsJsonAsync(
            $"/api/v1/consent/requests/{requestId:D}/decision",
            new { decision = "Approve", expectedVersion });

        var decideBody = await decideResponse.Content.ReadAsStringAsync();
        decideResponse.StatusCode.ShouldBe(HttpStatusCode.OK, decideBody);

        using var decideJson = JsonDocument.Parse(decideBody);
        decideJson.RootElement.GetProperty("request").GetProperty("status").GetString().ShouldBe("APPROVED");
        var consentId = decideJson.RootElement.GetProperty("activatedGrant").GetProperty("id").GetGuid();

        var persistedCount = Convert.ToInt64(
            GovernanceTestDatabase.ScalarRaw(
                _fixture.ConnectionString,
                "SELECT COUNT(*) FROM CONSENT_WRITE_RULES WHERE consent_id = @cid",
                ("@cid", consentId.ToString())),
            CultureInfo.InvariantCulture);
        persistedCount.ShouldBe(2L);

        var insertRowCount = Convert.ToInt64(
            GovernanceTestDatabase.ScalarRaw(
                _fixture.ConnectionString,
                "SELECT COUNT(*) FROM CONSENT_WRITE_RULES WHERE consent_id = @cid AND id = @rid",
                ("@cid", consentId.ToString()),
                ("@rid", insertRuleId.ToString())),
            CultureInfo.InvariantCulture);
        insertRowCount.ShouldBe(1L);

        var updateRowCount = Convert.ToInt64(
            GovernanceTestDatabase.ScalarRaw(
                _fixture.ConnectionString,
                "SELECT COUNT(*) FROM CONSENT_WRITE_RULES WHERE consent_id = @cid AND id = @rid",
                ("@cid", consentId.ToString()),
                ("@rid", updateRuleId.ToString())),
            CultureInfo.InvariantCulture);
        updateRowCount.ShouldBe(1L);

        using (var verifyScope = _fixture.Services.CreateScope())
        {
            var governanceRepo = verifyScope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
            var hydrated = await governanceRepo.GetConsentByIdAsync(consentId);
            hydrated.ShouldNotBeNull();
            hydrated.WriteRules.Count.ShouldBe(2);
            hydrated.WriteRules.ShouldContain(r => r.Id == insertRuleId && r.Operation == WriteOperation.Insert && r.RowScope == WriteRowScope.AllRows);
            hydrated.WriteRules.ShouldContain(r => r.Id == updateRuleId && r.Operation == WriteOperation.Update && r.RowScope == WriteRowScope.OwnRows);
        }
    }
}
