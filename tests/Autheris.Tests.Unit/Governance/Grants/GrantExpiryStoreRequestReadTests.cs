namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Data;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

/// <summary>
/// The request-expiry sweep reads <c>requested_write_rules_json</c> in both stored forms (array, and the object that also carries the
/// read-access flag) through the shared reader, and a row whose payload cannot be read is still returned for the sweep.
/// </summary>
[Trait("Category", "Security")]
public sealed class GrantExpiryStoreRequestReadTests
{
    private static readonly WriteRule[] Rules = [new(Guid.NewGuid(), WriteOperation.Insert, ["status"], WriteRowScope.OwnRows, null, 5)];
    private static readonly string ArrayForm = JsonSerializer.Serialize(Rules);
    private static readonly string ObjectForm = JsonSerializer.Serialize(new { IncludeReadAccess = true, Rules });

    [Fact]
    public async Task Open_pending_requests_are_read_in_both_stored_forms_and_one_unreadable_row_does_not_block_the_others()
    {
        var ids = new[] { Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid() };
        var conn = DialectKit.Of("PostgreSql").NewConnection();
        conn.EnqueueReader(Rows((ids[0], ArrayForm), (ids[1], "{ this is not json"), (ids[2], ObjectForm), (ids[3], null)));
        conn.ScalarResult = 1;
        await using var session = new GovernanceRepository(
            new PostgreSqlGovernanceDialect(() => conn),
            options: Options.Create(new GatewayOptions()),
            logger: NullLogger<GovernanceRepository>.Instance,
            auditRecorder: (_, _, _) => Task.CompletedTask,
            auditAnchorStore: new InMemoryAuditChainAnchorStore(),
            grantWriter: NullFake.Create<IGrantWriter>());
        var store = new GovernanceGrantExpiryStore(session);

        var requests = await store.GetOpenPendingRequestsAsync(DateTimeOffset.UtcNow, limit: 10);

        requests.Select(r => r.Id).ShouldBe(ids);
        requests[0].RequestedWriteRules.Count.ShouldBe(1);
        requests[0].IncludeReadAccess.ShouldBeFalse();
        requests[1].RequestedWriteRules.ShouldBeEmpty();
        requests[2].RequestedWriteRules.Count.ShouldBe(1);
        requests[2].IncludeReadAccess.ShouldBeTrue();
        requests[3].RequestedWriteRules.ShouldBeEmpty();
    }

    private static DataTable Rows(params (Guid Id, string? WriteRulesJson)[] rows)
    {
        var table = new DataTable();
        string[] names =
        [
            "id", "table_id", "requester_sid", "requested_grantee_type", "requested_grantee_ref", "business_justification", "status",
            "requested_at", "requested_valid_to", "source_name", "schema_name", "table_name", "requester_identifiers_json", "context_json",
            "requested_write_rules_json"
        ];
        foreach (var name in names)
        {
            table.Columns.Add(name, name is "requested_at" or "requested_valid_to" ? typeof(DateTimeOffset) : typeof(string));
        }

        foreach (var (id, json) in rows)
        {
            var row = table.NewRow();
            foreach (DataColumn column in table.Columns)
            {
                row[column] = DBNull.Value;
            }

            row["id"] = id.ToString("D");
            row["requester_sid"] = "user:alice";
            row["requested_grantee_type"] = "USER";
            row["requested_grantee_ref"] = "user:alice";
            row["business_justification"] = "needs access";
            row["status"] = "PENDING";
            row["requested_at"] = DateTimeOffset.UtcNow.AddDays(-3);
            row["requested_valid_to"] = DateTimeOffset.UtcNow.AddDays(30);
            row["source_name"] = "sales";
            row["schema_name"] = "dbo";
            row["table_name"] = "orders";
            row["requester_identifiers_json"] = "[]";
            if (json is not null)
            {
                row["requested_write_rules_json"] = json;
            }

            table.Rows.Add(row);
        }

        return table;
    }
}
