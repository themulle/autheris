namespace Autheris.Tests.Unit.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

public sealed class GovernedReadAuthorizerOverloadTests
{
    private static readonly TableMetadata Orders = new()
    {
        Identifier = new TableIdentifier("erp", "public", "orders"),
        Table = new Table { SourceName = "erp", SchemaName = "public", TableName = "orders", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns = [new TableColumn { ColumnName = "id", DataType = "bigint" }]
    };

    private static SecurityPrincipalContext Alice(IPAddress? clientIp = null) => new()
    {
        UserSid = new Sid("S-1-5-21-1"),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
        AuthenticationScheme = "Test",
        ClientIp = clientIp
    };

    [Fact]
    public async Task DecideReadAsync_with_subject_forwards_operation_transport_and_columns()
    {
        var spy = new SpyPdp();
        var authorizer = new GovernedReadAuthorizer(spy, new GatewayOptions());
        var subject = Alice(IPAddress.Parse("10.0.0.5"));

        await authorizer.DecideReadAsync(subject, Orders, AccessTransport.Rest, ["id"], CancellationToken.None);

        spy.Last.ShouldNotBeNull();
        spy.Last.Operation.ShouldBe(AccessOperation.Read);
        spy.Last.Transport.ShouldBe(AccessTransport.Rest);
        spy.Last.Columns.ShouldBe(["id"]);
        spy.Last.Subject.UserSid.Value.ShouldBe("S-1-5-21-1");
        spy.Last.Subject.ClientIp!.ToString().ShouldBe("10.0.0.5");
        spy.Last.Object.ShouldBeSameAs(Orders);
    }

    [Fact]
    public async Task DecideReadAsync_with_subject_allows_null_columns()
    {
        var spy = new SpyPdp();
        var authorizer = new GovernedReadAuthorizer(spy, new GatewayOptions());

        await authorizer.DecideReadAsync(Alice(), Orders, AccessTransport.Federation, columns: null, CancellationToken.None);

        spy.Last.ShouldNotBeNull();
        spy.Last.Operation.ShouldBe(AccessOperation.Read);
        spy.Last.Transport.ShouldBe(AccessTransport.Federation);
        spy.Last.Columns.ShouldBeNull();
    }

    private sealed class SpyPdp : IAccessDecisionPoint
    {
        public AccessRequest? Last { get; private set; }

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Last = request;
            return ValueTask.FromResult(TableAccessDecision.Denied(request.Object.Identifier, "spy"));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
