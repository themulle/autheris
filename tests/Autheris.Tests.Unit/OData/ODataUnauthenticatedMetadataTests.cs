namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ODataUnauthenticatedMetadataTests
{
    [Fact]
    public async Task ODataHandler_Unauthenticated_ReturnsEmptyMetadataAndDocument()
    {
        // CRIT-05: Unauthenticated access to OData metadata or service doc must return empty/restricted tables
        var metaMock = new InMemoryTableMetadataRepository(
            new TableMetadata
            {
                Identifier = new TableIdentifier("corp", "sales", "invoices"),
                Table = new Table { SchemaName = "sales", TableName = "invoices" },
                Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
            },
            new TableMetadata
            {
                Identifier = new TableIdentifier("secret", "hr", "salaries"),
                Table = new Table { SchemaName = "hr", TableName = "salaries" },
                Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
            });

        // SR-M-16: a missing decision is a deny, so the access check must answer explicitly.
        // The 'secret' table is denied by the access check; every other table is allowed.
        static TableAccessDecision Decide(TableMetadata m) =>
            string.Equals(m.Identifier.Domain, "secret", StringComparison.Ordinal)
                ? TableAccessDecision.Denied(m.Identifier, "Denied by policy")
                : TableAccessDecision.Allowed(m.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var execMock = StubGatewayExecutionService.WithAccessDecision(Decide);
        var policyEnforcer = new DelegatingODataQueryPolicyEnforcer((_, tableMeta, _, _) => ValueTask.FromResult(Decide(tableMeta)));
        using var memoryCache = new MemoryCache(new MemoryCacheOptions());
        var handler = new ODataHandler(
            metaMock,
            execMock,
            NullLogger<ODataHandler>.Instance,
            new TestHostEnvironment(Environments.Production),
            memoryCache,
            StaticCatalogVersionProvider.Instance,
            PermissiveDataSourceOptionsResolver.Instance,
            new IngressTransportContext(),
            policyEnforcer);

        // 1. Unauthenticated principal
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity());
        var csdl = await handler.GetMetadataCsdlAsync(unauthenticated);
        csdl.ShouldNotContain("invoices");
        csdl.ShouldNotContain("salaries");

        // 2. Authenticated principal: only the tables the access check allows
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ODATA-USER")], "TestAuth"));
        var userCsdl = await handler.GetMetadataCsdlAsync(user);
        userCsdl.ShouldContain("invoices");
        userCsdl.ShouldNotContain("salaries"); // denied by the access check
    }
}
