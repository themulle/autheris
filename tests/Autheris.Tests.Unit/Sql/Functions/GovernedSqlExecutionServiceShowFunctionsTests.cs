namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Functions;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;
using Xunit;
using static FunctionReferenceFixtures;

public sealed class GovernedSqlExecutionServiceShowFunctionsTests
{
    private sealed class FakeReference : IWebSqlFunctionReferenceService
    {
        public int Calls { get; private set; }

        public Task<SqlFunctionSet> ResolveAsync(IReadOnlyList<string> sources, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<GovernedSqlResult> ShowAsync(string sql, ClaimsPrincipal user, TenantId tenantId, int? rowLimit, CancellationToken ct)
        {
            Calls++;
            var set = SqlFunctionScopeResolver.Resolve(
                new SqlFunctionContext.CoreOnly(),
                [TargetSqlDialect.PostgreSql, TargetSqlDialect.SqlServer, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks],
                null,
                true);
            return Task.FromResult(TrinoMetadataQueryHandler.ShowFunctionsResult(sql, set, null, rowLimit));
        }
    }

    private static GovernedSqlExecutionService Create(IWebSqlFunctionReferenceService? reference, bool webSqlEnabled = true) =>
        GovernedSqlExecutionServiceFactory.Create(
            Microsoft.Extensions.Options.Options.Create(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = webSqlEnabled } }),
            NullAuditLogRepository.Instance,
            new PassThroughExecutionGuard(),
            functionReference: reference);

    [Fact]
    public async Task Buffered_ReturnsRows_WithoutCallingAnExecutor()
    {
        var reference = new FakeReference();
        var service = Create(reference);

        var result = await service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SHOW FUNCTIONS"), User(), Tenant);

        reference.Calls.ShouldBe(1);
        result.Columns.ShouldContain("Function");
        result.Rows.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Streaming_FeedsTheRowWriterWithTheSameColumns()
    {
        var reference = new FakeReference();
        var service = Create(reference);
        var columns = new List<string>();
        var rows = 0;

        await service.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("show functions"),
            User(),
            Tenant,
            async (DbDataReader reader, GovernedResultInfo info, CancellationToken token) =>
            {
                for (var i = 0; i < reader.FieldCount; i++) columns.Add(reader.GetName(i));
                while (await reader.ReadAsync(token)) rows++;
                info.Columns.Count.ShouldBe(8);
            });

        columns.ShouldBe(["Function", "Return Type", "Argument Types", "Function Type", "Deterministic", "Description", "Scope", "Example"]);
        rows.ShouldBeGreaterThan(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NoInterceptionWhenServiceMissing_FailsClosedToSyntaxError()
    {
        var service = Create(reference: null);

        var ex = await Should.ThrowAsync<Exception>(() => service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SHOW FUNCTIONS"), User(), Tenant));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Code.ShouldBe("SQL_STATEMENT_NOT_PERMITTED");   // the pipeline refuses SHOW like any non-SELECT statement
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ShowFunctions_DoesNotCallExecutor_NoSourceQuery()
    {
        // No connection factory exists: any attempt to reach a source would throw instead of answering.
        var service = Create(new FakeReference());
        var result = await service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SHOW FUNCTIONS FROM crm", DataSourceName: "other"), User(), Tenant);
        result.Rows.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task WebSqlDisabled_AnswersLikeAnyStatement()
    {
        var reference = new FakeReference();
        var service = Create(reference, webSqlEnabled: false);

        var ex = await Should.ThrowAsync<Exception>(() => service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SHOW FUNCTIONS"), User(), Tenant));

        reference.Calls.ShouldBe(0);
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Code.ShouldBe("SQL_ENDPOINT_DISABLED");
    }
}
