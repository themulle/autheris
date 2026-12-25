namespace Autheris.Tests.Unit.Governance.Writes;

using System;
using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Types;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed partial class TableWritePolicyAndBoundedWriteTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task BoundedRowWriteService_Upsert_NeverUpdatesAColumnTheUpdatePolicyReads()
    {
        var policy = BuildBoundedPolicy(requireRowFilter: true);
        var policyRepo = new InMemoryTableWritePolicyRepository();
        await policyRepo.UpsertAsync(policy);
        var insertRls = BuildDepartmentSelectRls("FINANCE", TargetSqlDialect.SqlServer);
        var updateRls = BuildAdGroupSelectRls(TargetSqlDialect.SqlServer, FinanceGroupSid);
        var pdp = new FakeAccessDecisionPoint(request => BuildAllowedWriteDecision(policy, request.Operation == AccessOperation.Update ? updateRls : insertRls));
        var conn = new RecordingDbConnection();
        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["analytics"] = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = "Host=read.sql.example", WriteConnectionString = "Host=write.sql.example" }
                }
            }
        });
        var service = new BoundedRowWriteService(
            new FakeTableMetadataRepository(BuildParamsMetadata()), policyRepo, pdp, new RecordingAuditWriter(), options, new FakeConnectionFactory(conn), new NoOpSessionInitializer(),
            idempotencyStore: new InMemoryIdempotencyStore());

        await service.UpsertRowAsync(
            CreateUserPrincipal(),
            ParamsTable,
            new Dictionary<string, object?> { ["param_id"] = "tax_rate", ["department_id"] = "FINANCE", ["owner_group_sid"] = FinanceGroupSid, ["param_value"] = "0.19" },
            "idem-upsert-scope");

        var sql = conn.ExecutedCommands[0].Sql;
        var matched = sql[sql.IndexOf("WHEN MATCHED", StringComparison.Ordinal)..sql.IndexOf("WHEN NOT MATCHED", StringComparison.Ordinal)];
        matched.ShouldContain("[param_value] =");
        matched.ShouldNotContain("[owner_group_sid] =");
    }
}
