namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The contract check of <c>POST /api/v1/integrations/dbt/sync?dryRun=true</c> (replaces the former validate-contract route).</summary>
public sealed class DbtSyncDryRunContractValidationTests
{
    private const string SampleDbtManifestJson = """
    {
      "metadata": {
        "dbt_version": "1.8.0",
        "project_name": "corp_analytics"
      },
      "nodes": {
        "model.corp_analytics.stg_customers": {
          "name": "stg_customers",
          "database": "postgres",
          "schema": "raw",
          "description": "Staging table for customers",
          "config": {
            "materialized": "view"
          },
          "contract": {
            "enforced": true
          },
          "tags": ["staging", "finance"],
          "meta": {
            "owner": "FinanceTeam",
            "owner_email": "finance@corp.local"
          },
          "columns": {
            "customer_id": {
              "name": "customer_id",
              "data_type": "integer",
              "description": "Primary key",
              "tags": [],
              "meta": {}
            },
            "email_address": {
              "name": "email_address",
              "data_type": "varchar",
              "description": "Customer contact email",
              "tags": ["pii"],
              "meta": {
                "pii": "true"
              }
            },
            "tax_id": {
              "name": "tax_id",
              "data_type": "varchar",
              "description": "Social security or tax number",
              "tags": ["ssn"],
              "meta": {}
            }
          },
          "depends_on": {
            "nodes": []
          }
        },
        "model.corp_analytics.fct_orders": {
          "name": "fct_orders",
          "database": "postgres",
          "schema": "analytics",
          "description": "Orders fact table",
          "config": {
            "materialized": "table"
          },
          "contract": {
            "enforced": false
          },
          "tags": ["bi"],
          "meta": {
            "owner": "SalesTeam"
          },
          "columns": {
            "order_id": {
              "name": "order_id",
              "data_type": "integer",
              "description": "Order ID",
              "tags": [],
              "meta": {}
            }
          },
          "depends_on": {
            "nodes": [
              "model.corp_analytics.stg_customers"
            ]
          }
        },
        "macro.corp_analytics.test_macro": {
          "name": "test_macro"
        }
      }
    }
    """;

    private static TableMetadata ExistingCustomers() => new()
    {
        Identifier = new TableIdentifier("postgres", "raw", "stg_customers"),
        Table = new Table { SchemaName = "raw", TableName = "stg_customers" },
        Columns =
        [
            new TableColumn { ColumnName = "customer_id", DataType = "integer" },
            new TableColumn { ColumnName = "email_address", DataType = "varchar" },
            new TableColumn { ColumnName = "tax_id", DataType = "varchar" },
            new TableColumn { ColumnName = "phone_number", DataType = "varchar" } // dropped in the manifest
        ]
    };

    private static DbtGovernanceImportCaller CallerOf(string tenant) =>
        new(new VirtualFilterActor(new Sid("S-1-5-21-LWE-GOVADMIN"), IsSync: false), new TenantId(tenant));

    private static (DbtMetadataIngestionService Service, InMemoryDbtProposalRepository Proposals) Create()
    {
        var proposals = new InMemoryDbtProposalRepository();
        var service = new DbtMetadataIngestionService(
            proposals,
            new InMemoryTableMetadataRepository(ExistingCustomers()),
            new InMemoryLineageGraphStore(),
            NullLogger<DbtMetadataIngestionService>.Instance);
        return (service, proposals);
    }

    private static DefaultHttpContext Context(string role, string query)
    {
        var claims = new List<Claim> { new(ClaimTypes.Name, "u-" + role), new(ClaimTypes.Role, role), new(ClaimTypes.PrimarySid, "S-1-5-21-" + role) };
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims.Append(new Claim("tenant_id", Autheris.Tests.Common.TestTenants.Default.Value)), "TestAuth")) };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Response.Body = new MemoryStream();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Request.QueryString = new QueryString(query);
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_never_writes_and_uses_caller_tenant_metadata_only()
    {
        var (service, proposals) = Create();

        // The caller's own tenant: the dropped column is reported, nothing is written.
        using (var own = new MemoryStream(Encoding.UTF8.GetBytes(SampleDbtManifestJson)))
        {
            var result = await service.IngestManifestStreamAsync(own, CallerOf("postgres"), dryRun: true);

            result.Success.ShouldBeTrue();
            var validation = result.ContractValidation.ShouldNotBeNull();
            validation.IsCompatible.ShouldBeFalse();
            validation.BreakingChanges.Single().ColumnName.ShouldBe("phone_number");
            proposals.Proposals.ShouldBeEmpty();
        }

        // Another tenant's caller: the models are rejected, so their catalog metadata is never read or reported.
        using (var foreign = new MemoryStream(Encoding.UTF8.GetBytes(SampleDbtManifestJson)))
        {
            var result = await service.IngestManifestStreamAsync(foreign, CallerOf("other_tenant"), dryRun: true);

            var validation = result.ContractValidation.ShouldNotBeNull();
            validation.ValidatedModelsCount.ShouldBe(0);
            validation.BreakingChanges.ShouldBeEmpty();
            validation.Warnings.ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task Live_sync_does_not_compute_contract_validation()
    {
        var (service, _) = Create();
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(SampleDbtManifestJson));

        var result = await service.IngestManifestStreamAsync(stream, CallerOf("postgres"), dryRun: false);

        result.ContractValidation.ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?dryRun=yes")]
    [InlineData("?dryRun=1")]
    [InlineData("?dryRun=")]
    [InlineData("?dryRun=true&dryRun=true")]
    public async Task Invalid_dryRun_value_returns_400_and_does_not_apply(string query)
    {
        var service = Substitute.For<IDbtMetadataIngestionService>();
        var ctx = Context("DbtAdmin", query);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), service);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        await service.DidNotReceiveWithAnyArgs().IngestManifestStreamAsync(default!, default!, default, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NonPrivileged_dryRun_returns_403()
    {
        var service = Substitute.For<IDbtMetadataIngestionService>();
        var ctx = Context("Consumer", "?dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), service);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        await service.DidNotReceiveWithAnyArgs().IngestManifestStreamAsync(default!, default!, default, default);
    }
}
