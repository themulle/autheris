#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Lakehouse;

using Autheris.Modules.Lakehouse.Models;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Extensions.Lakehouse.Interfaces;
using Autheris.Extensions.Lakehouse.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// POL-4: Lakehouse and DeltaLake executor: in-database masking is attested, no double masking.
/// </summary>
public sealed class LakehousePseudonymizationTests
{
    private readonly IOptions<GatewayOptions> _gatewayOptions = Options.Create(new GatewayOptions
    {
        DataMasking = new DataMaskingOptions
        {
            HmacSecretKeyVaultRef = "dev-salt-key-for-lake-pseudonyms-32bytes-long-x",
            HmacKeyId = "master-key"
        },
        Lakehouse = new LakehouseOptions
        {
            Enabled = true,
            Tables = new Dictionary<string, LakehouseTableOptions>
            {
                ["orders"] = new()
                {
                    Format = "Iceberg",
                    Location = "s3://lake/orders",
                    Sensitivity = "HIGH"
                }
            }
        }
    });

    private readonly ColumnMaskingProvider _maskingProvider;

    public LakehousePseudonymizationTests()
    {
        _maskingProvider = new ColumnMaskingProvider(_gatewayOptions);
    }

    [Fact]
    public async Task DeltaLakeExecutor_MasksTheColumn_AndSetsInDbMaskingExecuted()
    {
        var reader = Substitute.For<IDeltaMetadataReader>();
        var pruner = new DeltaPartitionPruner(NullLogger<DeltaPartitionPruner>.Instance);

        var tableId = new TableIdentifier("lake", "sales", "delta_orders");
        var metadata = new TableMetadata
        { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("secret_col"),
            Identifier = tableId,
            Table = new Table { SourceName = "lake", SchemaName = "sales", TableName = "delta_orders", DataSourceType = DataSourceType.LakehouseDelta },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string" },
                new TableColumn { ColumnName = "secret_col", DataType = "string" }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["secret_col"] = new MaskingRule { RuleType = "HMAC" }
            }
        };

        var files = new List<DeltaDataFile>
        {
            new("file1.parquet", new Dictionary<string, string> { ["region"] = "eu" }, 1, 0, true, 1,
                new Dictionary<string, string> { ["region"] = "eu" },
                new Dictionary<string, string> { ["region"] = "eu" }),
            new("file2.parquet", new Dictionary<string, string> { ["region"] = "us" }, 1, 0, true, 1,
                new Dictionary<string, string> { ["region"] = "us" },
                new Dictionary<string, string> { ["region"] = "us" })
        };

        var snapshot = new DeltaSnapshot(
            "s3://lake/delta_orders", 1, 0,
            new DeltaTableMetadata("id", "delta_orders", null, "parquet",
                new DeltaSchema("struct", [new DeltaField("region", "string"), new DeltaField("secret_col", "string")]),
                ["region"], 0, new Dictionary<string, string>()),
            files,
            new DeltaProtocol(1, 2));

        reader.LoadSnapshotAsync(Arg.Any<string>(), Arg.Any<long?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<DeltaSnapshot>(snapshot));

        var executor = new DeltaLakeDataSourceExecutor(
            reader,
            pruner,
            _maskingProvider,
            _gatewayOptions,
            NullLogger<DeltaLakeDataSourceExecutor>.Instance,
            new DemoDataSwitch(true));

        var principal = new ClaimsPrincipal(new ClaimsIdentity());

        var context = new DataSourceExecutionContext(
            "lake",
            metadata,
            principal,
            TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>
            {
                ["region"] = ColumnAccessLevel.Clear,
                ["secret_col"] = ColumnAccessLevel.Mask
            }),
            new Dictionary<string, object?>(),
            new List<string> { "region", "secret_col" },
            null,
            1000,
            0);

        var rows = await executor.ExecuteAsync(context);
        context.Attestation.InDbColumnMaskingExecuted.ShouldBeTrue();
        rows.Count.ShouldBeGreaterThan(0);
        var pseudonym = rows[0]["secret_col"]?.ToString();
        pseudonym.ShouldNotBeNull();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task LakehouseIcebergExecutor_MasksWithTheMaskOfTheDecision()
    {
        var metaReader = Substitute.For<IIcebergMetadataReader>();
        metaReader.LoadTableMetadataAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<IcebergTableMetadata>(new IcebergTableMetadata(
                "uuid-1", 2, "s3://lake/orders", 1, 1000, 101,
                new IcebergSchema(0, [new IcebergField(1, "customerEmail", "string", true)]),
                new IcebergPartitionSpec(0, []),
                [new IcebergSnapshot(101, 1000, "manifest-list.json")])));
        metaReader.LoadDataFilesAsync(Arg.Any<IcebergTableMetadata>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<IReadOnlyList<IcebergDataFile>>(
                [new IcebergDataFile("file1.parquet", "PARQUET", new Dictionary<string, string>(), 1, 1024)]));
        var executor = new LakehouseDataSourceExecutor(
            metaReader, new IcebergPartitionPruner(NullLogger<IcebergPartitionPruner>.Instance), _maskingProvider, _gatewayOptions,
            NullLogger<LakehouseDataSourceExecutor>.Instance, new DemoDataSwitch(true));

        var tableId = new TableIdentifier("lake", "sales", "orders");
        var metadata = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { SourceName = "lake", SchemaName = "sales", TableName = "orders", DataSourceType = DataSourceType.LakehouseIceberg },
            Columns = [new TableColumn { ColumnName = "customerEmail", DataType = "string" }],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["customerEmail"] = new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 4 }
            }
        };
        var decision = TableAccessDecision.Allowed(
            tableId, new Dictionary<string, ColumnAccessLevel> { ["customerEmail"] = ColumnAccessLevel.Mask }) with
        {
            ColumnMasks = new Autheris.Application.Policy.ColumnMaskPolicy(new Dictionary<string, TrinoSqlEngine.Governance.MaskSpec>
            {
                ["customerEmail"] = Autheris.Application.Sql.Masking.SqlDataMaskingProvider.BuildUnkeyedMaskSpec(
                    new MaskingRule { RuleType = "NULLIFY" }, "customerEmail", DatabaseDialect.PostgreSql)
            })
        };

        var rows = await executor.ExecuteAsync(new DataSourceExecutionContext(
            "lake", metadata, new ClaimsPrincipal(new ClaimsIdentity()), decision, new Dictionary<string, object?>(),
            new List<string> { "customerEmail" }, null, 1000, 0));

        rows.Count.ShouldBe(1);
        rows[0]["customerEmail"].ShouldBeNull();
    }

    [Fact]
    public async Task LakehouseIcebergExecutor_MasksTheColumn_AndSetsInDbMaskingExecuted()
    {
        var metaReader = Substitute.For<IIcebergMetadataReader>();
        var pruner = new IcebergPartitionPruner(NullLogger<IcebergPartitionPruner>.Instance);

        var icebergTableMeta = new IcebergTableMetadata(
            "uuid-1", 2, "s3://lake/orders", 1, 1000, 101,
            new IcebergSchema(0, [new IcebergField(1, "region", "string", true), new IcebergField(2, "customerEmail", "string", true)]),
            new IcebergPartitionSpec(0, [new IcebergPartitionField(1, 1000, "region", "identity")]),
            [new IcebergSnapshot(101, 1000, "manifest-list.json")]
        );

        metaReader.LoadTableMetadataAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<IcebergTableMetadata>(icebergTableMeta));

        var files = new List<IcebergDataFile>
        {
            new("file1.parquet", "PARQUET", new Dictionary<string, string> { ["region"] = "eu" }, 10, 1024),
            new("file2.parquet", "PARQUET", new Dictionary<string, string> { ["region"] = "us" }, 10, 1024)
        };

        metaReader.LoadDataFilesAsync(Arg.Any<IcebergTableMetadata>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<IReadOnlyList<IcebergDataFile>>(files));

        var executor = new LakehouseDataSourceExecutor(
            metaReader,
            pruner,
            _maskingProvider,
            _gatewayOptions,
            NullLogger<LakehouseDataSourceExecutor>.Instance,
            new DemoDataSwitch(true));

        var tableId = new TableIdentifier("lake", "sales", "orders");
        var metadata = new TableMetadata
        { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("customerEmail"),
            Identifier = tableId,
            Table = new Table { SourceName = "lake", SchemaName = "sales", TableName = "orders", DataSourceType = DataSourceType.LakehouseIceberg },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string" },
                new TableColumn { ColumnName = "customerEmail", DataType = "string" }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["customerEmail"] = new MaskingRule { RuleType = "HMAC" }
            }
        };

        var principal = new ClaimsPrincipal(new ClaimsIdentity());

        var context = new DataSourceExecutionContext(
            "lake",
            metadata,
            principal,
            TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>
            {
                ["region"] = ColumnAccessLevel.Clear,
                ["customerEmail"] = ColumnAccessLevel.Mask
            }),
            new Dictionary<string, object?>(),
            new List<string> { "region", "customerEmail" },
            null,
            1000,
            0);

        var rows = await executor.ExecuteAsync(context);
        context.Attestation.InDbColumnMaskingExecuted.ShouldBeTrue();
        rows.Count.ShouldBeGreaterThan(0);
        var pseudonym = rows[0]["customerEmail"]?.ToString();
        pseudonym.ShouldNotBeNull();
    }

    [Fact]
    public void GovernedConnectorReader_WhenInDbMaskingExecutedIsTrue_DoesNotDoubleMask()
    {
        var tableId = new TableIdentifier("lake", "sales", "orders");
        var metadata = new TableMetadata
        { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("customerEmail"),
            Identifier = tableId,
            Table = new Table { SourceName = "lake", SchemaName = "sales", TableName = "orders" },
            Columns =
            [
                new TableColumn { ColumnName = "customerEmail", DataType = "string" }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["customerEmail"] = new MaskingRule { RuleType = "HMAC" }
            }
        };

        var decision = TableAccessDecision.Allowed(tableId, new Dictionary<string, ColumnAccessLevel>
        {
            ["customerEmail"] = ColumnAccessLevel.Mask
        });

        const string alreadyHmacMaskedValue = "4B71D57F138E619E4F98E90123456789";
        var rawRows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["customerEmail"] = alreadyHmacMaskedValue }
        };

        var policy = new GovernedRowPolicy(
            _maskingProvider,
            HmacKeyId: "master-key");

        // Act with inDbMaskingExecuted = true
        var resultWithInDb = GovernedConnectorReader.Apply(
            rawRows,
            metadata,
            decision,
            rlsPushdownExecuted: false,
            inDbMaskingExecuted: true,
            policy: policy);

        // Value must NOT be double-masked
        resultWithInDb.Count.ShouldBe(1);
        resultWithInDb[0]["customerEmail"].ShouldBe(alreadyHmacMaskedValue);

        // Contrast: if inDbMaskingExecuted was false, it would hash again (different value)
        var resultWithoutInDb = GovernedConnectorReader.Apply(
            rawRows,
            metadata,
            decision,
            rlsPushdownExecuted: false,
            inDbMaskingExecuted: false,
            policy: policy);

        resultWithoutInDb.Count.ShouldBe(1);
        resultWithoutInDb[0]["customerEmail"].ShouldNotBe(alreadyHmacMaskedValue);
    }
}
