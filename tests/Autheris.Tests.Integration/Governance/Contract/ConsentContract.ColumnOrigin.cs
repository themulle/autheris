using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Issue #2042: the store fixes why a column rule says clear in the statement that writes it. A level the author stated is a release only when
/// the column is protected at that moment (local and global rows); a manifest that was already clear before states nothing new.
/// </summary>
public abstract partial class ConsentContract
{
    private static readonly Sid OriginGrantee = new("S-1-5-21-2042-7");
    private static readonly Sid OriginAdmin = new("S-1-5-21-2042-8");

    private IClassificationRepository Classifications => Store.Services.GetRequiredService<IClassificationRepository>();

    private async Task<TableMetadata> SeedOriginTableAsync()
    {
        var id = new TableIdentifier("sales", "dbo", "origin_" + Guid.NewGuid().ToString("N")[..8]);
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { Id = Guid.NewGuid(), SourceType = "sql", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = id.TableName, IsActive = true },
            Columns = new[] { "salary", "region" }.Select(n => new TableColumn { Id = Guid.NewGuid(), ColumnName = n, DataType = "TEXT" }).ToList()
        });
        return (await Store.TableMetadata.GetTableMetadataAsync(id))!;
    }

    private Task ProtectColumnAsync(TableMetadata table, string column) => Classifications.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
    {
        Id = Guid.NewGuid(), Scope = ClassificationScopes.Local, TableColumnId = table.GetColumn(column)!.Id.ToString(), Code = null,
        MaskFunction = MaskFunction.Nullify, UpdatedBy = "steward", UpdatedAt = DateTimeOffset.UtcNow
    });

    private static Consent OriginGrant(TableMetadata table, ColumnRuleOrigin origin, ConsentGrantSource source, DateTimeOffset from, ColumnAccessLevel salary = ColumnAccessLevel.Clear) => new()
    {
        TableId = table.Table.Id,
        TableIdentifier = table.Identifier,
        GranteeSid = OriginGrantee,
        CreatedBySid = OriginAdmin,
        GrantSource = source,
        ValidFrom = from,
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules =
        [
            new ConsentColumnRule { TableColumnId = table.GetColumn("salary")!.Id, ColumnName = "salary", AccessLevel = salary, Origin = origin },
            new ConsentColumnRule { TableColumnId = table.GetColumn("region")!.Id, ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear, Origin = origin }
        ]
    };

    private async Task<(ColumnRuleOrigin Salary, ColumnRuleOrigin Region)> StoreOriginAsync(Consent consent, params Guid[] replaces)
    {
        await Store.Consents.ReplaceConsentsAsync(replaces, [consent], OriginAdmin, "test", ConsentRevocationAuthority.ForVerifiedRevocation("ContainerOwner"));
        var stored = (await Store.Consents.GetConsentByIdAsync(consent.Id))!;
        return (stored.ColumnRules.Single(r => r.ColumnName == "salary").Origin, stored.ColumnRules.Single(r => r.ColumnName == "region").Origin);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_stated_clear_is_a_release_only_for_a_protected_column()
    {
        var table = await SeedOriginTableAsync();
        await ProtectColumnAsync(table, "salary");

        (await StoreOriginAsync(OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.AccessPlan, DateTimeOffset.UtcNow)))
            .ShouldBe((ColumnRuleOrigin.Release, ColumnRuleOrigin.Snapshot));
        (await StoreOriginAsync(OriginGrant(table, ColumnRuleOrigin.Snapshot, ConsentGrantSource.ConsentRequest, DateTimeOffset.UtcNow)))
            .ShouldBe((ColumnRuleOrigin.Snapshot, ColumnRuleOrigin.Snapshot));
        (await StoreOriginAsync(OriginGrant(table, ColumnRuleOrigin.Release, ConsentGrantSource.ConsentRequest, DateTimeOffset.UtcNow)))
            .ShouldBe((ColumnRuleOrigin.Release, ColumnRuleOrigin.Release));
        (await StoreOriginAsync(OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.AccessPlan, DateTimeOffset.UtcNow, ColumnAccessLevel.Mask)))
            .Salary.ShouldBe(ColumnRuleOrigin.NotRecorded, "only a clear rule has an origin");
    }

    /// <summary>The earlier manifest grant is ended here, so the service that replaces grants no longer sees it.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task A_manifest_that_is_applied_again_after_the_protection_was_added_stays_a_snapshot_until_the_column_is_stated_anew()
    {
        var table = await SeedOriginTableAsync();
        var from = DateTimeOffset.UtcNow.AddHours(-4);
        var first = OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.Declarative, from);
        (await StoreOriginAsync(first)).Salary.ShouldBe(ColumnRuleOrigin.Snapshot);
        await ProtectColumnAsync(table, "salary");

        var second = OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.Declarative, from.AddHours(1));
        (await StoreOriginAsync(second, first.Id)).Salary.ShouldBe(ColumnRuleOrigin.Snapshot);

        var masked = OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.Declarative, from.AddHours(2), ColumnAccessLevel.Mask);
        await StoreOriginAsync(masked, second.Id);
        (await StoreOriginAsync(OriginGrant(table, ColumnRuleOrigin.Stated, ConsentGrantSource.Declarative, from.AddHours(3)), masked.Id)).Salary.ShouldBe(ColumnRuleOrigin.Release);
    }
}
