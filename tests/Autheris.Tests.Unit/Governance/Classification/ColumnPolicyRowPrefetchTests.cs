namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1043: a batch of access decisions reads the persisted column classifications and mask overrides once
/// (<see cref="ClassificationAccessResolver.PrefetchColumnRowsAsync"/>). The prefetch must give the same classification outcome as the
/// per-table reads, and must only be used for the tenant and the columns it was read for (otherwise the resolver reads as before).
/// </summary>
[Trait("Category", "Security")]
public sealed class ColumnPolicyRowPrefetchTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 11, 23, 8, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier People = new("hr", "dbo", "people");

    private static readonly Guid IdColumn = Guid.NewGuid();
    private static readonly Guid SsnColumn = Guid.NewGuid();
    private static readonly Guid MailColumn = Guid.NewGuid();

    private static TableMetadata Metadata() => new()
    {
        Identifier = People,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "hr", SchemaName = "dbo", TableName = "people", SourceType = "PostgreSql", IsActive = true },
        Columns =
        [
            new TableColumn { Id = IdColumn, ColumnName = "id", DataType = "INTEGER" },
            new TableColumn { Id = SsnColumn, ColumnName = "ssn", DataType = "TEXT" },
            new TableColumn { Id = MailColumn, ColumnName = "mail", DataType = "TEXT" }
        ]
    };

    private static Consent Grant() => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = People,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-1-1-1-1001"),
        Effect = ConsentEffect.Allow,
        ValidFrom = FixedNow.AddDays(-1),
        ValidTo = FixedNow.AddDays(1),
        ColumnRules =
        [
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "ssn", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "mail", AccessLevel = ColumnAccessLevel.Clear }
        ]
    };

    private static TestInMemoryClassificationStore Store()
    {
        var store = new TestInMemoryClassificationStore();
        store.ColumnClassifications.Add(new ColumnClassification { TableColumnId = SsnColumn.ToString(), Scope = ClassificationScopes.Global, Code = ClassificationScopes.PiiCode, Source = "manual", AssignedBy = "owner", AssignedAt = FixedNow });
        store.ColumnClassifications.Add(new ColumnClassification { TableColumnId = MailColumn.ToString(), Scope = Tenant.Value, Code = ClassificationScopes.ConfidentialCode, Source = "manual", AssignedBy = "owner", AssignedAt = FixedNow });
        store.ColumnMaskOverrides.Add(new ColumnMaskOverride { TableColumnId = SsnColumn.ToString(), Scope = ClassificationScopes.Global, MaskFunction = MaskFunction.Nullify, UpdatedBy = "owner", UpdatedAt = FixedNow });
        return store;
    }

    private static ClassificationAccessResolver Resolver(TestInMemoryClassificationStore store)
    {
        var time = new AdjustableClassificationTimeProvider(FixedNow);
        var maskProvider = new SqlDataMaskingProvider(Options.Create(new GatewayOptions()), timeProvider: time);
        return new ClassificationAccessResolver(maskProvider, store, time);
    }

    private static ColumnPolicyRowPrefetch Empty(params Guid[] columns) => new(
        FixedNow,
        columns.Select(static c => c.ToString()).ToList(),
        new Dictionary<string, IReadOnlyList<ColumnClassification>>(),
        new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>());

    private static string Describe(IReadOnlyDictionary<string, ColumnClassificationGrantOutcome> combined) =>
        string.Join(";", combined.OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(static kv => $"{kv.Key}={kv.Value.WinningClassificationCode}/{kv.Value.WinningMaskFunction}/{kv.Value.MaskSpec?.Kind}"));

    [Fact]
    public async Task Prefetch_GivesTheSameOutcome_AsThePerTableReads()
    {
        var store = Store();
        var resolver = Resolver(store);
        var metadata = Metadata();
        var grant = Grant();

        var (_, direct) = await resolver.ResolveForTableAsync(metadata, [grant], null);
        var prefetch = await resolver.PrefetchColumnRowsAsync([metadata]);
        prefetch.ShouldNotBeNull();
        var (_, viaPrefetch) = await resolver.ResolveForTableAsync(metadata, [grant], null, columnRowPrefetch: prefetch);

        Describe(viaPrefetch).ShouldBe(Describe(direct));
        direct.ShouldContainKey("ssn");
        direct.ShouldContainKey("mail");
    }

    [Fact]
    public async Task CoveringPrefetch_ReplacesTheRepositoryReads()
    {
        var store = Store();
        var resolver = Resolver(store);
        var metadata = Metadata();
        var prefetch = await resolver.PrefetchColumnRowsAsync([metadata]);

        // Rows written after the prefetch are not seen by decisions of the same batch: the prefetch is the source.
        store.ColumnClassifications.Add(new ColumnClassification { TableColumnId = IdColumn.ToString(), Scope = ClassificationScopes.Global, Code = ClassificationScopes.FinancialCode, Source = "manual", AssignedBy = "owner", AssignedAt = FixedNow });

        var (_, viaPrefetch) = await resolver.ResolveForTableAsync(metadata, [Grant()], null, columnRowPrefetch: prefetch);
        viaPrefetch.ShouldNotContainKey("id");

        var (_, direct) = await resolver.ResolveForTableAsync(metadata, [Grant()], null);
        direct.ShouldContainKey("id");
    }

    [Fact]
    public async Task PrefetchOfAnotherTenant_IsNotUsed()
    {
        var resolver = Resolver(Store());
        var metadata = Metadata();

        // A prefetch of another tenant that has no rows: using it would drop the PII and CONFIDENTIAL classifications.
        var foreign = Empty(IdColumn, SsnColumn, MailColumn);
        foreign.Covers([IdColumn.ToString()], FixedNow).ShouldBeFalse();

        var (_, combined) = await resolver.ResolveForTableAsync(metadata, [Grant()], null, columnRowPrefetch: foreign);
        combined.ShouldContainKey("mail");
        combined["mail"].WinningClassificationCode.ShouldBe(ClassificationScopes.ConfidentialCode);
        combined.ShouldContainKey("ssn");
    }

    [Fact]
    public async Task PrefetchThatDoesNotCoverEveryColumn_IsNotUsed()
    {
        var resolver = Resolver(Store());
        var metadata = Metadata();
        // Covers only "id" and has no rows: using it for the table would drop the PII classification of "ssn".
        var prefetch = Empty(IdColumn);
        prefetch.Covers([IdColumn.ToString(), SsnColumn.ToString()], FixedNow).ShouldBeFalse();

        var (_, combined) = await resolver.ResolveForTableAsync(metadata, [Grant()], null, columnRowPrefetch: prefetch);
        combined.ShouldContainKey("ssn");
        combined["ssn"].WinningClassificationCode.ShouldBe(ClassificationScopes.PiiCode);
    }

    [Fact]
    public void StalePrefetch_IsNotUsed()
    {
        var prefetch = Empty(IdColumn);

        prefetch.Covers([IdColumn.ToString()], FixedNow.AddSeconds(5)).ShouldBeTrue();
        prefetch.Covers([IdColumn.ToString()], FixedNow.AddSeconds(6)).ShouldBeFalse();
        prefetch.Covers([IdColumn.ToString()], FixedNow.AddSeconds(-1)).ShouldBeFalse();
    }

    // Issue #1098 follow-up: the tenant classification catalog (definitions and category mask rules) is captured once per batch of
    // decisions by the row prefetch and reused by the classification and category-mask stages of every table; it follows the
    // tenant and freshness bound of the column rows.
    [Fact]
    public async Task Prefetch_SharesTheClassificationCatalog_WithinItsTenantAndMaxAge()
    {
        var store = Store();
        var time = new AdjustableClassificationTimeProvider(FixedNow);
        var resolver = new ClassificationAccessResolver(
            new SqlDataMaskingProvider(Options.Create(new GatewayOptions()), timeProvider: time), store, time);
        var prefetch = await resolver.PrefetchColumnRowsAsync([Metadata()]);
        prefetch.ShouldNotBeNull();

        var first = await resolver.LoadCatalogAsync(prefetch);
        first.MaskRules[ClassificationScopes.PiiCode].MaskFunction.ShouldBe(MaskFunction.TypeSafeRedact);

        await store.UpsertClassificationMaskRuleAsync(new ClassificationMaskRule
        {
            Scope = Tenant.Value,
            Code = ClassificationScopes.PiiCode,
            MaskFunction = MaskFunction.Nullify,
            UpdatedBy = "owner",
            UpdatedAt = FixedNow
        }, null);

        // Same batch: the catalog captured by the prefetch is shared.
        (await resolver.LoadCatalogAsync(prefetch)).ShouldBeSameAs(first);

        // A prefetch without a captured catalog reads it.
        (await resolver.LoadCatalogAsync(Empty(IdColumn))).MaskRules[ClassificationScopes.PiiCode].MaskFunction.ShouldBe(MaskFunction.Nullify);

        // Another tenant's prefetch and no prefetch read the catalog themselves.
        (await resolver.LoadCatalogAsync(Empty(IdColumn))).MaskRules[ClassificationScopes.PiiCode].MaskFunction.ShouldBe(MaskFunction.Nullify);
        (await resolver.LoadCatalogAsync()).MaskRules[ClassificationScopes.PiiCode].MaskFunction.ShouldBe(MaskFunction.Nullify);

        // A stale prefetch is not used.
        time.Advance(TimeSpan.FromSeconds(6));
        (await resolver.LoadCatalogAsync(prefetch)).MaskRules[ClassificationScopes.PiiCode].MaskFunction.ShouldBe(MaskFunction.Nullify);
    }
}
