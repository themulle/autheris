namespace Autheris.Tests.Unit.Paging;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Paging;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ListCursorCodecTests
{
    private const string Key = "list-cursor-codec-test-key-0123456789abcdef";
    private static readonly DateTimeOffset Start = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    private static readonly ListCursorBinding Binding = new("tenant-a", "S-1-5-21-1", "usage:users", ListCursorBinding.ComputeFilterHash([new("tenant", "tenant-a")]));

    private static IOptions<GatewayOptions> Options(string? key) =>
        Microsoft.Extensions.Options.Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = key } },
        });

    private static ListCursorCodec Create(FakeTimeProvider? clock = null, string key = Key) =>
        new(Options(key), new TestHostEnvironment("Production"), clock ?? new FakeTimeProvider(Start));

    private static string Resign(string cursor, Func<string, string> mutatePayload)
    {
        var parts = cursor.Split('.');
        return $"{parts[0]}.{mutatePayload(parts[1])}.{parts[2]}";
    }

    [Fact]
    public void Round_Trip_Returns_Position()
    {
        var codec = Create();

        var cursor = codec.Encode("pg.dbo.orders|7", Binding);

        cursor.ShouldStartWith("l1.");
        codec.TryDecode(cursor, Binding, out var position).ShouldBeTrue();
        position.ShouldBe("pg.dbo.orders|7");
    }

    [Fact]
    public void Tampered_Mac_Rejected()
    {
        // SEC-1620-1
        var codec = Create();
        var cursor = codec.Encode("p1", Binding);
        var parts = cursor.Split('.');
        var flipped = (parts[2][0] == 'A' ? 'B' : 'A') + parts[2][1..];

        codec.TryDecode($"{parts[0]}.{parts[1]}.{flipped}", Binding, out var position, out var failure).ShouldBeFalse();
        position.ShouldBeEmpty();
        failure.ShouldBe(ListCursorFailure.MacMismatch);

        // A changed payload under the original MAC fails the same way.
        var otherPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("abcd|1|other")).TrimEnd('=');
        codec.TryDecode($"{parts[0]}.{otherPayload}.{parts[2]}", Binding, out _, out failure).ShouldBeFalse();
        failure.ShouldBe(ListCursorFailure.MacMismatch);
    }

    public static TheoryData<string> BindingMutations => new() { "tenant", "caller", "route", "filter" };

    [Theory]
    [MemberData(nameof(BindingMutations))]
    public void Other_Tenant_Caller_Route_Filter_Rejected(string mutation)
    {
        // SEC-1620-1, SEC-1620-6
        var codec = Create();
        var cursor = codec.Encode("p1", Binding);
        var other = mutation switch
        {
            "tenant" => Binding with { TenantId = "tenant-b" },
            "caller" => Binding with { CallerId = "S-1-5-21-2" },
            "route" => Binding with { RouteId = "usage:groups" },
            _ => Binding with { FilterHash = ListCursorBinding.ComputeFilterHash([new("tenant", "tenant-b")]) },
        };

        codec.TryDecode(cursor, other, out var position).ShouldBeFalse();
        position.ShouldBeEmpty();
        codec.TryDecode(cursor, Binding, out _).ShouldBeTrue();
    }

    [Fact]
    public void Expired_And_FutureBeyondSkew_Rejected()
    {
        // SEC-1620-3
        var clock = new FakeTimeProvider(Start);
        var codec = Create(clock);
        var cursor = codec.Encode("p1", Binding);

        clock.Advance(TimeSpan.FromHours(24));
        codec.TryDecode(cursor, Binding, out _).ShouldBeTrue();
        clock.Advance(TimeSpan.FromSeconds(1));
        codec.TryDecode(cursor, Binding, out _, out var failure).ShouldBeFalse();
        failure.ShouldBe(ListCursorFailure.Expired);

        var future = new FakeTimeProvider(Start.AddMinutes(6));
        var issuer = Create(future);
        var futureCursor = issuer.Encode("p1", Binding);
        Create(new FakeTimeProvider(Start)).TryDecode(futureCursor, Binding, out _, out failure).ShouldBeFalse();
        failure.ShouldBe(ListCursorFailure.FutureDated);

        var withinSkew = Create(new FakeTimeProvider(Start.AddMinutes(1))).Encode("p1", Binding);
        Create(new FakeTimeProvider(Start)).TryDecode(withinSkew, Binding, out _).ShouldBeTrue();
    }

    [Fact]
    public void Over_Length_Rejected_Before_Decode()
    {
        // SEC-1620-3
        var codec = Create();
        var cursor = codec.Encode(new string('x', 2000), Binding);
        cursor.Length.ShouldBeGreaterThan(ListCursorCodec.MaxCursorLength);

        codec.TryDecode(cursor, Binding, out _, out var failure).ShouldBeFalse();
        failure.ShouldBe(ListCursorFailure.TooLong);

        // The length check precedes every parse: garbage of the same size reports the length, not a format problem.
        codec.TryDecode(new string('!', ListCursorCodec.MaxCursorLength + 1), Binding, out _, out failure).ShouldBeFalse();
        failure.ShouldBe(ListCursorFailure.TooLong);
    }

    [Fact]
    public void Keyset_And_Catalog_Cursors_Rejected()
    {
        // SEC-1620-2
        var codec = Create();
        var keyset = new KeysetCursorEncoder(Key).EncodeCursor(
            new Dictionary<string, object?> { ["id"] = 1 },
            new KeysetCursorContext(TenantId: "tenant-a", DataSource: "s", TableName: "t", Caller: "S-1-5-21-1", Schema: "dbo", RequestHash: "h"));

        codec.TryDecode(keyset, Binding, out _).ShouldBeFalse();
        codec.TryDecode(PageCursor.Encode("v2|pg.dbo.t|5|binding|mac"), Binding, out _).ShouldBeFalse();
        codec.TryDecode(PageCursor.Encode("pg.dbo.t"), Binding, out _).ShouldBeFalse();
    }

    [Fact]
    public void Keyset_Encoder_Rejects_List_Cursor()
    {
        // SEC-1620-2, SEC-1620-7
        var listCursor = Create().Encode("p1", Binding);
        var encoder = new KeysetCursorEncoder(Key);
        var metadata = new TableMetadata
        {
            Identifier = new TableIdentifier("s", "dbo", "t"),
            Table = new Table { TableName = "t", SchemaName = "dbo", SourceName = "s", SourceType = "PostgreSQL" },
            PrimaryKeyColumns = ["id"],
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }],
        };
        var context = new KeysetCursorContext(TenantId: "tenant-a", DataSource: "s", TableName: "t", Caller: "S-1-5-21-1", Schema: "dbo");

        Should.Throw<InvalidCursorException>(() => encoder.DecodeCursor(listCursor, metadata, context));
    }

    [Fact]
    public void Unsigned_Or_Garbage_Rejected_With_Uniform_Failure()
    {
        // SEC-1620-4
        var codec = Create();
        var valid = codec.Encode("p1", Binding);
        var parts = valid.Split('.');
        var inputs = new[]
        {
            null, string.Empty, "l1", "l1.", "l1..", "l1.abc", "l1.abc.", $"l1.{parts[1]}", $"l1.{parts[1]}.", $"{parts[1]}.{parts[2]}",
            $"l2.{parts[1]}.{parts[2]}", "garbage", "l1.%%%.%%%", $"l1.{parts[1]}.{parts[2]}.extra",
        };

        foreach (var input in inputs)
        {
            codec.TryDecode(input, Binding, out var position).ShouldBeFalse(input);
            position.ShouldBeEmpty();
        }
    }

    [Fact]
    public void Missing_Key_Outside_Development_Throws_At_Construction()
    {
        // SEC-1620-1
        foreach (var env in new[] { "Production", "Staging" })
        {
            Should.Throw<InvalidOperationException>(() => new ListCursorCodec(Options(null), new TestHostEnvironment(env)));
            Should.Throw<InvalidOperationException>(() => new ListCursorCodec(Options("too-short"), new TestHostEnvironment(env)));
        }

        Should.Throw<InvalidOperationException>(() => new ListCursorCodec(Options(null), environment: null));
    }

    [Fact]
    public void Missing_Key_In_Development_Uses_Ephemeral_Key()
    {
        // SEC-1620-1
        var a = new ListCursorCodec(Options(null), new TestHostEnvironment("Development"));
        var b = new ListCursorCodec(Options(null), new TestHostEnvironment("Development"));

        var cursor = a.Encode("p1", Binding);
        a.TryDecode(cursor, Binding, out var position).ShouldBeTrue();
        position.ShouldBe("p1");

        // Each instance has its own ephemeral key, so one never accepts the other's cursors.
        b.TryDecode(cursor, Binding, out _).ShouldBeFalse();
    }

    [Fact]
    public void Position_Not_Parsed_Before_Mac_Verified()
    {
        // SEC-1620-3
        var codec = Create();

        // A payload that is not even valid base64 or has no fields, under a wrong MAC, fails on the MAC, not on the format.
        var wrongMac = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        foreach (var payload in new[] { "AAAA", "%%%", "YQ" })
        {
            codec.TryDecode($"l1.{payload}.{wrongMac}", Binding, out _, out var failure).ShouldBeFalse();
            failure.ShouldBe(ListCursorFailure.MacMismatch, payload);
        }

        // A key swapped for another one only ever fails the MAC.
        var other = Create(key: "another-list-cursor-test-key-9876543210abcdef");
        codec.TryDecode(other.Encode("p1", Binding), Binding, out _, out var keyFailure).ShouldBeFalse();
        keyFailure.ShouldBe(ListCursorFailure.MacMismatch);
    }

    [Fact]
    public void Encode_Requires_Tenant_Caller_And_Route()
    {
        var codec = Create();

        Should.Throw<ArgumentException>(() => codec.Encode("p1", Binding with { TenantId = " " }));
        Should.Throw<ArgumentException>(() => codec.Encode("p1", Binding with { CallerId = string.Empty }));
        Should.Throw<ArgumentException>(() => codec.Encode("p1", Binding with { RouteId = string.Empty }));
        Should.Throw<ArgumentException>(() => codec.Encode(string.Empty, Binding));
    }

    [Fact]
    public void FilterHash_Ignores_Paging_And_Order_And_Key_Case()
    {
        var a = ListCursorBinding.ComputeFilterHash([new("from", "2026-01-01"), new("by", "day"), new("limit", "5"), new("cursor", "x")]);
        var b = ListCursorBinding.ComputeFilterHash([new("BY", "day"), new("From", "2026-01-01")]);
        var c = ListCursorBinding.ComputeFilterHash([new("by", "day"), new("from", "2026-01-02")]);
        var d = ListCursorBinding.ComputeFilterHash([new("by", "day"), new("from", "2026-01-01"), new("from", "2026-01-02")]);

        a.ShouldBe(b);
        a.ShouldNotBe(c);
        a.ShouldNotBe(d);
        ListCursorBinding.ComputeFilterHash([new("a", "bc")]).ShouldNotBe(ListCursorBinding.ComputeFilterHash([new("ab", "c")]));
    }
}
