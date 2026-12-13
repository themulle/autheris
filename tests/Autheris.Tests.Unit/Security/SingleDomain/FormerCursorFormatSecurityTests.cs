namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// SEC-1851-5: page tokens and list cursors issued in the former tenant-bound format are rejected through the invalid-cursor path,
/// even when they carry a valid signature of the former format, and a current cursor stays bound to the caller it was issued to.
/// </summary>
[Trait("Category", "Security")]
public sealed class FormerCursorFormatSecurityTests
{
    private const string ListCursorKey = "former-cursor-format-test-key-0123456789abcdef";
    private const string FormerTenant = "tenant-a";
    private const string Sql = "SELECT id FROM crm.customers ORDER BY id";
    private const string DataSource = "crm";
    private const string Transport = "WebSql";
    private static readonly DateTimeOffset Start = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    [Trait("Category", "Security")]
    public void WebSqlPageToken_V1_Rejected()
    {
        var digester = new CompiledSqlAuditDigester(
            Options.Create(new GatewayOptions { GovernanceDb = new GovernanceDbOptions { AuditHmacKeyVaultRef = "vault://audit-key" } }),
            new FixedSecretProvider(RandomNumberGenerator.GetBytes(32)));
        var codec = new WebSqlPageTokenCodec(digester);
        var user = User("user-1");
        var parameters = new Dictionary<string, object?>();

        // A token minted exactly like the former codec did: MAC label v1 and the tenant between the caller and the data source.
        var payload = JsonSerializer.SerializeToUtf8Bytes(
            new WebSqlPageTokenPayload(1, 100, 100, 2, DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds()));
        var key = digester.DerivePurposeKey(WebSqlPageTokenCodec.HkdfInfo);
        using var material = new MemoryStream();
        material.Write("autheris-wsql-page/v1"u8);
        WriteLengthPrefixed(material, payload);
        WriteLengthPrefixed(material, SHA256.HashData(Encoding.UTF8.GetBytes(Sql)));
        WriteLengthPrefixed(material, WebSqlPageTokenCodec.ComputeParametersHash(parameters));
        WriteLengthPrefixed(material, Encoding.UTF8.GetBytes("user-1"));
        WriteLengthPrefixed(material, Encoding.UTF8.GetBytes(FormerTenant));
        WriteLengthPrefixed(material, Encoding.UTF8.GetBytes(DataSource));
        WriteLengthPrefixed(material, Encoding.UTF8.GetBytes(Transport));
        var formerToken = $"{Base64Url.EncodeToString(payload)}.{Base64Url.EncodeToString(HMACSHA256.HashData(key, material.ToArray()))}";

        Should.Throw<SqlPagingTokenInvalidException>(
            () => codec.DecodeToken(formerToken, Sql, parameters, user, DataSource, Transport, 10_000));

        // A token of the current format for the same statement and caller still decodes, so the rejection comes from the format.
        var current = codec.EncodeToken(Sql, parameters, user, DataSource, Transport, 100, 100, 2, TimeSpan.FromMinutes(15));
        codec.DecodeToken(current, Sql, parameters, user, DataSource, Transport, 10_000).Offset.ShouldBe(100);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ListCursor_L1_Rejected()
    {
        var codec = CreateListCursorCodec();
        var binding = new ListCursorBinding("S-1-5-21-1", "grants:list", ListCursorBinding.ComputeFilterHash([]));

        // A cursor minted exactly like the former codec did: version l1 and the tenant as the first binding field of the MAC.
        var key = CursorSigningKeyResolver.DeriveSubKey(
            CursorSigningKeyResolver.Resolve(ListCursorOptions().Value, new TestHostEnvironment("Production")),
            "autheris:list-cursor:v1");
        var keyId = Convert.ToHexString(HMACSHA256.HashData(key, "autheris:list-cursor:kid:v1"u8).AsSpan(0, 4)).ToLowerInvariant();
        var iat = Start.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var payload = Base64Url.EncodeToString(Encoding.UTF8.GetBytes($"{keyId}|{iat}|pg.dbo.orders|7"));
        var macInput = new StringBuilder("l1");
        foreach (var field in new[] { payload, FormerTenant, binding.CallerId, binding.RouteId, binding.FilterHash })
        {
            macInput.Append('|').Append(field.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(field);
        }

        var mac = Base64Url.EncodeToString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(macInput.ToString())));

        codec.TryDecode($"l1.{payload}.{mac}", binding, out var position, out var failure).ShouldBeFalse();
        position.ShouldBeEmpty();
        failure.ShouldBe(ListCursorFailure.Format);

        // Relabelled to the current version, the former tenant-bound MAC no longer verifies.
        codec.TryDecode($"l2.{payload}.{mac}", binding, out position, out failure).ShouldBeFalse();
        position.ShouldBeEmpty();
        failure.ShouldBe(ListCursorFailure.MacMismatch);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ListCursor_OtherCaller_Rejected()
    {
        var codec = CreateListCursorCodec();
        var filterHash = ListCursorBinding.ComputeFilterHash([]);
        var callerA = new ListCursorBinding("S-1-5-21-1", "grants:list", filterHash);
        var callerB = new ListCursorBinding("S-1-5-21-2", "grants:list", filterHash);

        var cursor = codec.Encode("pg.dbo.orders|7", callerA);

        codec.TryDecode(cursor, callerA, out var ownPosition).ShouldBeTrue();
        ownPosition.ShouldBe("pg.dbo.orders|7");
        codec.TryDecode(cursor, callerB, out var position, out var failure).ShouldBeFalse();
        position.ShouldBeEmpty();
        failure.ShouldBe(ListCursorFailure.MacMismatch);
    }

    private static IOptions<GatewayOptions> ListCursorOptions() =>
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = ListCursorKey } },
        });

    private static ListCursorCodec CreateListCursorCodec() =>
        new(ListCursorOptions(), new TestHostEnvironment("Production"), new FakeTimeProvider(Start));

    private static ClaimsPrincipal User(string sid) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid), new Claim("sub", sid)], "TestAuth"));

    private static void WriteLengthPrefixed(MemoryStream stream, ReadOnlySpan<byte> bytes)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
        stream.Write(length);
        stream.Write(bytes);
    }

    private sealed class FixedSecretProvider(byte[] secret) : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) => secret;
    }
}
