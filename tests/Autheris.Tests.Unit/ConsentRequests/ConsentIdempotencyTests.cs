namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>SEC-1627-7: the idempotency record keeps working across the casing change of response bodies.</summary>
[Trait("Category", "Security")]
public sealed class ConsentIdempotencyTests
{
    [Fact]
    public async Task Replay_LegacyPascalCaseBody_IsReturnedUnchanged()
    {
        const string legacyBody = "{\"id\":\"3f2c1d7e-0000-0000-0000-000000000001\",\"effect\":\"Allow\",\"granteeType\":\"User\",\"grantKind\":\"Data\",\"table\":\"pg.public.orders\"}";
        var store = new InMemoryTestIdempotencyStore();
        var body = new CreateConsentRequestBody(ObjectId: "pg.public.orders", Kind: "DATA");
        var hash = ConsentApiEndpoints.ComputeBodyHash(body);
        await store.SetIfNotExistsAsync("k1", new StoredIdempotentApiResponse(hash, StatusCodes.Status201Created, "application/json", legacyBody, "\"r1\""), TimeSpan.FromHours(1));
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(), Response = { Body = new System.IO.MemoryStream() } };

        var (hit, replay) = await ConsentApiEndpoints.TryReplayIdempotentAsync(context, store, "k1", hash, default);

        hit.ShouldBeTrue();
        replay.ShouldNotBeNull();
        await replay.ExecuteAsync(context);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status201Created);
        context.Response.Headers["Idempotent-Replayed"].ToString().ShouldBe("true");
        context.Response.Body.Position = 0;
        new System.IO.StreamReader(context.Response.Body).ReadToEnd().ShouldBe(legacyBody);
    }

    [Fact]
    public void Replay_BodyHash_ComputedOverRequestBytes()
    {
        var body = new CreateConsentRequestBody(ObjectId: "pg.public.orders", Kind: "DATA", GranteeRef: new GranteeRefDto("GROUP", "S-1-5-21-G"));
        var options = ApiJson.Apply(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var expected = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(body, options)));

        ConsentApiEndpoints.ComputeBodyHash(body).ShouldBe(expected);
        ConsentApiEndpoints.ComputeBodyHash(body with { GranteeRef = new GranteeRefDto("USER", "S-1-5-21-G") }).ShouldNotBe(expected);
    }
}
