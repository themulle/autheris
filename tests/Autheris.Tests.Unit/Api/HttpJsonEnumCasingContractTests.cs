using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Serialization;
using Autheris.Application.Governance.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

namespace Autheris.Tests.Unit.Api;

/// <summary>Contract: HTTP JSON enums are UPPER_SNAKE strings, registered once globally; integers and unknown names are rejected.</summary>
public sealed class HttpJsonEnumCasingContractTests
{
    private sealed record Holder(AsyncJobState State);

    private sealed record Multi(ColumnAccessLevel Level);

    private static ServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddGatewayHttpJson();
        return services.BuildServiceProvider();
    }

    private static JsonSerializerOptions Registered(ServiceProvider sp) =>
        sp.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;

    [Fact]
    public void RegisteredHttpJsonOptions_SerializeAsyncJobState_AsUpperSnake()
    {
        using var sp = BuildProvider();
        JsonSerializer.Serialize(new Holder(AsyncJobState.Completed), Registered(sp)).ShouldBe("{\"state\":\"COMPLETED\"}");
    }

    [Fact]
    public void RegisteredHttpJsonOptions_SerializeDeclarativeDiffAction_AsUpperSnake()
    {
        using var sp = BuildProvider();
        var entry = new DeclarativeDiffEntry(DeclarativeDiffAction.Add, null, "g", "t", null, null, null);
        JsonSerializer.Serialize(entry, Registered(sp)).ShouldContain("\"action\":\"ADD\"");
    }

    [Fact]
    public void RegisteredHttpJsonOptions_SerializeColumnAccessLevel_AsUpperSnake()
    {
        using var sp = BuildProvider();
        JsonSerializer.Serialize(new Multi(ColumnAccessLevel.RowDependent), Registered(sp)).ShouldBe("{\"level\":\"ROW_DEPENDENT\"}");
        var state = new EffectiveColumnState("c", ColumnAccessLevel.Mask, "Masked");
        JsonSerializer.Serialize(state, Registered(sp)).ShouldContain("\"level\":\"MASK\"");
    }

    [Fact]
    public void RegisteredHttpJsonOptions_SerializeExplainRequestEnums_AsUpperSnake()
    {
        using var sp = BuildProvider();
        var json = JsonSerializer.Serialize(new ExplainRequest(null, "o", AccessOperation.ExecuteWrite), Registered(sp));
        json.ShouldContain("\"operation\":\"EXECUTE_WRITE\"");
    }

    [Fact]
    public void RegisteredHttpJsonOptions_KeyColumnDirection_StaysAscDesc()
    {
        using var sp = BuildProvider();
        JsonSerializer.Serialize(KeyColumnDirection.Ascending, Registered(sp)).ShouldBe("\"ASC\"");
        JsonSerializer.Serialize(KeyColumnDirection.Descending, Registered(sp)).ShouldBe("\"DESC\"");
    }

    [Theory]
    [InlineData("{\"state\":\"COMPLETED\"}")]
    [InlineData("{\"state\":\"completed\"}")]
    [InlineData("{\"state\":\"Completed\"}")]
    public void Deserialize_UpperSnake_CaseInsensitive_Succeeds(string json)
    {
        using var sp = BuildProvider();
        JsonSerializer.Deserialize<Holder>(json, Registered(sp))!.State.ShouldBe(AsyncJobState.Completed);
    }

    [Fact]
    public void Deserialize_MultiWordUpperSnake_Succeeds()
    {
        using var sp = BuildProvider();
        JsonSerializer.Deserialize<Multi>("{\"level\":\"ROW_DEPENDENT\"}", Registered(sp))!.Level.ShouldBe(ColumnAccessLevel.RowDependent);
    }

    [Fact]
    public void Deserialize_Integer_Throws()
    {
        using var sp = BuildProvider();
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Holder>("{\"state\":2}", Registered(sp)));
    }

    // SEC-1627-3
    [Trait("Category", "Security")]
    [Fact]
    public void Deserialize_IntegerValue_Throws()
    {
        using var sp = BuildProvider();
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Holder>("{\"state\":0}", Registered(sp)));
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Holder>("{\"state\":\"2\"}", Registered(sp)));
    }

    // SEC-1627-3
    [Trait("Category", "Security")]
    [Fact]
    public void Deserialize_UndefinedString_Throws()
    {
        using var sp = BuildProvider();
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Holder>("{\"state\":\"BOGUS\"}", Registered(sp)));
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<Holder>("{\"state\":\"\"}", Registered(sp)));
    }

    // SEC-1627-6
    [Trait("Category", "Security")]
    [Fact]
    public void ApplyEnumConverter_DoesNotChange_DefaultOptions()
    {
        var before = JsonSerializer.Serialize(new Holder(AsyncJobState.Failed), JsonSerializerOptions.Default);
        var options = ApiJson.Apply(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        JsonSerializer.Serialize(new Holder(AsyncJobState.Failed), options).ShouldContain("FAILED");

        JsonSerializer.Serialize(new Holder(AsyncJobState.Failed), JsonSerializerOptions.Default).ShouldBe(before);
        before.ShouldBe("{\"State\":3}");
        JsonSerializerOptions.Default.Converters.ShouldBeEmpty();
    }

    [Fact]
    public async Task ResultsOk_UsesRegisteredOptions()
    {
        using var sp = BuildProvider();
        var context = new DefaultHttpContext { RequestServices = sp };
        context.Response.Body = new MemoryStream();

        await Results.Ok(new Holder(AsyncJobState.Cancelled)).ExecuteAsync(context);

        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body);
        (await reader.ReadToEndAsync()).ShouldBe("{\"state\":\"CANCELLED\"}");
    }

    [Fact]
    public void Apply_IsIdempotent()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        ApiJson.Apply(options);
        ApiJson.Apply(options);

        options.Converters.Count.ShouldBe(1);
    }

    /// <summary>ToWire (used for parse and egress mapping) and the registered JSON converter must spell every member the same way.</summary>
    [Fact]
    public void ToWire_AgreesWithJsonConverter_ForEveryDomainAndApplicationEnum()
    {
        var options = ApiJson.Apply(new JsonSerializerOptions());
        var toWire = typeof(Autheris.Domain.Common.EnumWireFormat).GetMethod(nameof(Autheris.Domain.Common.EnumWireFormat.ToWire))!;
        var assemblies = new[]
        {
            typeof(AsyncJobState).Assembly,
            typeof(DeclarativeDiffAction).Assembly,
            typeof(ApiJson).Assembly
        };
        var checkedEnums = 0;
        var mismatches = new System.Collections.Generic.List<string>();

        foreach (var type in assemblies.SelectMany(a => a.GetExportedTypes()).Where(t => t.IsEnum).Distinct())
        {
            var hasOwnConverter = type.GetCustomAttributes(typeof(System.Text.Json.Serialization.JsonConverterAttribute), false).Length > 0
                || type.GetFields().Any(f => f.GetCustomAttributes(typeof(System.Text.Json.Serialization.JsonStringEnumMemberNameAttribute), false).Length > 0);
            if (hasOwnConverter)
            {
                continue;
            }

            var generic = toWire.MakeGenericMethod(type);
            foreach (var value in Enum.GetValues(type).Cast<object>().DistinctBy(v => Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture)))
            {
                var wire = (string)generic.Invoke(null, [value])!;
                var json = JsonSerializer.Serialize(value, type, options);
                if (json != "\"" + wire + "\"")
                {
                    mismatches.Add($"{type.FullName}.{value}: ToWire={wire}, json={json}");
                }
            }

            checkedEnums++;
        }

        checkedEnums.ShouldBeGreaterThan(20);
        mismatches.ShouldBeEmpty();
    }
}
