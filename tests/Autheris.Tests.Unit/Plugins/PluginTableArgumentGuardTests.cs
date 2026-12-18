namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Plugins;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1930 (SEC-1930-3): a declared plugin table hands only declared, validated arguments to its plugin.</summary>
public sealed class PluginTableArgumentGuardTests
{
    private static readonly TableIdentifier TableId = new("ext", "weather", "forecast");

    private static TableMetadata DeclaredTable() => new()
    {
        Identifier = TableId,
        Table = new Table
        {
            DataSourceType = DataSourceType.HttpPlugin,
            PluginName = "Recorder",
            HttpEndpoint = new HttpEndpointDescriptor
            {
                Name = "Recorder",
                Parameters =
                [
                    new HttpEndpointParameter("city", HttpParameterLocation.Query, "string", Required: true),
                    new HttpEndpointParameter("days", HttpParameterLocation.Query, "integer"),
                    new HttpEndpointParameter("ratio", HttpParameterLocation.Query, "number"),
                    new HttpEndpointParameter("live", HttpParameterLocation.Query, "boolean"),
                    new HttpEndpointParameter("day", HttpParameterLocation.Query, "date"),
                    new HttpEndpointParameter("cities", HttpParameterLocation.Query, "array", Format: "string")
                ]
            }
        },
        Columns = [new TableColumn { ColumnName = "city", DataType = "string" }]
    };

    private static Dictionary<string, object?> Args(params (string Key, object? Value)[] items) =>
        items.ToDictionary(i => i.Key, i => i.Value, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Bind_NormalizesDeclaredArguments()
    {
        var bound = PluginTableArguments.Bind(
            DeclaredTable(),
            Args(("CITY", "Berlin"), ("days", "3"), ("ratio", 1.5m), ("live", "true"), ("day", "2026-12-17"), ("cities", new[] { "a", "b" })));

        bound["city"].ShouldBe("Berlin");
        bound["days"].ShouldBe(3L);
        bound["ratio"].ShouldBe(1.5d);
        bound["live"].ShouldBe(true);
        bound["day"].ShouldBe(new DateOnly(2026, 12, 17));
        bound["cities"].ShouldBe(new object[] { "a", "b" });
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Bind_DropsUndeclaredArguments()
    {
        var bound = PluginTableArguments.Bind(DeclaredTable(), Args(("city", "Berlin"), ("tenant_id", "other"), ("__sql", "DROP")));

        bound.Keys.ShouldBe(["city"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Bind_MissingRequiredArgument_Throws()
    {
        Should.Throw<HttpRequiredArgumentMissingException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("days", 1))));
        Should.Throw<HttpRequiredArgumentMissingException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("city", ""))));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Bind_ControlCharacters_AreRefused_WithoutEchoingTheValue()
    {
        var ex = Should.Throw<SecurityException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("city", "Ber\nlin-secret"))));

        ex.Message.ShouldNotContain("secret");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("days", "three")]
    [InlineData("ratio", "NaN")]
    [InlineData("live", "yes")]
    [InlineData("day", "17.12.2026")]
    public void Bind_WrongType_IsRefused(string name, string value)
    {
        Should.Throw<GatewayInvalidQueryException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("city", "x"), (name, value))));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Bind_ListForScalar_TooLongValue_AndTooManyValues_AreRefused()
    {
        Should.Throw<GatewayInvalidQueryException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("city", new[] { "a", "b" }))));
        Should.Throw<GatewayInvalidQueryException>(() => PluginTableArguments.Bind(DeclaredTable(), Args(("city", new string('x', PluginTableArguments.MaxValueLength + 1)))));
        Should.Throw<GatewayInvalidQueryException>(() => PluginTableArguments.Bind(
            DeclaredTable(),
            Args(("city", "x"), ("cities", Enumerable.Range(0, HttpEndpointParameterRules.MaxRepeatedValues + 1).Select(i => (object)i.ToString()).ToArray()))));
    }

    [Fact]
    public void Bind_UndeclaredPluginTable_KeepsArguments()
    {
        var legacy = DeclaredTable() with { Table = DeclaredTable().Table with { HttpEndpoint = null } };
        var args = Args(("anything", "x"));

        PluginTableArguments.Bind(legacy, args).ShouldBeSameAs(args);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Executor_HandsOnlyBoundArguments_AndNeverCallsPluginWhenRequiredIsMissing()
    {
        var recorder = new RecordingPlugin();
        var manager = Substitute.For<IPluginManager>();
        manager.GetPlugin("Recorder").Returns(recorder);
        var executor = new PluginHttpDataSourceExecutor(manager, Substitute.For<IHttpClientFactory>(), Substitute.For<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>(), NullLogger<PluginHttpDataSourceExecutor>.Instance);
        var decision = TableAccessDecision.Allowed(TableId, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);

        await executor.ExecuteAsync(new DataSourceExecutionContext("ext", DeclaredTable(), new ClaimsPrincipal(), decision, Args(("city", "Berlin"), ("role", "admin")), []));
        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() =>
            executor.ExecuteAsync(new DataSourceExecutionContext("ext", DeclaredTable(), new ClaimsPrincipal(), decision, Args(("role", "admin")), [])));

        recorder.Calls.ShouldBe(1);
        recorder.LastArguments!.Keys.ShouldBe(["city"]);
    }

    private sealed class RecordingPlugin : IHttpDataSourcePlugin
    {
        public string Name => "Recorder";
        public int Calls { get; private set; }
        public IReadOnlyDictionary<string, object?>? LastArguments { get; private set; }

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
        {
            Calls++;
            LastArguments = context.Arguments;
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([]);
        }
    }
}
