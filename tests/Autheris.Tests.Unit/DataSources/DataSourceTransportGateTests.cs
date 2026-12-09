namespace Autheris.Tests.Unit.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Issue #447 (SEC-ATR-01, SEC-ATR-08, SEC-ATR-09): the single fail-closed transport gate.</summary>
[Trait("Category", "Security")]
public sealed class DataSourceTransportGateTests
{
    public static TheoryData<DataSourceTransportFlags> SingleFlags => new()
    {
        DataSourceTransportFlags.WebSql, DataSourceTransportFlags.GraphQL, DataSourceTransportFlags.Rest, DataSourceTransportFlags.OData,
        DataSourceTransportFlags.Mcp, DataSourceTransportFlags.Trino
    };

    private static HierarchicalDataSourceOptionsResolver NewResolver(params (string Name, DataSourceTransportFlags? Flags)[] profiles) =>
        NewResolver(null, profiles);

    private static HierarchicalDataSourceOptionsResolver NewResolver(WebSqlOptions? webSql, params (string Name, DataSourceTransportFlags? Flags)[] profiles) =>
        new(
            new FixedMonitor<DataSourceConfigurationOptions>(new DataSourceConfigurationOptions
            {
                Profiles = profiles.ToDictionary(p => p.Name, p => new DataSourceProfileOptions { AllowedTransports = p.Flags }, StringComparer.OrdinalIgnoreCase)
            }),
            new FixedMonitor<GatewayOptions>(new GatewayOptions
            {
                WebSql = webSql ?? new WebSqlOptions(),
                DataSources = new SqlDataSourceOptions
                {
                    // every profile name and every mapping key is listed, so these tests exercise the transport checks, not enablement
                    Allowlist = [.. profiles.Select(p => p.Name), .. (webSql?.DataSourceMappings?.Keys ?? Enumerable.Empty<string>())]
                }
            }));

    [Theory]
    [MemberData(nameof(SingleFlags))]
    public void Decide_AllowsWhenFlagSet(DataSourceTransportFlags flag)
    {
        using var resolver = NewResolver(("src", flag));
        DataSourceTransportGate.Decide(resolver, "src", flag).Reason.ShouldBe(TransportDecisionReason.Allowed);
    }

    [Fact]
    public void Decide_DeniesWhenFlagMissing()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.GraphQL));
        DataSourceTransportGate.Decide(resolver, "src", DataSourceTransportFlags.WebSql).Reason.ShouldBe(TransportDecisionReason.FlagNotSet);
    }

    [Fact]
    public void Decide_DeniesUnknownSource()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.All));
        // not enabled: denied before any profile is looked at (the client sees the same answer as for an unknown source)
        DataSourceTransportGate.Decide(resolver, "other", DataSourceTransportFlags.WebSql).Reason.ShouldBe(TransportDecisionReason.SourceNotEnabled);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Decide_DeniesBlankName(string? name)
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.All));
        DataSourceTransportGate.Decide(resolver, name, DataSourceTransportFlags.WebSql).IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public void Decide_DeniesTransportNone()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.All));
        DataSourceTransportGate.Decide(resolver, "src", DataSourceTransportFlags.None).Reason.ShouldBe(TransportDecisionReason.TransportUnset);
    }

    [Theory]
    [InlineData(DataSourceTransportFlags.WebSql | DataSourceTransportFlags.GraphQL)]
    [InlineData(DataSourceTransportFlags.All)]
    [InlineData((DataSourceTransportFlags)(1 << 20))]
    public void Decide_DeniesMultiBitTransport(DataSourceTransportFlags transport)
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.All));
        DataSourceTransportGate.Decide(resolver, "src", transport).Reason.ShouldBe(TransportDecisionReason.InvalidTransport);
    }

    [Fact]
    public void Decide_DeniesWhenResolverThrows()
    {
        var resolver = Substitute.For<IDataSourceOptionsResolver>();
        resolver.IsEnabled(Arg.Any<string?>()).Returns(true);
        resolver.CanonicalName(Arg.Any<string?>()).Returns(call => call.Arg<string?>());
        resolver.TryResolve(Arg.Any<string?>(), out Arg.Any<Autheris.Domain.Options.DataSources.EffectiveDataSourceProfile>())
            .Returns(_ => throw new InvalidOperationException("boom"));

        DataSourceTransportGate.Decide(resolver, "src", DataSourceTransportFlags.WebSql).Reason.ShouldBe(TransportDecisionReason.EvaluationFailed);
    }

    [Fact]
    public async Task Gate_ResolverThrows_Denies()
    {
        var resolver = Substitute.For<IDataSourceOptionsResolver>();
        resolver.IsEnabled(Arg.Any<string?>()).Returns(true);
        resolver.TryResolve(Arg.Any<string?>(), out Arg.Any<Autheris.Domain.Options.DataSources.EffectiveDataSourceProfile>())
            .Returns(_ => throw new InvalidOperationException("boom"));
        resolver.CanonicalName(Arg.Any<string?>()).Returns(call => call.Arg<string?>());
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("src"));
        rig.Denials.Count.ShouldBe(1);
        rig.Denials[0].Reason.ShouldBe(TransportDecisionReason.EvaluationFailed);
    }

    [Fact]
    public async Task Ensure_UnknownAndDeniedThrowSameShape()
    {
        using var resolver = NewResolver(("known", DataSourceTransportFlags.GraphQL));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        var denied = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("known"));
        var unknown = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("known2"));

        denied.ErrorCode.ShouldBe("TRANSPORT_NOT_ALLOWED");
        unknown.ErrorCode.ShouldBe(denied.ErrorCode);
        unknown.GetType().ShouldBe(denied.GetType());
        unknown.Message.Replace("known2", "X").ShouldBe(denied.Message.Replace("known", "X"));
        rig.Denials.Select(d => d.Reason).ShouldBe([TransportDecisionReason.FlagNotSet, TransportDecisionReason.SourceNotEnabled]);
    }

    [Fact]
    public async Task Gate_UnknownBlankMappedPhysical_SameShapeAsDenied()
    {
        using var resolver = NewResolver(Mapping("alias", "physical"), ("physical", DataSourceTransportFlags.GraphQL));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        foreach (var name in new string?[] { "alias", "physical", "nope", "", null })
        {
            var ex = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync(name));
            ex.ErrorCode.ShouldBe("TRANSPORT_NOT_ALLOWED");
        }
    }

    [Fact]
    public async Task EnsureAll_OneDeniedDeniesAll_NoPartialAudit()
    {
        using var resolver = NewResolver(("s", DataSourceTransportFlags.GraphQL), ("t", DataSourceTransportFlags.All));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAllAsync(["t", "s", "t"]));

        rig.Denials.Count.ShouldBe(1);
        rig.Denials[0].LogicalName.ShouldBe("s");
        await Should.NotThrowAsync(() => rig.Gate.EnsureAllAsync(["t"]));
        rig.Denials.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Ensure_CanonicalisesMappedName()
    {
        using var resolver = NewResolver(Mapping("alias", "physical"), ("physical", DataSourceTransportFlags.GraphQL), ("alias", DataSourceTransportFlags.All));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        // the mapped (physical) profile decides, not the profile that happens to carry the logical name
        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("alias"));
        rig.Denials[0].CanonicalName.ShouldBe("physical");
    }

    [Fact]
    public async Task Ensure_MessageNamesLogicalNotPhysicalSource()
    {
        using var resolver = NewResolver(Mapping("sales", "secret_physical_key"), ("secret_physical_key", DataSourceTransportFlags.GraphQL));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        var ex = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("sales"));

        ex.Message.ShouldBe("Access to data source 'sales' is not allowed over transport 'WebSql'.");
        ex.Message.ShouldNotContain("secret_physical_key");
    }

    [Fact]
    public async Task Gate_ControlCharsAndLongName_Sanitised()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.GraphQL));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);
        var evil = "a\r\nb\u0000" + new string('x', 500);

        var ex = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync(evil));

        ex.Message.ShouldNotContain("\r");
        ex.Message.ShouldNotContain("\n");
        ex.Message.ShouldNotContain("\0");
        ex.Message.Length.ShouldBeLessThan(260);
        TransportNotAllowedException.SanitizeName(evil).Length.ShouldBe(TransportNotAllowedException.MaxNameLength);
    }

    [Fact]
    public async Task Ensure_UnsetIngress_Denies()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.All));
        var rig = new Rig(resolver, DataSourceTransportFlags.None);

        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("src"));
        rig.Denials[0].Reason.ShouldBe(TransportDecisionReason.TransportUnset);
        rig.Gate.IsAllowed("src").ShouldBeFalse();
    }

    [Fact]
    public async Task Ensure_AllowedTransport_DoesNotAuditOrThrow()
    {
        using var resolver = NewResolver(("src", DataSourceTransportFlags.WebSql));
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        await Should.NotThrowAsync(() => rig.Gate.EnsureAsync("src"));
        rig.Gate.IsAllowed("src").ShouldBeTrue();
        rig.Denials.ShouldBeEmpty();
    }

    // ---- enablement (issue 1640) ----

    private static HierarchicalDataSourceOptionsResolver NewEnablementResolver(
        string[] allowlist,
        string? defaultSource = "main",
        Dictionary<string, string>? mappings = null,
        params (string Name, DataSourceTransportFlags? Flags)[] profiles) =>
        new(
            new FixedMonitor<DataSourceConfigurationOptions>(new DataSourceConfigurationOptions
            {
                Profiles = profiles.ToDictionary(p => p.Name, p => new DataSourceProfileOptions { AllowedTransports = p.Flags }, StringComparer.OrdinalIgnoreCase)
            }),
            new FixedMonitor<GatewayOptions>(new GatewayOptions
            {
                WebSql = new WebSqlOptions
                {
                    DefaultDataSourceName = defaultSource ?? string.Empty,
                    DataSourceMappings = new Dictionary<string, string>(mappings ?? [], StringComparer.OrdinalIgnoreCase)
                },
                DataSources = new SqlDataSourceOptions { Allowlist = [.. allowlist] }
            }));

    [Fact]
    public async Task DisabledSource_DeniedWithSourceNotEnabledAudit_SameExceptionAsUnknown()
    {
        using var resolver = NewEnablementResolver(["listed"], profiles: [("listed", DataSourceTransportFlags.All), ("hidden", DataSourceTransportFlags.All)]);
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        var disabled = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("hidden"));
        var unknown = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("zzzzzz"));

        disabled.ErrorCode.ShouldBe(unknown.ErrorCode);
        disabled.GetType().ShouldBe(unknown.GetType());
        disabled.Message.Replace("hidden", "X").ShouldBe(unknown.Message.Replace("zzzzzz", "X"));
        rig.Denials.Select(d => d.Reason).ShouldBe([TransportDecisionReason.SourceNotEnabled, TransportDecisionReason.SourceNotEnabled]);
        rig.Denials[0].LogicalName.ShouldBe("hidden");
    }

    /// <summary>#1772: only an unknown or disabled source is marked as not usable; a transport refusal of an enabled source is not.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task SourceNotUsable_MarksOnlyUnknownAndDisabledSources()
    {
        using var resolver = NewEnablementResolver(
            ["listed", "odata_off"],
            profiles: [("listed", DataSourceTransportFlags.All), ("odata_off", DataSourceTransportFlags.GraphQL), ("hidden", DataSourceTransportFlags.All)]);
        var rig = new Rig(resolver, DataSourceTransportFlags.OData);

        (await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureCatalogSourceAsync("hidden"))).SourceNotUsable.ShouldBeTrue();
        (await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("zzzzzz"))).SourceNotUsable.ShouldBeTrue();
        (await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureCatalogSourceAsync("odata_off"))).SourceNotUsable.ShouldBeFalse();
        await rig.Gate.EnsureCatalogSourceAsync("listed");
    }

    [Fact]
    public async Task DisabledLogicalName_MappedToEnabledKey_Denied()
    {
        // the physical key is enabled and has a permissive profile, but the logical name that maps to it is not enabled
        using var resolver = NewEnablementResolver(
            ["physical"],
            mappings: new Dictionary<string, string> { ["alias"] = "physical" },
            profiles: [("physical", DataSourceTransportFlags.All)]);
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("alias"));

        rig.Denials[0].Reason.ShouldBe(TransportDecisionReason.SourceNotEnabled);
        rig.Denials[0].CanonicalName.ShouldBeEmpty();
        rig.Gate.IsAllowed("alias").ShouldBeFalse();
    }

    internal static FixedMonitor<GatewayOptions> EnablingMonitor(params string[] enabled) =>
        new(new GatewayOptions { DataSources = new SqlDataSourceOptions { Allowlist = [.. enabled] } });

    [Fact]
    public void DisabledSource_NeverReachesCanonicalOrResolve()
    {
        var resolver = new SpyResolver { Enabled = false };

        DataSourceTransportGate.Decide(resolver, "hidden", DataSourceTransportFlags.WebSql).Reason.ShouldBe(TransportDecisionReason.SourceNotEnabled);
        DataSourceTransportGate.Decide(resolver, "hidden", DataSourceTransportFlags.WebSql, catalogKnown: true).Reason.ShouldBe(TransportDecisionReason.SourceNotEnabled);

        resolver.IsEnabledCalls.ShouldBe(["hidden", "hidden"]);
        resolver.CanonicalCalls.ShouldBe(0);
        resolver.TryResolveCalls.ShouldBe(0);
        resolver.ResolveCalls.ShouldBe(0);
    }

    [Fact]
    public void IsEnabled_IsJudgedOnTheUncanonicalisedName()
    {
        var resolver = new SpyResolver { Enabled = true };

        DataSourceTransportGate.Decide(resolver, "Logical", DataSourceTransportFlags.WebSql).IsAllowed.ShouldBeTrue();

        resolver.IsEnabledCalls.ShouldBe(["Logical"]);
    }

    [Fact]
    public void IsEnabledThrows_DeniedAsEvaluationFailed()
    {
        var resolver = new SpyResolver { EnabledThrows = true };

        DataSourceTransportGate.Decide(resolver, "src", DataSourceTransportFlags.WebSql).Reason.ShouldBe(TransportDecisionReason.EvaluationFailed);
        DataSourceTransportGate.Decide(resolver, "src", DataSourceTransportFlags.WebSql, catalogKnown: true).Reason.ShouldBe(TransportDecisionReason.EvaluationFailed);
    }

    [Fact]
    public async Task NullResolver_Denied()
    {
        DataSourceTransportGate.Decide(null!, "src", DataSourceTransportFlags.WebSql).IsAllowed.ShouldBeFalse();
        Should.Throw<ArgumentNullException>(() => new DataSourceTransportGate(new IngressTransportContext(), null!, new CapturingRecorder([])));
        await Task.CompletedTask;
    }

    [Theory]
    [InlineData("HIDDEN")]
    [InlineData("Hidden")]
    [InlineData(" hidden")]
    [InlineData("hidden ")]
    [InlineData("hid\u0000den")]
    [InlineData("alias")]
    [InlineData("ALIAS")]
    public async Task CaseAndAliasVariants_OfDisabledSource_Denied(string name)
    {
        // "alias" maps to the enabled and permissive "physical", but only exact logical names in the list are enabled
        using var resolver = NewEnablementResolver(
            ["physical", "listed"],
            mappings: new Dictionary<string, string> { ["alias"] = "physical" },
            profiles: [("physical", DataSourceTransportFlags.All), ("hidden", DataSourceTransportFlags.All)]);
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync(name));
        rig.Gate.IsAllowed(name).ShouldBeFalse();
        rig.Denials[0].Reason.ShouldBe(TransportDecisionReason.SourceNotEnabled);
    }

    [Fact]
    public async Task DisabledSource_CatalogKnownWithoutProfile_Denied()
    {
        using var resolver = NewEnablementResolver(["listed"]);
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        // a listed catalog source without a profile inherits Defaults; an unlisted one is denied
        await Should.NotThrowAsync(() => rig.Gate.EnsureCatalogSourceAsync("listed"));
        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureCatalogSourceAsync("catalog_only"));
        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureCatalogSourcesAsync(["listed", "catalog_only"]));
        rig.Denials.Select(d => d.Reason).ShouldAllBe(r => r == TransportDecisionReason.SourceNotEnabled);
    }

    [Fact]
    public async Task ProductSource_CatalogKnownOnly_Exempt()
    {
        using var resolver = NewEnablementResolver([]);
        var rig = new Rig(resolver, DataSourceTransportFlags.Rest);

        await Should.NotThrowAsync(() => rig.Gate.EnsureCatalogSourceAsync(Autheris.Application.Products.ProductSource.Name));
        await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync(Autheris.Application.Products.ProductSource.Name));
    }

    [Fact]
    public async Task DisabledResponse_DoesNotContainSourceNotEnabledText()
    {
        using var resolver = NewEnablementResolver([]);
        var rig = new Rig(resolver, DataSourceTransportFlags.WebSql);

        var ex = await Should.ThrowAsync<TransportNotAllowedException>(() => rig.Gate.EnsureAsync("hidden"));

        ex.Message.ShouldNotContain("SourceNotEnabled", Case.Insensitive);
        ex.Message.ShouldNotContain("not enabled", Case.Insensitive);
        ex.Message.ShouldNotContain("disabled", Case.Insensitive);
        ex.ErrorCode.ShouldBe("TRANSPORT_NOT_ALLOWED");
    }

    private sealed class SpyResolver : IDataSourceOptionsResolver
    {
        public bool Enabled { get; init; }

        public bool EnabledThrows { get; init; }

        public List<string?> IsEnabledCalls { get; } = [];

        public int CanonicalCalls { get; private set; }

        public int TryResolveCalls { get; private set; }

        public int ResolveCalls { get; private set; }

        private static readonly EffectiveDataSourceProfile Profile = new HierarchicalDataSourceOptionsResolver(
            new FixedMonitor<DataSourceConfigurationOptions>(new DataSourceConfigurationOptions())).Resolve(null) with { AllowedTransports = DataSourceTransportFlags.All };

        public bool IsEnabled(string? logicalName)
        {
            IsEnabledCalls.Add(logicalName);
            return EnabledThrows ? throw new InvalidOperationException("boom") : Enabled;
        }

        public string CanonicalName(string? dataSourceName)
        {
            CanonicalCalls++;
            return dataSourceName ?? string.Empty;
        }

        public bool TryResolve(string? dataSourceName, out EffectiveDataSourceProfile profile)
        {
            TryResolveCalls++;
            profile = Profile;
            return true;
        }

        public EffectiveDataSourceProfile Resolve(string? dataSourceName)
        {
            ResolveCalls++;
            return Profile;
        }
    }

    private static WebSqlOptions Mapping(string logical, string physical) => new()
    {
        DataSourceMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [logical] = physical }
    };

    private sealed class Rig
    {
        public Rig(IDataSourceOptionsResolver resolver, DataSourceTransportFlags ingress)
        {
            var context = new IngressTransportContext();
            if (ingress != DataSourceTransportFlags.None)
            {
                context.Set(ingress);
            }

            Gate = new DataSourceTransportGate(context, resolver, new CapturingRecorder(Denials));
        }

        public List<TransportDenial> Denials { get; } = [];

        public DataSourceTransportGate Gate { get; }
    }

    private sealed class CapturingRecorder(List<TransportDenial> sink) : ITransportDenialRecorder
    {
        public Task RecordDenialAsync(TransportDenial denial, CancellationToken ct = default)
        {
            sink.Add(denial);
            return Task.CompletedTask;
        }
    }

    internal sealed class FixedMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;

        public T Get(string? name) => value;

        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    [Theory]
    [InlineData("ArrowFlight")]
    [InlineData("WebSql, ArrowFlight")]
    public void ArrowFlight_transport_value_fails_startup(string transportValue)
    {
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:DataSources:Profiles:src:AllowedTransports"] = transportValue
            })
            .Build();

        var section = configuration.GetSection("Gateway:DataSources");
        var validator = new Autheris.Api.Configuration.Validation.DataSourceTransportRawValueValidator(section);
        var result = validator.Validate(null, new DataSourceConfigurationOptions());

        result.Failed.ShouldBeTrue();
        result.FailureMessage.ShouldContain("ArrowFlight");
        result.FailureMessage.ShouldContain("removed");
    }
}
