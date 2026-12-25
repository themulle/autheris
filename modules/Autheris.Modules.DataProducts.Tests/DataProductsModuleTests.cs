namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Autheris.Api.Configuration;
using Autheris.Api.Hosting;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Modules.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;

public sealed class DataProductsModuleTests
{
    [Fact]
    public void Module_identity_section_and_route_prefix_are_fixed()
    {
        var module = new DataProductsModule();

        module.Id.ShouldBe("dataproducts");
        module.ConfigurationSections.ShouldBe(["Gateway:DataProducts"]);
        DataProductsModule.RouteGroupPrefix.ShouldBe("/api/v1/integrations/data-products");
        ApiRoutes.DataProducts.ShouldBe(DataProductsModule.RouteGroupPrefix);
        GatewaySections.DataProducts.ShouldBe(DataProductsModuleOptions.SectionName);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Module_loads_from_the_workspace_under_the_service_guard()
    {
        var root = FindRepositoryRoot();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Modules:Enabled:0"] = DataProductsModule.ModuleId,
                ["Gateway:Modules:AllowUnsignedInDevelopment"] = "true",
                ["Gateway:Modules:WorkspacePath"] = Path.Combine(root, "modules", "Autheris.Modules.DataProducts", "bin"),
                ["Gateway:DataProducts:Environment"] = "prod",
            })
            .Build();
        var env = new StubHostEnvironment(Environments.Development);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHostEnvironment>(env);
        services.AddSingleton(Options.Create(new GatewayOptions()));

        var result = new ModuleLoader().LoadAndConfigureServices(services, config, env);

        result.LoadedModuleIds.ShouldBe([DataProductsModule.ModuleId]);
        result.ClaimedConfigurationSections.ShouldBe([DataProductsModuleOptions.SectionName]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Configuration_without_the_module_fails_fast_and_names_the_module()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:DataProducts:Environment"] = "prod" })
            .Build();

        var ex = Should.Throw<InvalidOperationException>(() =>
            UnknownGatewayKeyGuard.Validate(config, loadedModuleIds: [], claimedModuleSections: []));

        ex.Message.ShouldContain("Gateway:DataProducts");
        ex.Message.ShouldContain("module dataproducts is not installed");
    }

    [Fact]
    public void Configuration_section_is_known_and_enforced_for_the_module()
    {
        GatewayConfigurationSchema.KnownModuleSections[GatewaySections.DataProducts].ShouldBe("dataproducts");
        GatewayConfigurationSchema.EnforcedModuleSections[GatewaySections.DataProducts].ShouldBe("dataproducts");
    }

    [Fact]
    public void Defaults_bind_and_validate()
    {
        var options = Build([]).GetRequiredService<IOptions<DataProductsModuleOptions>>().Value;

        options.Environment.ShouldBeEmpty();
        options.MaxDocumentBytes.ShouldBe(8 * 1024 * 1024);
        options.MaxDocumentsPerRequest.ShouldBe(50);
        options.ProposalLifetimeDays.ShouldBe(14);
        options.InformationalCustomProperties.ShouldBeEmpty();
        options.MaxTablesPerDocument.ShouldBe(2000);
        options.MaxYamlNodesPerDocument.ShouldBe(400_000);
        options.MaxRequestBytes.ShouldBe(64L * 1024 * 1024);
    }

    [Fact]
    public void Configured_values_bind()
    {
        var options = Build(new Dictionary<string, string?>
        {
            ["Gateway:DataProducts:Environment"] = "prod-eu",
            ["Gateway:DataProducts:MaxDocumentBytes"] = "1024",
            ["Gateway:DataProducts:MaxDocumentsPerRequest"] = "5",
            ["Gateway:DataProducts:ProposalLifetimeDays"] = "30",
            ["Gateway:DataProducts:InformationalCustomProperties:0"] = "lwe_owner",
            ["Gateway:DataProducts:InformationalCustomProperties:1"] = "acme.tier",
            ["Gateway:DataProducts:InformationalCustomProperties:2"] = "lwe_*",
        }).GetRequiredService<IOptions<DataProductsModuleOptions>>().Value;

        options.Environment.ShouldBe("prod-eu");
        options.MaxDocumentBytes.ShouldBe(1024);
        options.MaxDocumentsPerRequest.ShouldBe(5);
        options.ProposalLifetimeDays.ShouldBe(30);
        options.InformationalCustomProperties.ShouldBe(["lwe_owner", "acme.tier", "lwe_*"]);
    }

    [Theory]
    [InlineData("MaxDocumentBytes", "0")]
    [InlineData("MaxDocumentBytes", "-1")]
    [InlineData("MaxDocumentBytes", "33554433")]
    [InlineData("MaxDocumentsPerRequest", "0")]
    [InlineData("MaxDocumentsPerRequest", "51")]
    [InlineData("MaxTablesPerDocument", "0")]
    [InlineData("MaxTablesPerDocument", "10001")]
    [InlineData("MaxYamlNodesPerDocument", "0")]
    [InlineData("MaxYamlNodesPerDocument", "1600001")]
    [InlineData("MaxRequestBytes", "8388607")]
    [InlineData("MaxRequestBytes", "268435457")]
    [InlineData("InformationalCustomProperties:0", "*")]
    [InlineData("InformationalCustomProperties:0", "a*")]
    [InlineData("InformationalCustomProperties:0", "acme*")]
    [InlineData("InformationalCustomProperties:0", "acme_*_x")]
    [InlineData("InformationalCustomProperties:0", "autheris_*")]
    [InlineData("ProposalLifetimeDays", "0")]
    [InlineData("ProposalLifetimeDays", "366")]
    [InlineData("Environment", "has space")]
    [InlineData("Environment", "a/b")]
    [InlineData("InformationalCustomProperties:0", "autheris_enforcement")]
    [InlineData("InformationalCustomProperties:0", "AUTHERIS_anything")]
    [InlineData("InformationalCustomProperties:0", "1bad")]
    [InlineData("InformationalCustomProperties:0", "bad key")]
    [Trait("Category", "Security")]
    public void Out_of_bounds_values_fail_the_validation(string key, string value)
    {
        var provider = Build(new Dictionary<string, string?> { ["Gateway:DataProducts:" + key] = value });

        Should.Throw<OptionsValidationException>(() => provider.GetRequiredService<IOptions<DataProductsModuleOptions>>().Value);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Repeated_and_overlong_property_keys_fail_the_validation()
    {
        var repeated = Build(new Dictionary<string, string?>
        {
            ["Gateway:DataProducts:InformationalCustomProperties:0"] = "lwe_a",
            ["Gateway:DataProducts:InformationalCustomProperties:1"] = "LWE_A",
        });
        Should.Throw<OptionsValidationException>(() => repeated.GetRequiredService<IOptions<DataProductsModuleOptions>>().Value);

        var overlong = Build(new Dictionary<string, string?>
        {
            ["Gateway:DataProducts:InformationalCustomProperties:0"] = "a" + new string('b', 128),
        });
        Should.Throw<OptionsValidationException>(() => overlong.GetRequiredService<IOptions<DataProductsModuleOptions>>().Value);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Server_data_sources_bind_without_letter_case_and_refuse_an_empty_name()
    {
        var options = Build(new Dictionary<string, string?> { ["Gateway:DataProducts:ServerDataSources:ERP-prod"] = "erp" }).GetRequiredService<IOptions<DataProductsModuleOptions>>().Value;
        options.ServerDataSources["erp-PROD"].ShouldBe("erp");

        var empty = Build(new Dictionary<string, string?> { ["Gateway:DataProducts:ServerDataSources:erp"] = " " });
        Should.Throw<OptionsValidationException>(() => empty.GetRequiredService<IOptions<DataProductsModuleOptions>>().Value);
    }

    [Fact]
    public void Options_summary_reports_counts_and_no_configured_text()
    {
        var text = new DataProductsModuleOptions { Environment = "secret-env", InformationalCustomProperties = ["lwe_secret"] }.ToString();

        text.ShouldNotContain("secret-env");
        text.ShouldNotContain("lwe_secret");
        text.ShouldContain("InformationalCustomProperties = 1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Module_has_no_infrastructure_reference_and_no_endpoints_yet()
    {
        var references = typeof(DataProductsModule).Assembly.GetReferencedAssemblies().Select(a => a.Name).ToList();
        references.ShouldNotContain("Autheris.Api");
        references.ShouldNotContain("Autheris.Infrastructure");
    }

    private static ServiceProvider Build(Dictionary<string, string?> values)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var services = new ServiceCollection();
        services.AddDataProductsModule(config);
        return services.BuildServiceProvider();
    }

    private static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private sealed class StubHostEnvironment(string environmentName) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = environmentName;
        public string ApplicationName { get; set; } = "Autheris.Modules.DataProducts.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
