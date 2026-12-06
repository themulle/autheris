namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.IO;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class ProcedureDefinitionLoaderTests
{
    private const string WriteYaml =
        "name: p\nprocedure: api.usp_W\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1002\n" +
        "result_table: sales.orders\ntables:\n  - sales.orders\noutputs:\n  - order_id\n";

    private static GatewayOptions Gateway(string provider, string dir) => new()
    {
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["procedures"] = new() { Provider = provider, ConnectionString = "Host=x;Database=y" }
            }
        },
        SqlEndpoints = new SqlEndpointsOptions
        {
            Procedures = new ProcedureEndpointsOptions
            {
                Enabled = true, ConnectionName = "procedures", Directory = dir, AllowedSchemas = ["api"], RequireDdlHashForDeclared = false
            }
        }
    };

    [Fact]
    [Trait("Category", "Security")]
    public void Loader_PostgreSqlWriteProcedure_Rejected_EvenWithProductBinding()
    {
        string dir = Path.Combine(Path.GetTempPath(), "autheris-proc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string file = Path.Combine(dir, "p.proc.yaml");
            File.WriteAllText(file, WriteYaml);
            var registry = new InMemoryProcedureRegistry();
            var loader = new ProcedureDefinitionLoader(registry, Options.Create(Gateway("PostgreSql", dir)));

            loader.TryLoadFile(file, dir).ShouldBeFalse();
            registry.TryGet("p", out _).ShouldBeFalse();
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CheckPolicy_PostgreSqlWriteProcedure_AdmittedOnlyWhenSyncFlagSet()
    {
        var loader = new ProcedureDefinitionLoader(new InMemoryProcedureRegistry(), Options.Create(Gateway("PostgreSql", "none")));
        var definition = TestProcedureYaml.Definition(WriteYaml);

        loader.CheckPolicy(definition).ShouldNotBeNull();
        loader.CheckPolicy(definition, admitPostgreSqlWrite: true).ShouldBeNull();
        loader.IsPostgreSqlSource(definition).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ErrorCodes_SqlState2D000_Rejected() =>
        Should.Throw<FormatException>(() => ProcedureDefinitionParser.ParseYaml(
            "name: p\nprocedure: api.usp_P\nresult_table: md.t\nerror_codes:\n  - sqlstate: 2D000\n    code: ABC\n    message: m\n", "x", false, 60));
}
