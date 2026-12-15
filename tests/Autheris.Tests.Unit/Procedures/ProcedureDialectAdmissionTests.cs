namespace Autheris.Tests.Unit.Procedures;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using Autheris.Api.Extensions.DependencyInjection.StartupChecks;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>SEC-PROC-05: closed dialect set (SQL Server, PostgreSQL, Databricks) at host start and per loaded definition.</summary>
public sealed class ProcedureDialectAdmissionTests
{
    private const string Secret = "Server=db;Password=SuperSecretValue";

    private static GatewayOptions Options(bool enabled, string provider, string[]? allowed = null, bool withConnection = true)
    {
        var connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase);
        if (withConnection)
        {
            connections["procedures"] = new DataSourceConnectionOptions { Provider = provider, ConnectionString = Secret };
        }

        foreach (string name in allowed ?? [])
        {
            connections[name] = new DataSourceConnectionOptions { Provider = "Databricks", ConnectionString = Secret };
        }

        return new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Connections = connections },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions { Enabled = enabled, ConnectionName = "procedures", AllowedDataSources = [.. allowed ?? []] }
            }
        };
    }

    private static void RunCheck(GatewayOptions options)
    {
        IHostEnvironment env = new TestHostEnvironment("Development");
        ProcedureStartupChecks.DialectAdmission(new StartupCheckContext(options, env, _ => null, null));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Oracle")]
    [InlineData("Databricks")]
    [InlineData("Sqlite")]
    [InlineData("NoSuchEngine")]
    public void Startup_ConnectionOracle_FailsHostStart(string provider)
    {
        // SEC-PROC-05: Oracle, a Databricks source without its Databricks section and an unresolvable dialect are refused; the text names
        // the source, not the secret.
        var ex = Should.Throw<ValidationException>(() => RunCheck(Options(true, provider)));
        ex.Message.ShouldBe("Stored procedure endpoints support SQL Server, PostgreSQL and Databricks only (data source 'procedures').");
        ex.Message.ShouldNotContain("SuperSecretValue");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Startup_AllowedDataSourceDatabricks_FailsHostStart()
    {
        var ex = Should.Throw<ValidationException>(() => RunCheck(Options(true, "SqlServer", ["lake"])));
        ex.Message.ShouldBe("Stored procedure endpoints support SQL Server, PostgreSQL and Databricks only (data source 'lake').");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Startup_MissingConnection_FailsHostStart()
    {
        var ex = Should.Throw<ValidationException>(() => RunCheck(Options(true, "", withConnection: false)));
        ex.Message.ShouldContain("(data source 'procedures')");
    }

    [Theory]
    [InlineData("SqlServer")]
    [InlineData("PostgreSql")]
    public void Startup_SqlServerAndPostgreSql_Accepted(string provider) =>
        Should.NotThrow(() => RunCheck(Options(true, provider)));

    [Fact]
    public void Startup_Disabled_NoCheck() =>
        Should.NotThrow(() => RunCheck(Options(false, "Oracle", ["lake"])));

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Oracle", "procedure", false)]
    [InlineData("Databricks", "tvf", false)]
    [InlineData("SqlServer", "procedure", true)]
    [InlineData("PostgreSql", "tvf", true)]
    public void Load_DefinitionWithUnsupportedDialect_Rejected(string provider, string kind, bool registered)
    {
        // SEC-PROC-05: the loader repeats the admission, so a definition added later cannot widen the set.
        string dir = Path.Combine(Path.GetTempPath(), "autheris-proc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var gateway = Options(true, provider);
            gateway = new GatewayOptions
            {
                DataSources = gateway.DataSources,
                SqlEndpoints = new SqlEndpointsOptions
                {
                    Procedures = new ProcedureEndpointsOptions
                    {
                        Enabled = true, ConnectionName = "procedures", Directory = dir, AllowedSchemas = ["api"], RequireDdlHashForDeclared = false
                    }
                }
            };
            string file = Path.Combine(dir, "p.proc.yaml");
            File.WriteAllText(file, $"name: p\nprocedure: api.usp_P\nkind: {kind}\nresult_table: sales.orders\ntables:\n  - sales.orders\noutputs:\n  - order_id\n");
            var registry = new InMemoryProcedureRegistry();
            var loader = new ProcedureDefinitionLoader(registry, Microsoft.Extensions.Options.Options.Create(gateway));

            loader.TryLoadFile(file, dir).ShouldBe(registered);
            registry.TryGet("p", out _).ShouldBe(registered);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Load_PostgreSqlProcedureKind_Rejected()
    {
        var options = Options(true, "PostgreSql");
        ProcedureConnectionProvider.CheckAdmission(options, "procedures", ProcedureKind.Procedure).ShouldNotBeNull();
        ProcedureConnectionProvider.CheckAdmission(options, "procedures", ProcedureKind.TableValuedFunction).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(Options(true, "SqlServer"), "procedures", ProcedureKind.Procedure).ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ProcedureKind.Procedure)]
    [InlineData(ProcedureKind.TableValuedFunction)]
    public void Admission_WriteOnPostgreSql_RejectedWithFixedText(ProcedureKind kind)
    {
        // write procedure products are not supported on PostgreSQL: one fixed text, decided from configuration only
        var rejection = ProcedureConnectionProvider.CheckAdmission(Options(true, "PostgreSql"), "procedures", kind, ProcedureMode.Write);

        rejection.ShouldBe(ProcedureConnectionProvider.WriteDialectUnsupportedMessage);
        rejection!.ShouldNotContain("'procedures'");
        rejection!.ShouldNotContain("SuperSecretValue");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Admission_WriteOnSqlServerAndReadOnPostgreSql_Unchanged()
    {
        ProcedureConnectionProvider.CheckAdmission(Options(true, "SqlServer"), "procedures", ProcedureKind.Procedure, ProcedureMode.Write).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(Options(true, "PostgreSql"), "procedures", ProcedureKind.TableValuedFunction, ProcedureMode.Read).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(Options(true, "Oracle"), "procedures", ProcedureKind.Procedure, ProcedureMode.Write)
            .ShouldBe(ProcedureConnectionProvider.UnsupportedDialectMessage("procedures"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("procedure")]
    [InlineData("tvf")]
    public void Load_PostgreSqlWriteBoundToProduct_Rejected(string kind)
    {
        // a directory file bound to a product (schema + product_owner) passes the binding rule and must still be refused
        var gateway = new GatewayOptions
        {
            DataSources = Options(true, "PostgreSql").DataSources,
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "procedures", AllowedSchemas = ["api"], RequireDdlHashForDeclared = false }
            }
        };
        var loader = new ProcedureDefinitionLoader(new InMemoryProcedureRegistry(), Microsoft.Extensions.Options.Options.Create(gateway));
        var definition = TestProcedureYaml.Definition(
            $"name: w\nprocedure: api.usp_W\nkind: {kind}\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1001\nresult_table: sales.orders\ntables:\n  - sales.orders\noutputs:\n  - order_id\n");

        loader.CheckPolicy(definition).ShouldBe(ProcedureConnectionProvider.WriteDialectUnsupportedMessage);
    }
    private static GatewayOptions DatabricksOptions(string catalog = "main") => new()
    {
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["procedures"] = new()
                {
                    Provider = "Databricks",
                    Databricks = new DatabricksDataSourceOptions { Host = "adb-123.azuredatabricks.net", WarehouseId = "wh-1", Catalog = catalog }
                }
            }
        },
        SqlEndpoints = new SqlEndpointsOptions
        {
            Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "procedures", AllowedSchemas = ["api"], RequireDdlHashForDeclared = false }
        }
    };

    private const string DatabricksWriteYaml =
        "name: w\nprocedure: api.usp_W\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1001\n" +
        "parameters:\n  - name: id\n    type: bigint\n  - name: actor_sid\n    context: user_sid\n";

    [Fact]
    [Trait("Category", "Security")]
    public void Databricks_ProcedureAdmitted_TvfAndSystemCatalogRefused()
    {
        var options = DatabricksOptions();
        Should.NotThrow(() => RunCheck(options));
        ProcedureConnectionProvider.CheckAdmission(options, "procedures", ProcedureKind.Procedure, ProcedureMode.Read).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(options, "procedures", ProcedureKind.Procedure, ProcedureMode.Write).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(options, "procedures", ProcedureKind.TableValuedFunction)
            .ShouldBe(ProcedureConnectionProvider.DatabricksProcedureOnlyMessage);

        foreach (var catalog in new[] { "system", "System", "main`; DROP", "a.b", "" })
        {
            var rejection = ProcedureConnectionProvider.CheckAdmission(DatabricksOptions(catalog), "procedures", ProcedureKind.Procedure);
            rejection.ShouldBe(ProcedureConnectionProvider.DatabricksCatalogInvalidMessage);
            Should.Throw<ValidationException>(() => RunCheck(DatabricksOptions(catalog)));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Databricks_WriteProductBoundToUserSid_PassesLoaderPolicy()
    {
        var loader = new ProcedureDefinitionLoader(new InMemoryProcedureRegistry(), Microsoft.Extensions.Options.Options.Create(DatabricksOptions()));

        loader.CheckPolicy(TestProcedureYaml.Definition(DatabricksWriteYaml)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Databricks_SessionContextWithoutUserSidBinding_Refused()
    {
        // Databricks has no session context: the caller identity reaches the procedure only as a bound argument, never dropped silently
        var options = DatabricksOptions();
        var loader = new ProcedureDefinitionLoader(new InMemoryProcedureRegistry(), Microsoft.Extensions.Options.Options.Create(options));
        var withoutIdentity = TestProcedureYaml.Definition(
            "name: w\nprocedure: api.usp_W\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1001\n" +
            "parameters:\n  - name: id\n    type: bigint\n  - name: purpose_code\n    context: purpose\n");

        loader.CheckPolicy(withoutIdentity).ShouldBe(ProcedureConnectionProvider.DatabricksIdentityBindingRequiredMessage);
        var provider = new ProcedureConnectionProvider(NSubstitute.Substitute.For<Autheris.Application.Common.Interfaces.ISqlConnectionFactory>(), Microsoft.Extensions.Options.Options.Create(options));
        Should.Throw<InvalidOperationException>(() => provider.Resolve(withoutIdentity))
            .Message.ShouldBe(ProcedureConnectionProvider.DatabricksIdentityBindingRequiredMessage);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("smallint", false)]
    [InlineData("tinyint", false)]
    [InlineData("real", false)]
    [InlineData("uniqueidentifier", false)]
    [InlineData("int", true)]
    [InlineData("decimal(10,2)", true)]
    [InlineData("nvarchar(40)", true)]
    [InlineData("datetime2", true)]
    public void Databricks_ParameterTypeWithoutStatementMapping_Refused(string type, bool admitted)
    {
        var options = DatabricksOptions();
        var definition = TestProcedureYaml.Definition(
            "name: w\nprocedure: api.usp_W\nparameters:\n  - name: v\n    type: " + type + "\n  - name: actor_sid\n    context: user_sid\n");

        var rejection = ProcedureConnectionProvider.CheckAdmission(options, "procedures", definition);

        if (admitted)
        {
            rejection.ShouldBeNull();
        }
        else
        {
            rejection.ShouldBe(ProcedureConnectionProvider.DatabricksParameterTypeUnsupportedMessage);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SqlServerAndPostgreSql_DefinitionRules_Unchanged()
    {
        // the Databricks identity and type rules never apply to the other dialects
        var noIdentity = TestProcedureYaml.Definition("name: w\nprocedure: api.usp_W\nparameters:\n  - name: v\n    type: smallint\n");

        ProcedureConnectionProvider.CheckAdmission(Options(true, "SqlServer"), "procedures", noIdentity).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(Options(true, "PostgreSql"), "procedures", noIdentity with { Kind = ProcedureKind.TableValuedFunction }).ShouldBeNull();
        ProcedureConnectionProvider.CheckAdmission(Options(true, "PostgreSql"), "procedures", noIdentity with { Mode = ProcedureMode.Write })
            .ShouldBe(ProcedureConnectionProvider.WriteDialectUnsupportedMessage);
    }
}
