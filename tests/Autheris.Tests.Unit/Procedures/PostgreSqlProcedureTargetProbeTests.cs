namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class PostgreSqlProcedureTargetProbeTests
{
    private const string Yaml =
        "name: post_note\nprocedure: Api.Usp_Post\nmode: write\nschema: sales\nproduct_owner: S-1-5-21-1002\n" +
        "parameters:\n  - name: p_id\n    type: int\n  - name: p_note\n    type: nvarchar(50)\n";

    private static readonly ProcedureDefinition Definition = TestProcedureYaml.Definition(Yaml);

    private static PgProcRow Row(
        char kind = 'p', bool secDef = false, bool variadic = false, string[]? config = null, string[]? modes = null, string[]? names = null) =>
        new(kind, secDef, variadic, config, modes, names ?? ["p_id", "p_note"]);

    private static string? Eval(bool policy = true, params PgProcRow[] rows) =>
        PostgreSqlProcedureTargetProbe.Evaluate(rows, Definition, policy);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_NoRow_Rejected() => Eval().ShouldBe(PostgreSqlProcedureTargetProbe.NotFound);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_Overload_Rejected() => Eval(true, Row(), Row()).ShouldBe(PostgreSqlProcedureTargetProbe.Ambiguous);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_Function_Rejected() => Eval(true, Row(kind: 'f')).ShouldBe(PostgreSqlProcedureTargetProbe.NotProcedure);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("o")]
    [InlineData("b")]
    public void Evaluate_OutAndInoutParameter_Rejected(string mode) =>
        Eval(true, Row(modes: ["i", mode])).ShouldBe(PostgreSqlProcedureTargetProbe.OutParameter);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_VariadicParameter_Rejected() =>
        Eval(true, Row(variadic: true)).ShouldBe(PostgreSqlProcedureTargetProbe.VariadicParameter);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("p_note", "p_id")]
    [InlineData("p_id")]
    [InlineData("P_ID", "p_note")]
    public void Evaluate_ArgumentOrderMismatch_Rejected(params string[] names) =>
        Eval(true, Row(names: names)).ShouldBe(PostgreSqlProcedureTargetProbe.SignatureMismatch);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_UnnamedArguments_Rejected() =>
        PostgreSqlProcedureTargetProbe.Evaluate([new PgProcRow('p', false, false, null, null, null)], Definition, true)
            .ShouldBe(PostgreSqlProcedureTargetProbe.SignatureMismatch);

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_PlainProcedure_Admitted() => Eval(true, Row(modes: ["i", "i"])).ShouldBeNull();

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_SecurityDefinerUnpinned_Rejected()
    {
        Eval(true, Row(secDef: true)).ShouldBe(PostgreSqlProcedureTargetProbe.UnpinnedSecurityDefiner);
        Eval(true, Row(secDef: true, config: ["work_mem=4MB"])).ShouldBe(PostgreSqlProcedureTargetProbe.UnpinnedSecurityDefiner);
        PostgreSqlProcedureTargetProbe.RejectUnpinnedSecurityDefiner.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_SecurityDefinerPinned_Admitted() =>
        Eval(true, Row(secDef: true, config: ["search_path=pg_catalog, pg_temp"])).ShouldBeNull();

    [Fact]
    [Trait("Category", "Security")]
    public async Task Probe_QueryTextIsConstant_ValuesBound()
    {
        string? text = null;
        IReadOnlyDictionary<string, object?>? parameters = null;
        var probe = Probe(provider: "PostgreSql", (sql, p) =>
        {
            text = sql;
            parameters = p;
            return Reader([Row(modes: null)]);
        });

        (await probe.CheckWriteTargetAsync(Definition, CancellationToken.None)).ShouldBeNull();

        text.ShouldBe(PostgreSqlProcedureTargetProbe.ProbeSql);
        text!.ShouldNotContain("Api", Case.Insensitive);
        text!.ShouldNotContain("Usp_Post", Case.Insensitive);
        parameters.ShouldNotBeNull();
        parameters["@schema"].ShouldBe("api");
        parameters["@name"].ShouldBe("usp_post");
        PostgreSqlProcedureTargetProbe.ProbeSql.ShouldNotContain("lower(");
        PostgreSqlProcedureTargetProbe.ProbeSql.ShouldContain("n.nspname = @schema AND p.proname = @name");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluate_MixedCaseName_FoldsLikeNpgsql()
    {
        PostgreSqlProcedureTargetProbe.FoldIdentifier("Public").ShouldBe("public");
        PostgreSqlProcedureTargetProbe.FoldIdentifier("Proc_Parity_Touch").ShouldBe("proc_parity_touch");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Probe_ConnectionError_FailsClosed()
    {
        var probe = Probe("PostgreSql", (_, _) => throw new InvalidOperationException("db down"));

        (await probe.CheckWriteTargetAsync(Definition, CancellationToken.None)).ShouldBe(PostgreSqlProcedureTargetProbe.ProbeFailed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Probe_CallerCancellation_Propagates()
    {
        var probe = Probe("PostgreSql", (_, _) => Reader([Row()]));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Should.ThrowAsync<OperationCanceledException>(() => probe.CheckWriteTargetAsync(Definition, cts.Token));
    }

    [Fact]
    public async Task Probe_SqlServerSource_NotApplicable()
    {
        bool queried = false;
        var probe = Probe("SqlServer", (_, _) =>
        {
            queried = true;
            return Reader([]);
        });

        (await probe.CheckWriteTargetAsync(Definition, CancellationToken.None)).ShouldBeNull();
        queried.ShouldBeFalse();
    }

    private static DbDataReader Reader(PgProcRow[] rows)
    {
        var table = new DataTable();
        table.Columns.Add("kind", typeof(string));
        table.Columns.Add("secdef", typeof(bool));
        table.Columns.Add("variadic", typeof(bool));
        table.Columns.Add("config", typeof(string[]));
        table.Columns.Add("modes", typeof(string[]));
        table.Columns.Add("names", typeof(string[]));
        foreach (var r in rows)
        {
            table.Rows.Add(r.Kind.ToString(), r.SecurityDefiner, r.Variadic, (object?)r.Config ?? DBNull.Value, (object?)r.ArgModes ?? DBNull.Value, (object?)r.ArgNames ?? DBNull.Value);
        }

        return table.CreateDataReader();
    }

    private static PostgreSqlProcedureTargetProbe Probe(string provider, Func<string, IReadOnlyDictionary<string, object?>, DbDataReader> reader)
    {
        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["pg"] = new() { Provider = provider, ConnectionString = "Host=pg;" }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "pg" } }
        });
        return new PostgreSqlProcedureTargetProbe(new ProcedureConnectionProvider(new Factory(reader), options));
    }

    private sealed class Factory(Func<string, IReadOnlyDictionary<string, object?>, DbDataReader> reader) : ISqlConnectionFactory
    {
        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            var connection = new CallbackDbConnection(reader);
            await connection.OpenAsync(ct);
            return connection;
        }
    }
}
