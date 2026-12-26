namespace Autheris.Tests.Unit.Persistence;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Lock order of catalog writes and the pool slot of a governance connection whose opening does not complete.</summary>
public sealed class GovernanceWriteOrderTests
{
    private static DbDataReader Row(params object[] values)
    {
        var table = new DataTable();
        foreach (var value in values)
        {
            table.Columns.Add(null, value.GetType());
        }

        table.Rows.Add(values);
        return table.CreateDataReader();
    }

    [Theory]
    [InlineData("PostgreSql")]
    [InlineData("SqlServer")]
    public async Task ReplacingAKeyDefinition_LocksTheCatalogVersionBeforeTheTableEpoch(string engine)
    {
        var commands = new List<string>();
        DbDataReader Answer(string sql, IReadOnlyDictionary<string, object?> parameters)
        {
            commands.Add(sql);
            return sql switch
            {
                _ when sql.Contains("QUOTED_IDENTIFIER", StringComparison.Ordinal) || parameters.ContainsKey("@name") => Row(1),
                _ when sql.StartsWith("SELECT id, column_name, meta_json", StringComparison.Ordinal) => Row(Guid.NewGuid().ToString(), "id", "{}"),
                _ when sql.Contains("POLICY_EPOCHS", StringComparison.Ordinal) => Row(2L),
                _ when parameters.ContainsKey("@structureDelta") => Row(3L, 4L),
                _ when sql.Contains("FROM", StringComparison.Ordinal) && parameters.ContainsKey("@table") => Row(Guid.NewGuid().ToString()),
                _ => new DataTable().CreateDataReader()
            };
        }

        DbConnection Connect() => new CallbackDbConnection(Answer, executeNonQuery: (sql, _) =>
        {
            commands.Add(sql);
            return 1;
        });
        var repository = new GovernanceRepository(
            engine == "PostgreSql" ? new PostgreSqlGovernanceDialect(Connect) : new SqlServerGovernanceDialect(Connect),
            options: Options.Create(new GatewayOptions()),
            logger: NullLogger<GovernanceRepository>.Instance);

        (await repository.ReplaceTableKeyDefinitionAsync(new TableIdentifier("sales", "dbo", "orders"), ["id"], [])).ShouldNotBeNull();

        var version = commands.FindIndex(c => c.Contains("structureDelta", StringComparison.Ordinal));
        var epoch = commands.FindIndex(c => c.Contains("UPDATE POLICY_EPOCHS", StringComparison.Ordinal));
        version.ShouldBeGreaterThanOrEqualTo(0);
        epoch.ShouldBeGreaterThan(version);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SqlServerConnection_WhoseSessionSetupFails_IsClosed(bool async)
    {
        CallbackDbConnection? inner = null;
        var dialect = new SqlServerGovernanceDialect(() => inner = new CallbackDbConnection((_, _) => throw new OperationCanceledException()));

        await using var connection = dialect.CreateConnection();
        if (async)
        {
            await Should.ThrowAsync<OperationCanceledException>(() => connection.OpenAsync(CancellationToken.None));
        }
        else
        {
            Should.Throw<OperationCanceledException>(connection.Open);
        }

        inner!.State.ShouldBe(ConnectionState.Closed);
    }
}
