namespace Autheris.Tests.Unit.Governance;

using System;
using System.Linq;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

public sealed class BaselineSchemaShapeParityTests
{
    private static readonly string[] RequiredWave2Tables =
    [
        "IDENTITY_USERS",
        "IDENTITY_GROUPS",
        "IDENTITY_GROUP_MEMBERS",
        "IDENTITY_LOCKS",
        "FUNCTIONAL_RIGHT_MAPPINGS"
    ];

    private static readonly string[] DroppedConsumerAppTables = ["CONSUMER_APP_DAILY", "CONSUMER_APP_ACTOR_DAILY"];

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseShape_ServerEngines_KeepOnlyTheConsumerAppQueryNameTable(string engine)
    {
        // The base is applied by the CI integration tests; the verified shape (which the base must equal) no longer lists the tables the former step 0017 replaced.
        var shape = Autheris.Infrastructure.Persistence.Migrations.Shape.GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var names = shape.Tables.Select(t => t.Name.ToUpperInvariant()).ToList();
        foreach (var table in DroppedConsumerAppTables)
        {
            names.ShouldNotContain(table);
        }

        names.ShouldContain("CONSUMER_APP_QUERYNAME_DAILY");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_ContainsEveryRequiredWave2Table(string engine)
    {
        var sql = GovernanceBaseStep.ReadSql(engine);
        var shapeTables = Autheris.Infrastructure.Persistence.Migrations.Shape.GovernanceSchemaShapeLoader.LoadEmbedded(engine)
            .Tables.Select(t => t.Name.ToUpperInvariant()).ToHashSet();

        foreach (var table in RequiredWave2Tables)
        {
            GovernanceSchemaValidator.RequiredWave2Tables.ShouldContain(table);
            sql.ShouldContain(table, Case.Insensitive);
            shapeTables.ShouldContain(table);
        }
    }
}
