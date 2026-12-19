namespace Autheris.Tests.Unit.Databricks;

using System;
using System.Data;
using Autheris.Infrastructure.Databricks;
using Shouldly;
using Xunit;

public sealed class DatabricksDbCommandTests
{
    [Fact]
    public void ExecuteNonQuery_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteNonQuery());
    }

    [Fact]
    public void ExecuteScalar_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteScalar());
    }

    [Fact]
    public void ExecuteReader_ThrowsNotSupportedException()
    {
        using var command = new DatabricksDbCommand { CommandText = "SELECT 1" };

        Should.Throw<NotSupportedException>(() => command.ExecuteReader(CommandBehavior.Default));
    }
}
