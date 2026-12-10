namespace Autheris.Tests.Unit.Persistence;

using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

public sealed class SourceConnectionStringTuningTests
{
    private static readonly SourcePoolSettings Profile = new(MinPoolSize: 5, MaxPoolSize: 200, CommandTimeoutSeconds: 45);

    [Fact]
    public void SqlServer_applies_profile_values_and_never_block()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, "Server=h;Database=D;User ID=u", Profile);

        var b = new SqlConnectionStringBuilder(tuned);
        b.MinPoolSize.ShouldBe(5);
        b.MaxPoolSize.ShouldBe(200);
        b.CommandTimeout.ShouldBe(45);
        b.PoolBlockingPeriod.ShouldBe(PoolBlockingPeriod.NeverBlock);
        b.DataSource.ShouldBe("h");
    }

    [Fact]
    public void SqlServer_without_profile_only_sets_never_block()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, "Server=h;Database=D", default);

        var b = new SqlConnectionStringBuilder(tuned);
        b.PoolBlockingPeriod.ShouldBe(PoolBlockingPeriod.NeverBlock);
        b.MaxPoolSize.ShouldBe(100);
        tuned.ShouldNotContain("Command Timeout", Case.Insensitive);
    }

    [Theory]
    [InlineData("Server=h;Max Pool Size=7;Min Pool Size=1;Command Timeout=9;Pool Blocking Period=AlwaysBlock")]
    [InlineData("Server=h;max pool size=7;MIN POOL SIZE=1;command timeout=9;pool blocking period=AlwaysBlock;")]
    public void SqlServer_connection_string_wins(string connectionString)
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, connectionString, Profile);

        var b = new SqlConnectionStringBuilder(tuned);
        b.MaxPoolSize.ShouldBe(7);
        b.MinPoolSize.ShouldBe(1);
        b.CommandTimeout.ShouldBe(9);
        b.PoolBlockingPeriod.ShouldBe(PoolBlockingPeriod.AlwaysBlock);
    }

    [Fact]
    public void SqlServer_profile_min_never_exceeds_explicit_max()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, "Server=h;Max Pool Size=3", new SourcePoolSettings(10, null, null));

        var b = new SqlConnectionStringBuilder(tuned);
        b.MaxPoolSize.ShouldBe(3);
        b.MinPoolSize.ShouldBe(3);
    }

    [Fact]
    public void SqlServer_profile_max_never_drops_below_explicit_min()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, "Server=h;Min Pool Size=50", new SourcePoolSettings(null, 20, null));

        new SqlConnectionStringBuilder(tuned).MaxPoolSize.ShouldBe(50);
    }

    [Fact]
    public void PostgreSql_applies_profile_values_unless_set()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.PostgreSql, "Host=h;Database=d;Username=u;Maximum Pool Size=11", Profile);

        var b = new Npgsql.NpgsqlConnectionStringBuilder(tuned);
        b.MaxPoolSize.ShouldBe(11);
        b.MinPoolSize.ShouldBe(5);
        b.CommandTimeout.ShouldBe(45);
        tuned.ShouldNotContain("Blocking", Case.Insensitive);
    }

    [Fact]
    public void PostgreSql_recognises_keyword_synonyms()
    {
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.PostgreSql, "Host=h;MaxPoolSize=11;CommandTimeout=2", Profile);

        var b = new Npgsql.NpgsqlConnectionStringBuilder(tuned);
        b.MaxPoolSize.ShouldBe(11);
        b.CommandTimeout.ShouldBe(2);
    }

    [Fact]
    public void Oracle_applies_pool_sizes_and_keeps_descriptor_text()
    {
        const string descriptor = "Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=h)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=s)));User Id=u";
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.Oracle, descriptor, Profile);

        tuned.ShouldStartWith(descriptor);
        tuned.ShouldContain("Min Pool Size=5");
        tuned.ShouldContain("Max Pool Size=200");
        tuned.ShouldNotContain("Command Timeout", Case.Insensitive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Tuning_never_touches_credentials_or_encryption_keywords()
    {
        const string original = "Server=h;Database=D;User ID=u;Password=\"p;w=1\";Encrypt=Strict;TrustServerCertificate=false;Integrated Security=false";
        var tuned = SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, original, Profile);

        tuned.ShouldStartWith(original);
        var b = new SqlConnectionStringBuilder(tuned);
        b.Password.ShouldBe("p;w=1");
        b.Encrypt.ShouldBe(SqlConnectionEncryptOption.Strict);
        b.TrustServerCertificate.ShouldBeFalse();
        b.IntegratedSecurity.ShouldBeFalse();
    }

    [Fact]
    public void Unchanged_string_is_returned_as_is_when_everything_is_explicit()
    {
        const string original = "Server=h;Min Pool Size=1;Max Pool Size=2;Command Timeout=3;Pool Blocking Period=Auto";
        SourceConnectionStringTuning.Apply(DatabaseDialect.SqlServer, original, Profile).ShouldBeSameAs(original);
    }
}
